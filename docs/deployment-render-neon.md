# Deployment Runbook: Render (web) + Neon (PostgreSQL)

**Approved by the developer:** 2026-12-04 (Render + Neon free tiers, $0). Each step that creates an account, sets a secret,
or deploys is done or approved by the developer. **If any screen asks for payment details, stop**; nothing is purchased.

Facts verified on the providers' own documentation (2026-12-04):

| Provider fact | Consequence |
|---|---|
| Render Free: no Shell, no one-off jobs; pre-deploy commands not confirmed on Free | Database admin commands run **from the developer's Mac** against Neon |
| Render Free: spins down after 15 min idle (~1 min cold start); 750 instance-hours/month; filesystem is temporary | Fine for grading; reports and data live in PostgreSQL |
| Render Free: SMTP ports blocked | No impact (no email features) |
| Render Python default 3.14.10; `.python-version` (`3.14`) is honored | Matches the project |
| Render docs do not describe `X-Forwarded-For` / `X-Forwarded-Proto` | `DJANGO_TRUSTED_PROXY_COUNT` starts at `0` and is **measured** from the access log (step 7) |
| Neon Free: 1 GB/project, 100 CU-hours/month, scale-to-zero after 5 min, 6-hour restore window, no inactivity deletion documented | Take a `pg_dump` before grading |
| Neon: **direct** connection string for migrations and `pg_dump`; **pooled** (`-pooler`, PgBouncer transaction mode) for app traffic | Two connection strings; the app sets `DB_DISABLE_SERVER_SIDE_CURSORS=True` |
| Neon: roles created in the Console get elevated (`neon_superuser`) privileges | The least-privilege app role is created **with SQL** instead |

## Step 1: Neon project (developer)
1. Sign up at neon.com (GitHub sign-in is fine) and choose the **Free** plan.
2. Create a project named `network-security-monitor`, region **AWS US East (Ohio)** (to match Render's Ohio region), PostgreSQL 17 or 18.
3. From **Connect**, copy the **direct** connection string (host **without** `-pooler`), with the owner role (for example `neondb_owner`).
4. On your Mac, create a git-ignored, owner-only admin file. **Don't paste the string into chat.**
   ```bash
   cd ~/network_security_monitor
   touch .env.neon-admin && chmod 600 .env.neon-admin
   open -e .env.neon-admin     # add one line: DATABASE_URL=<direct owner connection string>
   ```
   (`.env.*` is git-ignored; `git check-ignore .env.neon-admin` confirms it.)

## Step 2: Create the schema (from the Mac, owner role, direct connection)
All production database commands go through `deploy/neon_admin.py`. It refuses to run unless `.env.neon-admin`
is mode 600 and points to a **direct Neon** host with `sslmode=require`, so they can never touch the local database.
It prints only a masked target.
```bash
.venv/bin/python deploy/neon_admin.py --check          # shows the masked target; changes nothing
.venv/bin/python deploy/neon_admin.py migrate
.venv/bin/python deploy/neon_admin.py createcachetable
```

## Step 3: Least-privilege application role (developer, Neon SQL Editor)
Generate a password locally with `python -c "import secrets; print(secrets.token_urlsafe(24))"`, then run this in Neon's
SQL Editor as the owner, replacing `<password>` and `<owner>`:
```sql
CREATE ROLE nsm_app WITH LOGIN PASSWORD '<password>';
GRANT CONNECT ON DATABASE neondb TO nsm_app;
GRANT USAGE ON SCHEMA public TO nsm_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO nsm_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO nsm_app;
ALTER DEFAULT PRIVILEGES FOR ROLE <owner> IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO nsm_app;
ALTER DEFAULT PRIVILEGES FOR ROLE <owner> IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO nsm_app;
```
`nsm_app` can read and write rows but cannot create, alter or drop tables. Migrations always run with the owner role (step 2).
The app's connection string is the **pooled** host (`-pooler`), with user `nsm_app`, password `<password>` and `?sslmode=require`.

## Step 4: Render web service (developer, Render dashboard)
1. Sign up at render.com with GitHub and grant access to `Hstokes-coder/NetworkSecurityMonitor` only.
2. **New → Web Service** → the repository → branch `main`, region **Ohio**, instance type **Free**.
3. **Build command:** `pip install -r requirements.txt && python manage.py collectstatic --noinput`
4. **Start command:** `gunicorn -c gunicorn.conf.py config.wsgi`
5. **Advanced → Health Check Path:** `/accounts/login/`
6. **Advanced → Auto-Deploy: Off.** Deploys happen only when the developer approves them.
7. **Environment variables** (entered in Render only):

| Variable | Value |
|---|---|
| `DJANGO_DEBUG` | `False` |
| `DJANGO_SECRET_KEY` | new value from `python -c "from django.core.management.utils import get_random_secret_key as k; print(k())"` |
| `DJANGO_ALLOWED_HOSTS` | `<service>.onrender.com` |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | `https://<service>.onrender.com` |
| `DATABASE_URL` | pooled `nsm_app` string from step 3 |
| `DB_DISABLE_SERVER_SIDE_CURSORS` | `True` |
| `DB_CONN_MAX_AGE` | `0` (the pooler manages connections) |
| `ABUSEIPDB_API_KEY` | a **separate production key** |
| `GUNICORN_FORWARDED_ALLOW_IPS` | `*` (instances are reachable only through Render's load balancer) |
| `DJANGO_TRUSTED_PROXY_COUNT` | `0` for now; set in step 7 |
| `DJANGO_SECURE_HSTS_SECONDS` | `3600` for now; raise to `31536000` after verification |
| `WEB_CONCURRENCY` | `2` (512 MB instance) |

8. **Create Web Service**, which runs the first deploy (developer approval required).

## Step 5: Administrator account and synthetic data (from the Mac)
```bash
.venv/bin/python deploy/neon_admin.py createsuperuser        # typed by the developer, in their own Terminal
.venv/bin/python deploy/neon_admin.py import_logs sample_data/lab_network_logs.csv   # synthetic data only
```
Don't run `setup_mcp_agent`: the MCP server is local-only.

## Step 6: Smoke test
Follow §7 of [`deployment-checklist.md`](deployment-checklist.md). If HTTPS pages redirect in a loop, Django isn't seeing
`X-Forwarded-Proto: https`; check `GUNICORN_FORWARDED_ALLOW_IPS=*`.

## Step 7: Measure and set the trusted proxy count
1. Load `/accounts/login/` once from your own browser.
2. In Render → **Logs**, find that request's line: `... xff="A, B, ..." "GET /accounts/login/" 200 ...`.
3. Your public IP is the left-most entry; every address after it was appended by a proxy. Set
   `DJANGO_TRUSTED_PROXY_COUNT` to the number of entries from the right end **up to and including** your IP. For
   example, `xff="<your IP>"` gives `1`, and `xff="<your IP>, <proxy>"` gives `2`. Redeploy and confirm that a lockout
   test from one network doesn't affect another.

## Step 8: Before grading
- `pg_dump` with the direct owner string: `set -a; source .env.neon-admin; set +a; pg_dump "$DATABASE_URL" -Fc -f nsm-$(date +%F).dump; unset DATABASE_URL`. The dump file stays local and is git-ignored (`*.dump`).
- Professor requests an account and is approved as **Viewer**.
- README "Live site" updated; development log records the deployment and smoke-test results.
