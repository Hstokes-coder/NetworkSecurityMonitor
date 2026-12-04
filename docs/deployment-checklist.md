# Final Deployment Checklist and Requirements Review

**Prepared:** 2026-12-04 · **Baseline:** `54e4002` on GitHub (18 commits), 247 tests passing on PostgreSQL
**Status:** ready to deploy once hosting is chosen. **Nothing will be deployed or purchased without the developer's approval.**
Background and rationale: [`deployment-plan.md`](deployment-plan.md).

## 1. Requirements review (professor's original list)

| # | Requirement | Status | Evidence |
|---|---|---|---|
| 1 | Django web application framework | ✅ | Django 6.1.4 |
| 2 | PostgreSQL database | ✅ local | PostgreSQL 18.1; production database follows the hosting decision (§3) |
| 3 | AbuseIPDB API integration | ✅ | Cached client, rate-limit handling, live key verified (Phase 3) |
| 4 | CSV network log uploading and parsing | ✅ | Web upload and `import_logs`; row-level validation |
| 5 | Security monitoring dashboard | ✅ | Live counts, risk breakdown, recent findings and uploads |
| 6 | Findings with risk levels and status tracking | ✅ | 4 risk levels, 4 statuses, verdicts, audit trail |
| 7 | MCP server: alerts, review findings, check IPs, update statuses | ✅ | 6 tools, audited `mcp-agent` (Phase 4) |
| 8 | Reusable Agent Skill that generates findings reports | ✅ | 21/21 evaluation checks; live acceptance test passed (`docs/acceptance-test/`) |
| 9 | **Public deployment** | ❌ **Remaining** | Blocked only on the hosting decision (§3) |
| 10 | Frequent Git commits | ✅ | 18 commits, pushed to the public repository `Hstokes-coder/NetworkSecurityMonitor` |
| 11 | Documentation of Claude Code usage | ✅ | `docs/claude-development-log.md`, README, evaluations |

**Remaining requirement: public deployment only.** No new features are needed. The self-service account request
feature already provides a way for the professor to get access without sharing a password (§8).

**Open questions for the developer** (not features):
- Does the course have a rubric, or submission items beyond the list above (for example a demo video, screenshots,
  or a written report)? These should be checked before the deadline.
- Which hosting is available from the course or FHSU (§3)?

## 2. Pre-deployment: code and repository

- [x] All tests pass on PostgreSQL (247/247; independently confirmed by the developer in 30.684 s)
- [x] `check --deploy` with production settings: only W021 (HSTS preload, a deliberate opt-in)
- [x] `pip-audit`: no known vulnerabilities (runtime requirements and full environment)
- [x] No credentials or personal data in Git history (217 file versions scanned); noreply identity only
- [x] Public repository; secret scanning, push protection and Dependabot alerts enabled; 0 open alerts
- [x] Fresh-clone rehearsal: check clean, no missing migrations, all tests pass with no `.env`
- [x] Pre-rewrite history backup kept private: outside the repository, mode 600, `*.bundle` git-ignored
- [ ] Optional repository hardening still off (developer's choice): Dependabot security updates, CodeQL code scanning,
      private vulnerability reporting, `main` branch ruleset (block force-push and deletion)

## 3. Hosting decision (needs developer approval)

- [ ] Developer supplies the course or FHSU hosting details: type (VM, shell or control panel), Python and Gunicorn
      support, PostgreSQL availability, public URL and HTTPS, access method
- [ ] If no course hosting is available: **Render (web) + Neon (PostgreSQL) free tiers**, $0 and no card expected.
      Re-verify the free-tier terms on the providers' own pages before creating accounts, and stop if payment details
      are requested.
- [ ] **Developer approval to deploy** recorded in the development log

## 4. Production configuration (set on the host only; never committed)

- [ ] `DJANGO_DEBUG=False`
- [ ] `DJANGO_SECRET_KEY`: newly generated, 50+ characters, different from development
- [ ] `DJANGO_ALLOWED_HOSTS` and `DJANGO_CSRF_TRUSTED_ORIGINS` (`https://…`) for the real domain
- [ ] `DATABASE_URL` for the **app role** (not the owner), with `sslmode=require`
- [ ] `ABUSEIPDB_API_KEY`: a **separate production key**
- [ ] `DJANGO_TRUSTED_PROXY_COUNT`: number of reverse proxies (nginx = 1; check with the PaaS)
- [ ] `DJANGO_SECURE_HSTS_SECONDS=3600` at first; raise to `31536000` after HTTPS is verified
- [ ] Optional: `WEB_CONCURRENCY`, `GUNICORN_TIMEOUT`, `AXES_*`, `REGISTRATION_*`

## 5. Database

- [ ] Create two roles: owner/migration and a least-privilege **app** role
- [ ] `python manage.py migrate` (this also creates the role groups)
- [ ] `python manage.py createcachetable` (shared cache for the AbuseIPDB pause and registration limits)
- [ ] `python manage.py createsuperuser`, typed by the developer; never in chat
- [ ] `python manage.py import_logs sample_data/lab_network_logs.csv`: **synthetic data only**
- [ ] **Do not** run `setup_mcp_agent` in production: the MCP server is local-only by decision
- [ ] Take a backup (`pg_dump`) before grading

## 6. Application server

- [ ] `pip install -r requirements.txt` (not `requirements-dev.txt`)
- [ ] `python manage.py collectstatic --noinput`
- [ ] `gunicorn -c gunicorn.conf.py config.wsgi` behind HTTPS
- [ ] On a VM: nginx from `deploy/nginx.conf.example` (`client_max_body_size 6m`, overwrite `X-Forwarded-For`)

## 7. Post-deployment verification (smoke test)

- [ ] HTTPS only: HTTP redirects to HTTPS, and the HSTS header is present
- [ ] Headers: strict CSP, `X-Frame-Options: DENY`, `nosniff`, `__Secure-` cookies that are Secure and HttpOnly
- [ ] Static CSS loads with hashed file names
- [ ] Anonymous access redirects to login; a missing page returns 404 with no traceback
- [ ] Sign in as the superuser; every page loads
- [ ] Upload the sample CSV: 5 findings appear; change a status and see the audit entry
- [ ] Login lockout on the 5th bad password (HTTP 429)
- [ ] Account request works, then shows "awaiting approval", then approval as Viewer allows access
- [ ] Registration rate limit returns HTTP 429 after the limit
- [ ] An IP reputation lookup works with the production key (one lookup only)
- [ ] Reports page renders an existing report
- [ ] Optional: external header scan (for example Mozilla Observatory)

## 8. Professor access

- [ ] Professor requests an account at `/accounts/register/`
- [ ] Developer approves it as **Viewer** (read-only) on the Account Requests page
- No password is shared by email or chat.

## 9. Documentation and submission

- [ ] README: replace "Live site: not yet deployed" with the URL
- [ ] Development log: hosting choice, deployment steps and smoke-test results
- [ ] Commit and push (developer approval for each push)
- [ ] Course submission items, if any (see the open questions in §1)

## 10. Rollback and after launch

- **Rollback:** redeploy the previous Git commit, or stop the service. The database can be restored from the
  pre-grading `pg_dump`.
- Watch Dependabot alerts, and re-run `pip-audit` before any later redeploy.
- After grading, the developer may delete `~/network_security_monitor-pre-email-rewrite.bundle`, which holds the
  pre-rewrite history with the university email.
