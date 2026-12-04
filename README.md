# Network Security Monitor

A Django web application for analyzing authorized lab network logs, checking IP reputation with
AbuseIPDB, and tracking security findings by risk level and status. It includes an MCP server, so
an AI agent can triage alerts, and a reusable Agent Skill that generates security findings reports.

> **Graduate final project — INF601 Advanced Programming with Python, Fort Hays State University.**
> Only sample or authorized lab network data is used. No production or third-party traffic is analyzed.

## Features

| Feature | Status |
|---|---|
| Django project, secure settings, PostgreSQL configuration | ✅ Phase 1 |
| Security monitoring dashboard with navigation | ✅ Phase 1 (layout) |
| CSV network log upload and parsing | ⏳ Phase 2 |
| Security findings with risk levels (Critical/High/Medium/Low) and status tracking | ⏳ Phase 2 |
| AbuseIPDB IP reputation checks | ⏳ Phase 3 |
| MCP server (retrieve alerts, review findings, check IPs, update finding status) | ⏳ Phase 4 |
| Agent Skill for security findings reports | ⏳ Phase 5 |
| Public deployment | ⏳ Phase 6 |

## Tech Stack

- Python 3.14, Django 6.1
- PostgreSQL 18 (via `psycopg` 3)
- `python-dotenv` for environment-based configuration
- `requests` (AbuseIPDB), `mcp` (Model Context Protocol server)

## Project Structure

```
network_security_monitor/
├── config/               # Django project settings, URLs, WSGI/ASGI
├── monitor/              # Main app: views, URLs, tests (models in Phase 2)
├── templates/            # base.html layout + monitor/ page templates
├── static/css/main.css   # Dashboard theme
├── sample_data/          # Synthetic/authorized sample CSV logs
├── docs/                 # Development log and documentation
├── .env.example          # Template for environment variables (no secrets)
├── manage.py
└── requirements.txt
```

## Local Setup

1. **Clone and create a virtual environment**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Create the PostgreSQL role and database.** Run these as the PostgreSQL superuser in a regular
   Terminal window, for example `/Library/PostgreSQL/18/bin/psql -U postgres -h localhost` on macOS
   with the EDB installer. psql needs an interactive prompt to ask for the password.
   ```sql
   CREATE ROLE nsm_user WITH LOGIN CREATEDB PASSWORD 'choose-a-strong-password';
   CREATE DATABASE network_security_monitor OWNER nsm_user ENCODING 'UTF8';
   REVOKE ALL ON DATABASE network_security_monitor FROM PUBLIC;
   ```
   `CREATEDB` is only needed locally, so Django's test runner can create its test database.

3. **Configure environment variables**
   ```bash
   cp .env.example .env
   python -c "from django.core.management.utils import get_random_secret_key as k; print(k())"
   ```
   Paste the generated key into `DJANGO_SECRET_KEY`, set `DB_PASSWORD`, and set `DJANGO_DEBUG=True`
   for local development.

4. **Migrate and run**
   ```bash
   python manage.py migrate
   python manage.py runserver
   ```
   Open http://127.0.0.1:8000/.

## Environment Variables

| Variable | Purpose | Default |
|---|---|---|
| `DJANGO_DEBUG` | Enable debug mode. Never enable in production. | `False` |
| `DJANGO_SECRET_KEY` | Django cryptographic signing key. **Required** when DEBUG is off. | — |
| `DJANGO_ALLOWED_HOSTS` | Comma-separated hostnames | `localhost,127.0.0.1` in debug |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | Comma-separated `https://` origins for deployment | empty |
| `DB_ENGINE` | `postgresql`, or `sqlite` for offline testing only | `postgresql` |
| `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`, `DB_PORT`, `DB_SSLMODE` | PostgreSQL connection | see `.env.example` |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API key (Phase 3) | empty |
| `ABUSEIPDB_MAX_AGE_DAYS` | Report lookback window | `90` |

## Security Notes

- **Secrets never live in code.** `.env` is git-ignored; only `.env.example` with placeholders is committed.
- **DEBUG defaults to off.** If DEBUG is off and `DJANGO_SECRET_KEY` is missing, the app refuses to start.
- **Production hardening is automatic when DEBUG is off:** HTTPS redirect, secure session and CSRF
  cookies, HSTS, `X-Frame-Options: DENY`, `nosniff`, and a same-origin referrer policy.
- The app connects to PostgreSQL with a **dedicated least-privilege role**, not the `postgres` superuser.
- Only **synthetic or authorized lab data** is used for log analysis.

## Testing

The test suite runs against PostgreSQL. Django creates and drops a temporary
`test_network_security_monitor` database. Current status: **7/7 passing** (Phase 1).

```bash
python manage.py test
python manage.py check
# Production configuration audit:
DJANGO_DEBUG=False DJANGO_SECRET_KEY=<long-random> DJANGO_ALLOWED_HOSTS=example.com python manage.py check --deploy
```

## AI-Assisted Development

This project is developed with Claude Code acting as a development harness. Each phase's prompts,
decisions, commands, and verification results are recorded in
[`docs/claude-development-log.md`](docs/claude-development-log.md).
