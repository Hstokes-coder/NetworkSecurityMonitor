#!/usr/bin/env python3
"""Run a Django management command against the production Neon database, safely.

    .venv/bin/python deploy/neon_admin.py migrate
    .venv/bin/python deploy/neon_admin.py createsuperuser
    .venv/bin/python deploy/neon_admin.py --check          # validate the target only

The Neon owner connection string lives in the git-ignored, owner-only file
`.env.neon-admin` (one line: DATABASE_URL=...). The guard refuses to run unless:
  * the file exists and is not readable by group/others (mode 600),
  * the URL is PostgreSQL on a Neon host (*.neon.tech) -> never the local database,
  * it is the DIRECT endpoint (no "-pooler"), as migrations and pg_dump require,
  * sslmode=require is set.
Only the masked host, database and role are printed, never the password.
"""

import os
import stat
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = Path(os.environ.get('NSM_ADMIN_ENV_FILE', ROOT / '.env.neon-admin'))


class GuardError(Exception):
    pass


def read_database_url(path=ENV_FILE):
    if not path.is_file():
        raise GuardError(f'{path.name} not found. Create it (chmod 600) with one line: DATABASE_URL=<Neon direct URL>')
    if stat.S_IMODE(path.stat().st_mode) & (stat.S_IRWXG | stat.S_IRWXO):
        raise GuardError(f'{path.name} is readable by other users. Run: chmod 600 {path.name}')
    for line in path.read_text().splitlines():
        line = line.strip()
        if line.startswith('DATABASE_URL='):
            return line.split('=', 1)[1].strip().strip('"\'')
    raise GuardError(f'{path.name} has no DATABASE_URL= line.')


def validate(url):
    """Return a printable, password-free description of the target, or raise GuardError."""
    parts = urlsplit(url)
    if parts.scheme not in ('postgres', 'postgresql'):
        raise GuardError('DATABASE_URL must be a postgres:// or postgresql:// URL.')
    host = (parts.hostname or '').lower()
    if not host.endswith('.neon.tech'):
        raise GuardError('Refusing: the target is not a Neon host (*.neon.tech). This protects the local database.')
    if '-pooler' in host.split('.')[0]:
        raise GuardError('Refusing: this is the POOLED endpoint. Admin commands need the DIRECT connection string '
                         '(host without "-pooler").')
    if parse_qs(parts.query).get('sslmode', [''])[0] != 'require':
        raise GuardError('Refusing: add ?sslmode=require to the connection string.')
    endpoint = host.split('.')[0]
    masked = endpoint[:8] + '…' + endpoint[-4:] if len(endpoint) > 14 else endpoint
    return f'Neon {masked}.{".".join(host.split(".")[1:])} / db {parts.path.lstrip("/") or "?"} / role {parts.username or "?"}'


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    try:
        url = read_database_url()
        target = validate(url)
    except GuardError as exc:
        print(f'neon_admin: {exc}', file=sys.stderr)
        return 1
    print(f'neon_admin: target = {target}', file=sys.stderr)
    if argv == ['--check']:
        return 0
    env = {**os.environ, 'DATABASE_URL': url, 'DB_CONN_MAX_AGE': '0'}
    return subprocess.call([sys.executable, str(ROOT / 'manage.py'), *argv], env=env, cwd=ROOT)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
