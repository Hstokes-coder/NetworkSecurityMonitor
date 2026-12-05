"""Phase 6 production hardening: login lockout, client IP, shared cache, CSP, cookies, static files, DATABASE_URL."""

import threading
from unittest import mock
import time

from django.core.cache import cache
from django.test import RequestFactory, TransactionTestCase

from monitor import abuseipdb
from monitor.client_ip import get_client_ip

from .helpers import *  # noqa: F401,F403 - shared imports, constants and factories


def run_settings(env, code):
    """Evaluate settings in a clean subprocess with a controlled environment (no .env influence)."""
    clean = {k: v for k, v in os.environ.items() if not k.startswith(('DJANGO_', 'DB_', 'DATABASE_URL', 'AXES_'))}
    clean.update({'DJANGO_DEBUG': 'False', 'DJANGO_SECRET_KEY': 'x' * 50, **env})
    return subprocess.run([sys.executable, '-c', f'import config.settings as s; {code}'], cwd=BASE_DIR,
                          env=clean, capture_output=True, text=True)


class LoginLockoutTests(TestCase):
    def setUp(self):
        self.user = make_user('analyst', ANALYST)
        self.url = reverse('login')

    def attempt(self, password, username='analyst', ip='192.0.2.10'):
        return self.client.post(self.url, {'username': username, 'password': password}, REMOTE_ADDR=ip)

    def test_locked_on_fifth_failure_then_even_correct_password_refused(self):
        for _ in range(4):
            self.assertEqual(self.attempt('wrong-password').status_code, 200)
        self.assertEqual(self.attempt('wrong-password').status_code, 429)  # 5th failure triggers the lockout
        response = self.attempt(TEST_PASSWORD)
        self.assertEqual(response.status_code, 429)
        self.assertContains(response, 'Too many sign-in attempts', status_code=429)
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_lockout_is_per_username_and_ip(self):
        make_user('other', ANALYST)
        for _ in range(5):
            self.attempt('wrong-password')
        # Same IP, different account: not locked.
        self.assertEqual(self.attempt(TEST_PASSWORD, username='other').status_code, 302)
        self.client.logout()
        # Same account, different network: not locked, so an attacker can't lock out a real user.
        self.assertEqual(self.attempt(TEST_PASSWORD, ip='198.51.100.20').status_code, 302)

    def test_successful_login_resets_counter(self):
        for _ in range(4):
            self.attempt('wrong-password')
        self.assertEqual(self.attempt(TEST_PASSWORD).status_code, 302)
        self.client.logout()
        for _ in range(4):
            self.attempt('wrong-password')
        self.assertEqual(self.attempt(TEST_PASSWORD).status_code, 302)  # would be locked without the reset

    @override_settings(AXES_COOLOFF_TIME=timedelta(seconds=1))
    def test_lockout_expires(self):
        for _ in range(5):
            self.attempt('wrong-password')
        self.assertEqual(self.attempt(TEST_PASSWORD).status_code, 429)
        time.sleep(1.2)
        self.assertEqual(self.attempt(TEST_PASSWORD).status_code, 302)

    def test_attempts_recorded_for_review(self):
        from axes.models import AccessAttempt
        self.attempt('wrong-password')
        attempt = AccessAttempt.objects.get()
        self.assertEqual((attempt.username, attempt.ip_address, attempt.failures_since_start), ('analyst', '192.0.2.10', 1))
        self.assertNotIn('wrong-password', str(attempt.post_data))  # passwords are not stored


class ClientIPTests(TestCase):
    def request(self, remote='203.0.113.9', forwarded=None):
        meta = {'REMOTE_ADDR': remote}
        if forwarded is not None:
            meta['HTTP_X_FORWARDED_FOR'] = forwarded
        return RequestFactory().get('/', **meta)

    @override_settings(TRUSTED_PROXY_COUNT=0)
    def test_header_ignored_without_trusted_proxies(self):
        self.assertEqual(get_client_ip(self.request(forwarded='192.0.2.66')), '203.0.113.9')

    @override_settings(TRUSTED_PROXY_COUNT=1)
    def test_one_proxy_uses_rightmost_entry_not_spoofed_left_entries(self):
        # Client forged "1.2.3.4"; the proxy appended the real address on the right.
        self.assertEqual(get_client_ip(self.request(forwarded='1.2.3.4, 198.51.100.7')), '198.51.100.7')

    @override_settings(TRUSTED_PROXY_COUNT=2)
    def test_two_proxies(self):
        self.assertEqual(get_client_ip(self.request(forwarded='1.2.3.4, 198.51.100.7, 10.0.0.2')), '198.51.100.7')

    @override_settings(TRUSTED_PROXY_COUNT=2)
    def test_too_few_hops_or_garbage_falls_back_to_remote_addr(self):
        self.assertEqual(get_client_ip(self.request(forwarded='198.51.100.7')), '203.0.113.9')
        self.assertEqual(get_client_ip(self.request(forwarded='evil, nonsense')), '203.0.113.9')


class SharedCacheTests(TransactionTestCase):
    def test_cache_backend_is_postgresql(self):
        self.assertEqual(settings.CACHES['default']['BACKEND'], 'django.core.cache.backends.db.DatabaseCache')

    def test_abuseipdb_pause_visible_to_other_connections(self):
        """A pause set in one thread (its own DB connection) is seen by another, as across workers."""
        cache.clear()
        from django.db import connections

        def set_pause():
            abuseipdb._pause(300)
            connections.close_all()

        worker = threading.Thread(target=set_pause)
        worker.start(); worker.join()
        self.assertIsNotNone(abuseipdb.paused_until())
        cache.clear()


class SecurityHeaderTests(TestCase):
    def test_csp_header_has_strict_policy(self):
        self.client.force_login(make_user('viewer', VIEWER))
        response = self.client.get(reverse('monitor:dashboard'))
        header = response.get('Content-Security-Policy') or response.get('Content-Security-Policy-Report-Only')
        self.assertIsNotNone(header)
        for directive in ["default-src 'none'", "script-src 'self'", "style-src 'self'", "frame-ancestors 'none'",
                          "form-action 'self'", "base-uri 'none'"]:
            self.assertIn(directive, header)
        self.assertNotIn('unsafe-inline', header)

    def test_pages_have_no_inline_styles_or_scripts(self):
        from monitor.models import IPReputation
        IPReputation.objects.create(ip_address='8.8.8.8', abuse_confidence_score=40, checked_at=timezone_now())
        self.client.force_login(make_user('analyst', ANALYST))
        for url in [reverse('monitor:dashboard'), reverse('monitor:findings'), reverse('monitor:logs'),
                    reverse('monitor:upload_logs'), reverse('monitor:reports'),
                    reverse('monitor:ip_reputation') + '?ip=8.8.8.8', reverse('login'), reverse('register'),
                    reverse('register_done')]:
            with self.subTest(url=url):
                html = self.client.get(url).content.decode()
                self.assertNotIn('style="', html)
                self.assertNotIn('<script', html)

    def test_production_settings(self):
        result = run_settings({}, (
            "print([str(v) for v in s.SECURE_CSP['default-src']], s.SESSION_COOKIE_NAME, s.CSRF_COOKIE_NAME, "
            "s.STORAGES['staticfiles']['BACKEND'], s.SECURE_SSL_REDIRECT, s.SECURE_HSTS_SECONDS, "
            "s.DATA_UPLOAD_MAX_MEMORY_SIZE, s.TRUSTED_PROXY_COUNT)"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), [
            "[\"'none'\"]", '__Secure-sessionid', '__Secure-csrftoken',
            'whitenoise.storage.CompressedManifestStaticFilesStorage', 'True', '31536000', '1048576', '0'])

    def test_whitenoise_directly_after_security_middleware(self):
        mw = settings.MIDDLEWARE
        self.assertEqual(mw.index('whitenoise.middleware.WhiteNoiseMiddleware'),
                         mw.index('django.middleware.security.SecurityMiddleware') + 1)
        self.assertEqual(mw[-1], 'axes.middleware.AxesMiddleware')
        self.assertEqual(settings.AUTHENTICATION_BACKENDS[0], 'axes.backends.AxesStandaloneBackend')


class DatabaseURLTests(TestCase):
    def test_database_url_parsed_with_ssl_and_health_checks(self):
        result = run_settings(
            {'DATABASE_URL': 'postgres://app_role:example-not-real@db.example.com:5432/nsm?sslmode=require'},
            "d = s.DATABASES['default']; print(d['ENGINE'], d['HOST'], d['NAME'], d['OPTIONS'].get('sslmode'), "
            "d['CONN_HEALTH_CHECKS'], d['CONN_MAX_AGE'])")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(),
                         ['django.db.backends.postgresql', 'db.example.com', 'nsm', 'require', 'True', '60'])

    def test_pooler_setting_disables_server_side_cursors(self):
        url = 'postgres://app_role:example-not-real@ep-x-pooler.example.com:5432/nsm?sslmode=require'
        on = run_settings({'DATABASE_URL': url, 'DB_DISABLE_SERVER_SIDE_CURSORS': 'True'},
                          "print(s.DATABASES['default']['DISABLE_SERVER_SIDE_CURSORS'])")
        off = run_settings({'DATABASE_URL': url}, "print(s.DATABASES['default']['DISABLE_SERVER_SIDE_CURSORS'])")
        self.assertEqual((on.stdout.strip(), off.stdout.strip()), ('True', 'False'), on.stderr + off.stderr)

    def test_non_postgres_database_url_rejected(self):
        result = run_settings({'DATABASE_URL': 'sqlite:///tmp/x.db'}, 'print(1)')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('must point to a PostgreSQL database', result.stderr)


def timezone_now():
    from django.utils import timezone
    return timezone.now()


class NeonAdminGuardTests(TestCase):
    """deploy/neon_admin.py must never let admin commands reach the local database or a pooled endpoint."""

    def setUp(self):
        import importlib.util
        import tempfile
        spec = importlib.util.spec_from_file_location('neon_admin', BASE_DIR / 'deploy' / 'neon_admin.py')
        self.guard = importlib.util.module_from_spec(spec); spec.loader.exec_module(self.guard)
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__('shutil').rmtree(self.tmp))

    def write(self, content, mode=0o600):
        path = self.tmp / '.env.neon-admin'
        path.write_text(content); path.chmod(mode)
        return path

    DIRECT = 'postgresql://neondb_owner:example-not-real@ep-cool-darkness-123456.us-east-2.aws.neon.tech/neondb?sslmode=require'

    def test_accepts_direct_neon_url_and_masks_it(self):
        target = self.guard.validate(self.DIRECT)
        self.assertIn('neon.tech', target)
        self.assertIn('role neondb_owner', target)
        self.assertNotIn('example-not-real', target)
        self.assertNotIn('ep-cool-darkness-123456', target)  # endpoint is masked

    def test_refuses_local_or_non_neon_databases(self):
        for url in ['postgres://nsm_user:x@localhost:5432/network_security_monitor?sslmode=require',
                    'postgres://u:x@127.0.0.1/db?sslmode=require', 'postgres://u:x@db.example.com/db?sslmode=require',
                    'postgres://u:x@neon.tech.evil.example.com/db?sslmode=require', 'sqlite:///db.sqlite3']:
            with self.subTest(url=url.split('@')[-1]), self.assertRaises(self.guard.GuardError):
                self.guard.validate(url)

    def test_refuses_pooled_endpoint_and_missing_ssl(self):
        with self.assertRaisesMessage(self.guard.GuardError, 'POOLED'):
            self.guard.validate(self.DIRECT.replace('-123456.', '-123456-pooler.'))
        with self.assertRaisesMessage(self.guard.GuardError, 'sslmode=require'):
            self.guard.validate(self.DIRECT.replace('?sslmode=require', ''))

    def test_env_file_must_exist_be_private_and_contain_url(self):
        with self.assertRaisesMessage(self.guard.GuardError, 'not found'):
            self.guard.read_database_url(self.tmp / 'missing')
        with self.assertRaisesMessage(self.guard.GuardError, 'chmod 600'):
            self.guard.read_database_url(self.write(f'DATABASE_URL={self.DIRECT}\n', mode=0o644))
        with self.assertRaisesMessage(self.guard.GuardError, 'no DATABASE_URL'):
            self.guard.read_database_url(self.write('OTHER=1\n'))
        self.assertEqual(self.guard.read_database_url(self.write(f'DATABASE_URL="{self.DIRECT}"\n')), self.DIRECT)

    def test_cli_check_never_prints_password_and_missing_file_fails(self):
        path = self.write(f'DATABASE_URL={self.DIRECT}\n')
        env = {**os.environ, 'NSM_ADMIN_ENV_FILE': str(path)}
        ok = subprocess.run([sys.executable, str(BASE_DIR / 'deploy' / 'neon_admin.py'), '--check'],
                            env=env, capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertNotIn('example-not-real', ok.stdout + ok.stderr)
        env['NSM_ADMIN_ENV_FILE'] = str(self.tmp / 'missing')
        bad = subprocess.run([sys.executable, str(BASE_DIR / 'deploy' / 'neon_admin.py'), 'migrate'],
                             env=env, capture_output=True, text=True)
        self.assertEqual(bad.returncode, 1)
        self.assertIn('not found', bad.stderr)


class ProxyDiagnosticTests(TestCase):
    """TEMPORARY: the gunicorn.conf.py diagnostic must never log secret values."""

    def test_diagnostic_logs_names_and_count_only(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('gconf', BASE_DIR / 'gunicorn.conf.py')
        gconf = importlib.util.module_from_spec(spec); spec.loader.exec_module(gconf)
        secrets_env = {'DATABASE_URL': 'postgres://u:SUPERSECRETPW@h/db', 'DJANGO_SECRET_KEY': 'SECRETKEYVALUE123',
                       'ABUSEIPDB_API_KEY': 'APIKEYVALUE456', 'DJANGO_CSRF_TRUSTED_ORIGINS': 'https://origin-value.example',
                       'DJANGO_TRUSTED_PROXY_COUNT': '3', 'MY_PROXY_TOKEN': 'PROXYSECRET789'}
        with mock.patch.dict(os.environ, secrets_env):
            line = gconf._proxy_env_diagnostic()
        for value in ['SUPERSECRETPW', 'SECRETKEYVALUE123', 'APIKEYVALUE456', 'origin-value', 'PROXYSECRET789']:
            self.assertNotIn(value, line)
        self.assertIn("'DJANGO_TRUSTED_PROXY_COUNT'", line)
        self.assertIn("'MY_PROXY_TOKEN'", line)             # names are shown...
        self.assertIn("raw='3'", line)                      # ...and only this one value

    def test_hidden_characters_in_names_are_visible(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('gconf', BASE_DIR / 'gunicorn.conf.py')
        gconf = importlib.util.module_from_spec(spec); spec.loader.exec_module(gconf)
        with mock.patch.dict(os.environ, {'DJANGO_TRUSTED_PROXY_COUNT​': '3'}, clear=False):
            os.environ.pop('DJANGO_TRUSTED_PROXY_COUNT', None)
            line = gconf._proxy_env_diagnostic()
        self.assertIn('\\u200b', line)
        self.assertIn('raw=MISSING', line)
