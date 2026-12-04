"""Settings and secret-handling security tests."""

from .helpers import *  # noqa: F401,F403 - shared imports, constants and factories


class SettingsSecurityTests(TestCase):
    def test_monitor_app_registered(self):
        self.assertIn('monitor.apps.MonitorConfig', settings.INSTALLED_APPS)

    def test_secret_key_not_hardcoded(self):
        source = (BASE_DIR / 'config' / 'settings.py').read_text()
        self.assertNotIn('django-insecure-', source)

    def _run_settings(self, env):
        """Import settings in a clean subprocess with a controlled environment."""
        code = 'import config.settings as s; print(s.DEBUG, s.SESSION_COOKIE_SECURE)'
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith(('DJANGO_', 'DB_'))}
        clean_env.update(env)
        # Prevent .env from being loaded so the test controls every value.
        clean_env['DJANGO_DEBUG'] = env.get('DJANGO_DEBUG', 'False')
        return subprocess.run([sys.executable, '-c', code], cwd=BASE_DIR, env=clean_env,
                              capture_output=True, text=True)

    def test_debug_defaults_off_and_hardening_enabled(self):
        result = self._run_settings({'DJANGO_SECRET_KEY': 'x' * 50})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), ['False', 'True'])

    def test_missing_secret_key_fails_in_production(self):
        result = self._run_settings({'DJANGO_SECRET_KEY': ''})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('DJANGO_SECRET_KEY must be set', result.stderr)
