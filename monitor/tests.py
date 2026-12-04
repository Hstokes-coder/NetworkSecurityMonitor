import os
import subprocess
import sys
from pathlib import Path

from django.conf import settings
from django.test import TestCase
from django.urls import reverse

BASE_DIR = Path(settings.BASE_DIR)


class PageTests(TestCase):
    pages = ['dashboard', 'logs', 'findings', 'ip_reputation', 'reports']

    def test_pages_render(self):
        for name in self.pages:
            with self.subTest(page=name):
                response = self.client.get(reverse(f'monitor:{name}'))
                self.assertEqual(response.status_code, 200)
                self.assertTemplateUsed(response, 'base.html')

    def test_navigation_links_present(self):
        response = self.client.get(reverse('monitor:dashboard'))
        for name in self.pages:
            self.assertContains(response, f'href="{reverse(f"monitor:{name}")}"')

    def test_dashboard_shows_risk_levels_and_empty_state(self):
        response = self.client.get(reverse('monitor:dashboard'))
        for level in ['Critical', 'High', 'Medium', 'Low']:
            self.assertContains(response, level)
        self.assertContains(response, 'No findings yet')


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


# ---------------------------------------------------------------------------
# Phase 2: models
# ---------------------------------------------------------------------------

from datetime import datetime, timezone as dt_timezone  # noqa: E402

from django.contrib.auth import get_user_model  # noqa: E402
from django.db import IntegrityError, transaction  # noqa: E402

from .models import Finding, FindingStatusChange, LogUpload, NetworkEvent  # noqa: E402

# RFC 5737 documentation ranges only — never real hosts.
LAB_SRC = '203.0.113.10'
LAB_DST = '192.0.2.20'


def make_upload(sha='a' * 64, **kwargs):
    return LogUpload.objects.create(original_filename='lab.csv', sha256=sha, size_bytes=100, **kwargs)


class ModelTests(TestCase):
    def setUp(self):
        self.upload = make_upload()
        self.ts = datetime(2026, 12, 1, 12, 0, tzinfo=dt_timezone.utc)

    def make_event(self, **kwargs):
        defaults = dict(upload=self.upload, timestamp=self.ts, src_ip=LAB_SRC, src_port=50000,
                        dst_ip=LAB_DST, dst_port=22, protocol='TCP', action='DENY')
        defaults.update(kwargs)
        return NetworkEvent.objects.create(**defaults)

    def test_duplicate_upload_fingerprint_rejected(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            make_upload()

    def test_port_out_of_range_rejected(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            self.make_event(dst_port=70000)

    def test_events_cascade_with_upload(self):
        self.make_event()
        self.upload.delete()
        self.assertEqual(NetworkEvent.objects.count(), 0)

    def test_findings_order_by_severity(self):
        Finding.objects.create(title='low', description='', risk_level=Finding.Risk.LOW)
        Finding.objects.create(title='crit', description='', risk_level=Finding.Risk.CRITICAL)
        Finding.objects.create(title='med', description='', risk_level=Finding.Risk.MEDIUM)
        self.assertEqual([f.title for f in Finding.objects.all()], ['crit', 'med', 'low'])

    def test_detection_rule_fires_once_per_source_per_upload(self):
        kwargs = dict(title='scan', description='', rule=Finding.Rule.PORT_SCAN, source_ip=LAB_SRC, upload=self.upload)
        Finding.objects.create(**kwargs)
        with self.assertRaises(IntegrityError), transaction.atomic():
            Finding.objects.create(**kwargs)

    def test_set_status_records_audit_trail(self):
        user = get_user_model().objects.create_user('analyst', password='unused-test-pw-123')
        finding = Finding.objects.create(title='t', description='')
        change = finding.set_status('investigating', user=user, note='triaging')
        self.assertEqual(change.old_status, 'open')
        self.assertEqual(change.changed_by, user)
        self.assertIsNone(finding.resolved_at)

        finding.set_status(Finding.Status.RESOLVED, actor='mcp-agent', note='blocked at firewall')
        finding.refresh_from_db()
        self.assertEqual(finding.status, 'resolved')
        self.assertIsNotNone(finding.resolved_at)
        self.assertFalse(finding.is_open)
        self.assertEqual(FindingStatusChange.objects.filter(finding=finding).count(), 2)
        self.assertEqual(finding.status_history.first().actor, 'mcp-agent')

    def test_set_status_noop_and_invalid(self):
        finding = Finding.objects.create(title='t', description='')
        self.assertIsNone(finding.set_status('open'))
        with self.assertRaises(ValueError):
            finding.set_status('deleted')
        self.assertEqual(finding.status_history.count(), 0)

    def test_reopening_clears_resolved_at(self):
        finding = Finding.objects.create(title='t', description='')
        finding.set_status('false_positive')
        finding.set_status('open')
        self.assertIsNone(finding.resolved_at)


# ---------------------------------------------------------------------------
# Phase 2: CSV parser
# ---------------------------------------------------------------------------

from django.core.files.uploadedfile import SimpleUploadedFile  # noqa: E402
from django.test import override_settings  # noqa: E402

from .parsers import LogImportError, import_log_csv, parse_csv_text  # noqa: E402

HEADER = 'timestamp,src_ip,src_port,dst_ip,dst_port,protocol,action,bytes_sent\n'
GOOD_ROW = '2026-12-01T09:00:00Z,203.0.113.10,51000,192.0.2.20,443,TCP,ALLOW,1200\n'


def csv_file(body, name='lab.csv', header=HEADER):
    return SimpleUploadedFile(name, (header + body).encode('utf-8'), content_type='text/csv')


class ParserTests(TestCase):
    def test_valid_file_imports_all_rows(self):
        upload = import_log_csv(csv_file(GOOD_ROW * 3))
        self.assertEqual(upload.status, LogUpload.Status.PROCESSED)
        self.assertEqual((upload.total_rows, upload.imported_rows, upload.rejected_rows), (3, 3, 0))
        event = upload.events.first()
        self.assertEqual((event.src_ip, event.dst_port, event.protocol, event.action), (LAB_SRC, 443, 'TCP', 'ALLOW'))
        self.assertEqual(event.timestamp.utcoffset().total_seconds(), 0)

    def test_sample_lab_files_import(self):
        sample_dir = BASE_DIR / 'sample_data'
        good = import_log_csv(SimpleUploadedFile('lab_network_logs.csv', (sample_dir / 'lab_network_logs.csv').read_bytes()))
        self.assertEqual(good.status, LogUpload.Status.PROCESSED)
        self.assertGreater(good.imported_rows, 300)
        bad = import_log_csv(SimpleUploadedFile('errors.csv', (sample_dir / 'lab_network_logs_with_errors.csv').read_bytes()))
        self.assertEqual(bad.status, LogUpload.Status.PARTIAL)
        self.assertEqual((bad.imported_rows, bad.rejected_rows), (2, 5))

    def test_invalid_rows_reported_with_line_numbers(self):
        body = (GOOD_ROW
                + '2026-12-01T09:00:00Z,10.0.0.999,1,192.0.2.20,443,TCP,ALLOW,1\n'
                + 'not-a-date,203.0.113.10,1,192.0.2.20,443,TCP,ALLOW,1\n'
                + '2026-12-01T09:00:00Z,203.0.113.10,1,192.0.2.20,70000,TCP,ALLOW,1\n'
                + '2026-12-01T09:00:00Z,203.0.113.10,1,192.0.2.20,²,TCP,ALLOW,1\n'
                + '2026-12-01T09:00:00Z,203.0.113.10,1,192.0.2.20,443,SCTP,ALLOW,1\n'
                + '2026-12-01T09:00:00Z,203.0.113.10,1,192.0.2.20,443,TCP,ALLOW,99999999999999999999\n')
        upload = import_log_csv(csv_file(body))
        self.assertEqual(upload.status, LogUpload.Status.PARTIAL)
        self.assertEqual((upload.imported_rows, upload.rejected_rows), (1, 6))
        self.assertTrue(upload.errors[0].startswith('Line 3: invalid src_ip'))
        self.assertIn('Line 4: invalid timestamp', upload.errors[1])
        self.assertIn('dst_port must be', upload.errors[2])

    def test_all_rows_invalid_marks_failed(self):
        upload = import_log_csv(csv_file('bad,bad,1,bad,1,TCP,ALLOW,1\n'))
        self.assertEqual(upload.status, LogUpload.Status.FAILED)
        self.assertEqual(upload.events.count(), 0)

    def test_aliases_optional_fields_and_case_insensitive_header(self):
        header = 'Timestamp, SRC_IP ,dst_ip,dst_port,Protocol,Action\n'
        upload = import_log_csv(csv_file('2026-12-01 09:00:00,203.0.113.10,192.0.2.20,53,udp,accept\n', header=header))
        event = upload.events.get()
        self.assertEqual((event.protocol, event.action, event.src_port, event.bytes_sent), ('UDP', 'ALLOW', None, 0))
        self.assertEqual(event.timestamp.utcoffset().total_seconds(), 0)  # naive → UTC

    def test_utf8_bom_and_blank_lines_tolerated(self):
        data = ('﻿' + HEADER + GOOD_ROW + '\n,,,,,,,\n').encode('utf-8')
        upload = import_log_csv(SimpleUploadedFile('excel.csv', data))
        self.assertEqual(upload.total_rows, 1)

    def test_file_level_rejections(self):
        cases = {
            'wrong extension': (csv_file(GOOD_ROW, name='lab.xlsx'), 'Only .csv'),
            'missing columns': (csv_file('x,y\n', header='timestamp,src_ip\n'), 'Missing required column(s): dst_ip'),
            'empty file': (SimpleUploadedFile('e.csv', b''), 'empty'),
            'header only': (csv_file(''), 'no data rows'),
            'not utf-8': (SimpleUploadedFile('l.csv', HEADER.encode() + b'\xff\xfe\x00bad'), 'UTF-8'),
            'binary': (SimpleUploadedFile('l.csv', HEADER.encode() + b'\x00\x01'), 'binary'),
        }
        for label, (upload_file, message) in cases.items():
            with self.subTest(label):
                with self.assertRaisesMessage(LogImportError, message):
                    import_log_csv(upload_file)
        self.assertEqual(LogUpload.objects.count(), 0)

    @override_settings(MAX_LOG_UPLOAD_SIZE=100)
    def test_oversized_file_rejected(self):
        with self.assertRaisesMessage(LogImportError, 'too large'):
            import_log_csv(csv_file(GOOD_ROW * 5))

    def test_duplicate_file_rejected(self):
        import_log_csv(csv_file(GOOD_ROW, name='first.csv'))
        with self.assertRaisesMessage(LogImportError, 'already imported as "first.csv"'):
            import_log_csv(csv_file(GOOD_ROW, name='renamed.csv'))

    def test_path_components_stripped_from_filename(self):
        upload = import_log_csv(csv_file(GOOD_ROW, name='../../etc/lab.csv'))
        self.assertEqual(upload.original_filename, 'lab.csv')

    def test_error_list_is_capped(self):
        result = parse_csv_text(HEADER + 'bad,row,1,x,1,TCP,ALLOW,1\n' * 80)
        self.assertEqual(len(result.errors), 80)
        upload = import_log_csv(csv_file('bad,row,1,x,1,TCP,ALLOW,1\n' * 80))
        self.assertEqual(len(upload.errors), LogUpload.MAX_STORED_ERRORS)
        self.assertEqual(upload.rejected_rows, 80)
