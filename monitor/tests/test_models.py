"""Model constraints, ordering, and the status/verdict audit trail."""

from .helpers import *  # noqa: F401,F403 - shared imports, constants and factories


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


class VerdictTests(TestCase):
    def setUp(self):
        self.finding = Finding.objects.create(title='t', description='')

    def test_confirming_is_audited(self):
        self.finding.set_verdict('confirmed', actor='analyst-test', note='matched IOC')
        self.assertTrue(self.finding.is_confirmed)
        change = self.finding.status_history.get()
        self.assertEqual((change.old_verdict, change.new_verdict), ('suspected', 'confirmed'))

    def test_false_positive_withdraws_confirmation(self):
        self.finding.set_verdict('confirmed')
        self.finding.set_status('false_positive')
        self.assertEqual(self.finding.verdict, Finding.Verdict.SUSPECTED)

    def test_cannot_confirm_false_positive(self):
        self.finding.set_status('false_positive')
        with self.assertRaises(ValueError):
            self.finding.set_verdict('confirmed')
