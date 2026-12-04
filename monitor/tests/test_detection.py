"""Detection rules, including false-positive scenarios."""

from .helpers import *  # noqa: F401,F403 - shared imports, constants and factories


class DetectionTestCase(TestCase):
    """Builds synthetic events directly so each test controls the exact pattern."""

    def setUp(self):
        self.upload = make_upload(sha='d' * 64)

    def add(self, seconds, src, dst, dst_port, action='ALLOW', bytes_sent=500, protocol='TCP'):
        return NetworkEvent.objects.create(
            upload=self.upload, timestamp=T0 + timedelta(seconds=seconds), src_ip=src, src_port=50000,
            dst_ip=dst, dst_port=dst_port, protocol=protocol, action=action, bytes_sent=bytes_sent)

    def detect(self, rule=None):
        created = run_detection(self.upload)
        return [f for f in created if rule is None or f.rule == rule]


class PortScanDetectionTests(DetectionTestCase):
    def test_fast_scan_detected_with_linked_events_and_times(self):
        events = [self.add(i * 10, SCANNER, SERVER, 1000 + i, action='DENY') for i in range(25)]  # 25 ports in 4 min
        [finding] = self.detect(Finding.Rule.PORT_SCAN)
        self.assertEqual((finding.risk_level, finding.source_ip, finding.destination_ip),
                         (Finding.Risk.HIGH, SCANNER, SERVER))
        self.assertEqual(finding.event_count, 25)
        self.assertEqual(set(finding.events.all()), set(events))
        self.assertEqual((finding.first_seen, finding.last_seen), (events[0].timestamp, events[-1].timestamp))
        self.assertEqual(finding.verdict, Finding.Verdict.SUSPECTED)
        self.assertIn('not a confirmed attack', finding.description)

    def test_exact_threshold_fires(self):
        for i in range(20):
            self.add(i, SCANNER, SERVER, 2000 + i, action='DENY')
        self.assertEqual(len(self.detect(Finding.Rule.PORT_SCAN)), 1)

    def test_false_positive_below_threshold(self):
        for i in range(19):
            self.add(i, SCANNER, SERVER, 2000 + i, action='DENY')
        self.assertEqual(self.detect(Finding.Rule.PORT_SCAN), [])

    def test_false_positive_slow_activity_outside_window(self):
        for i in range(30):  # 30 ports, but one every 20 minutes
            self.add(i * 1200, SCANNER, SERVER, 3000 + i)
        self.assertEqual(self.detect(Finding.Rule.PORT_SCAN), [])

    def test_false_positive_many_connections_to_one_port(self):
        for i in range(100):  # busy web client hitting 443 repeatedly
            self.add(i, WORKSTATION, REMOTE, 443)
        self.assertEqual(self.detect(Finding.Rule.PORT_SCAN), [])

    def test_false_positive_ports_spread_across_hosts(self):
        for i in range(25):  # 25 ports total, but only one per host
            self.add(i, WORKSTATION, f'203.0.113.{i + 1}', 4000 + i)
        self.assertEqual(self.detect(Finding.Rule.PORT_SCAN), [])

    def test_only_burst_events_are_linked(self):
        self.add(0, SCANNER, SERVER, 443)  # earlier, unrelated connection
        burst = [self.add(3600 + i, SCANNER, SERVER, 5000 + i, action='DROP') for i in range(20)]
        [finding] = self.detect(Finding.Rule.PORT_SCAN)
        self.assertEqual(set(finding.events.all()), set(burst))


class BruteForceDetectionTests(DetectionTestCase):
    def test_denied_ssh_attempts_are_critical(self):
        for i in range(25):
            self.add(i * 15, ATTACKER, SERVER, 22, action='DENY', bytes_sent=0)
        [finding] = self.detect(Finding.Rule.REPEATED_DENIED)
        self.assertEqual(finding.risk_level, Finding.Risk.CRITICAL)
        self.assertTrue(finding.title.startswith('Potential brute-force'))
        self.assertIn('does not show whether', finding.description)
        self.assertEqual(finding.event_count, 25)

    def test_non_admin_service_is_high(self):
        for i in range(20):
            self.add(i * 15, ATTACKER, SERVER, 8080, action='DROP')
        [finding] = self.detect(Finding.Rule.REPEATED_DENIED)
        self.assertEqual(finding.risk_level, Finding.Risk.HIGH)
        self.assertIn('Port(s): 8080 (HTTP alternate)', finding.description)

    def test_ssh_port_labelled_ssh(self):
        for i in range(20):
            self.add(i * 15, ATTACKER, SERVER, 22, action='DENY')
        [finding] = self.detect(Finding.Rule.REPEATED_DENIED)
        self.assertIn('Port(s): 22 (SSH)', finding.description)
        self.assertNotIn('(service)', finding.description)

    def test_unlisted_port_labelled_unknown_service(self):
        for i in range(20):
            self.add(i * 15, ATTACKER, SERVER, 40000, action='DENY')
        [finding] = self.detect(Finding.Rule.REPEATED_DENIED)
        self.assertIn('Port(s): 40000 (unknown service)', finding.description)

    def test_label_fix_leaves_thresholds_and_sensitive_ports_unchanged(self):
        from monitor.detection import get_config
        cfg = get_config()
        self.assertEqual((cfg['BRUTE_FORCE_MIN_ATTEMPTS'], cfg['BRUTE_FORCE_WINDOW_MINUTES'],
                          cfg['PORT_SCAN_MIN_PORTS'], cfg['PORT_SCAN_WINDOW_MINUTES'],
                          cfg['LARGE_TRANSFER_MIN_BYTES'], cfg['LARGE_TRANSFER_WINDOW_MINUTES']),
                         (20, 10, 20, 5, 500_000_000, 60))
        self.assertNotIn(22, cfg['SENSITIVE_PORTS'])  # allowed SSH is still not flagged as sensitive
        self.assertEqual(cfg['BRUTE_FORCE_CRITICAL_PORTS'], [22, 3389])

    def test_false_positive_allowed_connections(self):
        for i in range(50):  # a legitimate admin's SSH sessions
            self.add(i * 10, WORKSTATION, SERVER, 22, action='ALLOW')
        self.assertEqual(self.detect(Finding.Rule.REPEATED_DENIED), [])

    def test_false_positive_denials_spread_over_hours(self):
        for i in range(30):  # one denied attempt every 30 minutes
            self.add(i * 1800, ATTACKER, SERVER, 22, action='DENY')
        self.assertEqual(self.detect(Finding.Rule.REPEATED_DENIED), [])

    def test_port_scan_does_not_also_trigger_brute_force(self):
        for i in range(40):
            self.add(i, SCANNER, SERVER, 6000 + i, action='DENY')
        rules = {f.rule for f in self.detect()}
        self.assertIn(Finding.Rule.PORT_SCAN, rules)
        self.assertNotIn(Finding.Rule.REPEATED_DENIED, rules)


class SensitivePortDetectionTests(DetectionTestCase):
    def test_external_rdp_access_is_high(self):
        for i in range(3):
            self.add(i * 60, EXTERNAL_HOST, '10.10.0.12', 3389)
        [finding] = self.detect(Finding.Rule.SENSITIVE_PORT)
        self.assertEqual(finding.risk_level, Finding.Risk.HIGH)
        self.assertIn('external', finding.title)
        self.assertIn('RDP (3389)', finding.description)

    def test_internal_telnet_is_medium(self):
        self.add(0, WORKSTATION, '203.0.113.9', 23)
        [finding] = self.detect(Finding.Rule.SENSITIVE_PORT)
        self.assertEqual(finding.risk_level, Finding.Risk.MEDIUM)

    def test_multiple_services_from_one_source_make_one_finding(self):
        self.add(0, EXTERNAL_HOST, SERVER, 445)
        self.add(5, EXTERNAL_HOST, SERVER, 3306)
        [finding] = self.detect(Finding.Rule.SENSITIVE_PORT)
        self.assertIn('SMB (445)', finding.description)
        self.assertIn('MySQL (3306)', finding.description)

    def test_false_positive_blocked_attempt(self):
        self.add(0, EXTERNAL_HOST, SERVER, 3389, action='DENY')
        self.assertEqual(self.detect(Finding.Rule.SENSITIVE_PORT), [])

    def test_false_positive_ordinary_ports(self):
        for port in (80, 443, 53, 8080):
            self.add(0, EXTERNAL_HOST, SERVER, port)
        self.assertEqual(self.detect(Finding.Rule.SENSITIVE_PORT), [])


class LargeTransferDetectionTests(DetectionTestCase):
    def test_large_transfer_within_window(self):
        events = [self.add(i * 300, '10.10.0.15', REMOTE, 443, bytes_sent=150_000_000) for i in range(4)]
        [finding] = self.detect(Finding.Rule.LARGE_TRANSFER)
        self.assertEqual((finding.risk_level, finding.destination_ip), (Finding.Risk.HIGH, REMOTE))
        self.assertEqual(set(finding.events.all()), set(events))
        self.assertIn('600.0 MB', finding.description)

    def test_false_positive_below_threshold(self):
        for i in range(3):
            self.add(i * 60, '10.10.0.15', REMOTE, 443, bytes_sent=150_000_000)  # 450 MB
        self.assertEqual(self.detect(Finding.Rule.LARGE_TRANSFER), [])

    def test_false_positive_same_volume_spread_over_a_day(self):
        for i in range(6):  # 900 MB total, but 150 MB every 4 hours
            self.add(i * 4 * 3600, '10.10.0.15', REMOTE, 443, bytes_sent=150_000_000)
        self.assertEqual(self.detect(Finding.Rule.LARGE_TRANSFER), [])

    def test_false_positive_volume_split_across_destinations(self):
        for i in range(6):  # 900 MB in total, 150 MB to each of six hosts
            self.add(i, '10.10.0.15', f'203.0.113.{i + 1}', 443, bytes_sent=150_000_000)
        self.assertEqual(self.detect(Finding.Rule.LARGE_TRANSFER), [])

    def test_false_positive_denied_transfer(self):
        self.add(0, '10.10.0.15', REMOTE, 443, action='DENY', bytes_sent=900_000_000)
        self.assertEqual(self.detect(Finding.Rule.LARGE_TRANSFER), [])

    @override_settings(DETECTION={'LARGE_TRANSFER_WINDOW_MINUTES': 24 * 60})
    def test_window_is_configurable(self):
        for i in range(6):
            self.add(i * 4 * 3600, '10.10.0.15', REMOTE, 443, bytes_sent=150_000_000)
        self.assertEqual(len(self.detect(Finding.Rule.LARGE_TRANSFER)), 1)


class DetectionEngineTests(DetectionTestCase):
    @override_settings(DETECTION={'PORT_SCAN_MIN_PORTS': 5})
    def test_thresholds_are_configurable(self):
        for i in range(6):
            self.add(i, SCANNER, SERVER, 7000 + i, action='DENY')
        self.assertEqual(len(self.detect(Finding.Rule.PORT_SCAN)), 1)

    def test_rerun_creates_no_duplicates_and_preserves_analyst_changes(self):
        for i in range(25):
            self.add(i, SCANNER, SERVER, 1000 + i, action='DENY')
        [finding] = self.detect()
        finding.set_status('investigating', note='looking into it')
        self.assertEqual(self.detect(), [])
        self.assertEqual(Finding.objects.count(), 1)
        finding.refresh_from_db()
        self.assertEqual(finding.status, 'investigating')

    def test_no_events_no_findings(self):
        self.assertEqual(self.detect(), [])

    def test_sample_lab_file_produces_exactly_the_planted_findings(self):
        data = (BASE_DIR / 'sample_data' / 'lab_network_logs.csv').read_bytes()
        upload = import_log_csv(SimpleUploadedFile('lab_network_logs.csv', data))
        found = {(f.rule, f.source_ip, f.get_risk_level_display()) for f in upload.findings.all()}
        self.assertEqual(found, {
            ('port_scan', '198.51.100.66', 'High'),
            ('repeated_denied', '203.0.113.45', 'Critical'),
            ('sensitive_port', '192.0.2.77', 'High'),
            ('sensitive_port', '10.10.0.20', 'Medium'),
            ('large_transfer', '10.10.0.15', 'High'),
        })
        self.assertFalse(upload.findings.filter(verdict=Finding.Verdict.CONFIRMED).exists())

    def test_import_without_detection(self):
        upload = import_log_csv(csv_file(GOOD_ROW), detect=False)
        self.assertEqual(upload.findings.count(), 0)
