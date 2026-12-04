"""Page rendering, dashboard data, findings list/filters, and the detail page."""

from .helpers import *  # noqa: F401,F403 - shared imports, constants and factories


class PageTests(TestCase):
    pages = ['dashboard', 'logs', 'findings', 'ip_reputation', 'reports']

    def setUp(self):
        self.client.force_login(make_user('analyst', ANALYST))

    def test_pages_render(self):
        for name in self.pages + ['upload_logs']:
            with self.subTest(page=name):
                response = self.client.get(reverse(f'monitor:{name}'))
                self.assertEqual(response.status_code, 200)
                self.assertTemplateUsed(response, 'base.html')

    def test_navigation_links_present(self):
        response = self.client.get(reverse('monitor:dashboard'))
        for name in self.pages:
            self.assertContains(response, f'href="{reverse(f"monitor:{name}")}"')
        self.assertContains(response, 'Log out')

    def test_dashboard_shows_risk_levels_and_empty_state(self):
        response = self.client.get(reverse('monitor:dashboard'))
        for level in ['Critical', 'High', 'Medium', 'Low']:
            self.assertContains(response, level)
        self.assertContains(response, 'No open findings')


class FindingViewTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.upload = import_log_csv(sample_file())
        cls.viewer = make_user('viewer', VIEWER)

    def setUp(self):
        self.client.force_login(self.viewer)

    def count(self, **params):
        return self.client.get(reverse('monitor:findings'), params).context['page'].paginator.count

    def test_dashboard_shows_real_counts(self):
        response = self.client.get(reverse('monitor:dashboard'))
        stats = {s['label']: s['value'] for s in response.context['stats']}
        self.assertEqual(stats['Log Events Ingested'], self.upload.imported_rows)
        self.assertEqual(stats['Open Findings'], 5)
        self.assertEqual(stats['Open Critical / High'], 4)
        self.assertEqual(stats['Confirmed Attacks'], 0)
        self.assertContains(response, 'Potential brute-force attempt from 203.0.113.45')

    def test_findings_list_and_filters(self):
        self.assertEqual(self.count(), 5)
        self.assertEqual(self.count(risk=4), 1)
        self.assertEqual(self.count(rule='sensitive_port'), 2)
        self.assertEqual(self.count(q='198.51.100'), 1)
        self.assertEqual(self.count(q='brute'), 1)
        self.assertEqual(self.count(verdict='confirmed'), 0)
        self.assertEqual(self.count(status='active', risk=3), 3)
        # Invalid filter values are ignored rather than causing errors.
        self.assertEqual(self.count(risk='abc', status='x', date_from='not-a-date'), 5)

    def test_date_range_filter(self):
        # Sample activity is on 2026-12-01 (UTC).
        self.assertEqual(self.count(date_from='2026-12-01', date_to='2026-12-01'), 5)
        self.assertEqual(self.count(date_from='2026-12-02'), 0)
        self.assertEqual(self.count(date_to='2026-11-30'), 0)

    def test_detail_shows_severity_ips_times_and_evidence(self):
        finding = Finding.objects.get(rule='port_scan')
        response = self.client.get(reverse('monitor:finding_detail', args=[finding.pk]))
        self.assertContains(response, 'Suspicious activity: not confirmed')
        self.assertContains(response, 'risk-high')
        self.assertContains(response, '198.51.100.66')
        self.assertContains(response, '10.10.0.5')
        self.assertContains(response, finding.first_seen.strftime('%Y-%m-%d %H:%M:%S'))
        self.assertContains(response, finding.last_seen.strftime('%Y-%m-%d %H:%M:%S'))
        self.assertEqual(len(response.context['events']), 40)

    def test_viewer_sees_no_action_forms(self):
        finding = Finding.objects.first()
        response = self.client.get(reverse('monitor:finding_detail', args=[finding.pk]))
        self.assertNotContains(response, 'Save status')
        self.assertNotContains(response, 'Confirm attack</button>')

    def test_detail_404_for_missing_finding(self):
        self.assertEqual(self.client.get(reverse('monitor:finding_detail', args=[999999])).status_code, 404)

    def test_logs_page_lists_uploads(self):
        response = self.client.get(reverse('monitor:logs'))
        self.assertContains(response, 'lab_network_logs.csv')
        self.assertNotContains(response, 'Upload CSV')  # viewers cannot upload
