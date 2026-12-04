"""IP Reputation page, manual lookups, and integration with findings.

AbuseIPDB is mocked; the API URL points at a reserved `.invalid` domain.
"""

from unittest import mock

from django.core.cache import cache

from monitor import abuseipdb
from monitor.models import IPReputation

from .helpers import *  # noqa: F401,F403 - shared imports, constants and factories
from .test_abuseipdb import FAKE_KEY, PUBLIC_IP, api_response


@override_settings(ABUSEIPDB_API_KEY=FAKE_KEY, ABUSEIPDB_API_URL='https://abuseipdb.invalid/api/v2/check')
class IPReputationViewTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.viewer = make_user('viewer', VIEWER)
        cls.analyst = make_user('analyst', ANALYST)

    def setUp(self):
        cache.clear()
        patcher = mock.patch('monitor.abuseipdb.requests.get', return_value=api_response(score=88))
        self.get = patcher.start()
        self.addCleanup(patcher.stop)

    def lookup(self, user, ip, **extra):
        self.client.force_login(user)
        return self.client.post(reverse('monitor:ip_lookup'), {'ip': ip, **extra}, follow=True)

    def messages_text(self, response):
        return ' '.join(str(m) for m in response.context['messages'])


class IPReputationPageTests(IPReputationViewTestCase):
    def test_anonymous_redirected(self):
        for url in [reverse('monitor:ip_reputation'), reverse('monitor:ip_lookup')]:
            with self.subTest(url=url):
                self.assertEqual(self.client.get(url).status_code, 302)

    def test_user_without_role_forbidden(self):
        self.client.force_login(make_user('norole'))
        self.assertEqual(self.client.get(reverse('monitor:ip_reputation')).status_code, 403)

    def test_viewer_sees_cache_but_cannot_spend_quota(self):
        IPReputation.objects.create(ip_address=PUBLIC_IP, abuse_confidence_score=60, checked_at=timezone_now())
        self.client.force_login(self.viewer)
        response = self.client.get(reverse('monitor:ip_reputation'), {'ip': PUBLIC_IP})
        self.assertContains(response, 'Abuse confidence: Medium')
        self.assertContains(response, 'Analysts can run new lookups')
        self.assertNotContains(response, 'Check reputation</button>')
        self.assertEqual(self.client.post(reverse('monitor:ip_lookup'), {'ip': PUBLIC_IP}).status_code, 403)
        self.get.assert_not_called()

    def test_lookup_endpoint_rejects_get(self):
        self.client.force_login(self.analyst)
        self.assertEqual(self.client.get(reverse('monitor:ip_lookup')).status_code, 405)

    def test_analyst_lookup_stores_result_and_shows_card(self):
        response = self.lookup(self.analyst, PUBLIC_IP)
        self.assertRedirects(response, f"{reverse('monitor:ip_reputation')}?ip={PUBLIC_IP}")
        self.assertIn('Checked 8.8.8.8: 88% abuse confidence (High)', self.messages_text(response))
        self.assertContains(response, 'Abuse confidence: High')
        self.assertContains(response, 'not proof of malicious activity')
        self.assertEqual(IPReputation.objects.get().checked_by, self.analyst)

    def test_second_lookup_uses_cache_until_refresh_requested(self):
        self.lookup(self.analyst, PUBLIC_IP)
        response = self.lookup(self.analyst, PUBLIC_IP)
        self.assertIn('Cached result', self.messages_text(response))
        self.assertEqual(self.get.call_count, 1)
        self.lookup(self.analyst, PUBLIC_IP, refresh='on')
        self.assertEqual(self.get.call_count, 2)

    def test_private_address_not_sent(self):
        response = self.lookup(self.analyst, '10.10.0.5')
        self.assertIn('not sent to AbuseIPDB', self.messages_text(response))
        self.get.assert_not_called()

    def test_invalid_address(self):
        response = self.lookup(self.analyst, 'not-an-ip')
        self.assertIn('not a valid IPv4 or IPv6 address', self.messages_text(response))
        self.client.force_login(self.viewer)
        response = self.client.get(reverse('monitor:ip_reputation'), {'ip': '<script>'})
        self.assertNotContains(response, '<script>')
        self.get.assert_not_called()

    @override_settings(ABUSEIPDB_API_KEY='')
    def test_not_configured_banner_and_message(self):
        response = self.lookup(self.analyst, PUBLIC_IP)
        self.assertIn('not configured', self.messages_text(response))
        self.assertContains(response, 'AbuseIPDB is not configured')
        self.get.assert_not_called()

    def test_rate_limit_message_and_banner(self):
        self.get.return_value = api_response(status=429, headers={'Retry-After': '300'})
        response = self.lookup(self.analyst, PUBLIC_IP)
        self.assertIn('rate limit', self.messages_text(response).lower())
        self.assertContains(response, 'Rate limit reached')

    def test_api_key_never_rendered(self):
        self.get.return_value = api_response(status=401)
        response = self.lookup(self.analyst, PUBLIC_IP)
        self.assertNotContains(response, FAKE_KEY)
        self.assertIn('rejected the API key', self.messages_text(response))

    def test_cached_list_and_search(self):
        IPReputation.objects.create(ip_address=PUBLIC_IP, abuse_confidence_score=0, isp='Google LLC',
                                    country_code='US', total_reports=243, is_whitelisted=True,
                                    checked_at=timezone_now())
        IPReputation.objects.create(ip_address='1.1.1.1', abuse_confidence_score=5, isp='Cloudflare',
                                    checked_at=timezone_now())
        self.client.force_login(self.viewer)
        url = reverse('monitor:ip_reputation')
        self.assertEqual(self.client.get(url).context['page'].paginator.count, 2)
        self.assertEqual(self.client.get(url, {'q': 'google'}).context['page'].paginator.count, 1)
        response = self.client.get(url, {'ip': PUBLIC_IP})
        # A zero score is labelled "None", not "No reports", since allowlisted IPs can have many reports.
        self.assertContains(response, 'Abuse confidence: None')
        self.assertContains(response, '243 reports')
        self.assertContains(response, 'Yes (score suppressed)')

    # --- Redirect after lookup (regression tests for CodeQL py/url-redirection #3, #4) ---------------

    def lookup_redirect(self, **extra):
        self.client.force_login(self.analyst)
        return self.client.post(reverse('monitor:ip_lookup'), {'ip': PUBLIC_IP, **extra})

    def test_return_finding_id_redirects_to_server_built_finding_url(self):
        finding = Finding.objects.create(title='t', description='', source_ip=PUBLIC_IP)
        response = self.lookup_redirect(return_finding=str(finding.pk))
        self.assertRedirects(response, reverse('monitor:finding_detail', args=[finding.pk]))

    def test_default_redirect_is_fixed_page_with_encoded_ip(self):
        self.assertRedirects(self.lookup_redirect(), f"{reverse('monitor:ip_reputation')}?ip={PUBLIC_IP}")

    def test_user_supplied_next_url_is_never_followed(self):
        """The old `next` parameter is ignored entirely: external, protocol-relative and
        even same-site paths can no longer steer the redirect."""
        fixed = f"{reverse('monitor:ip_reputation')}?ip={PUBLIC_IP}"
        for target in ['https://evil.example.com/', '//evil.example.com/', '/\\evil.example.com',
                       'javascript:alert(1)', '/admin/', reverse('monitor:dashboard')]:
            with self.subTest(target=target):
                response = self.lookup_redirect(next=target)
                self.assertEqual(response['Location'], fixed)

    def test_invalid_return_finding_values_fall_back_to_fixed_page(self):
        fixed = f"{reverse('monitor:ip_reputation')}?ip={PUBLIC_IP}"
        for value in ['999999', '0', '-1', 'abc', '1.5', '١', 'https://evil.example.com/', '//evil.example.com',
                      '/findings/1/', '1/../../admin', ' 1', '']:
            with self.subTest(value=value):
                self.assertEqual(self.lookup_redirect(return_finding=value)['Location'], fixed)

    def test_redirect_is_always_a_relative_site_path(self):
        finding = Finding.objects.create(title='t', description='', source_ip=PUBLIC_IP)
        for extra in [{}, {'return_finding': str(finding.pk)}, {'return_finding': 'evil'},
                      {'next': 'https://evil.example.com/'}]:
            with self.subTest(extra=extra):
                location = self.lookup_redirect(**extra)['Location']
                self.assertTrue(location.startswith('/') and not location.startswith('//'), location)

    def test_invalid_ip_with_return_finding_still_returns_to_finding(self):
        finding = Finding.objects.create(title='t', description='', source_ip=PUBLIC_IP)
        self.client.force_login(self.analyst)
        response = self.client.post(reverse('monitor:ip_lookup'), {'ip': 'not-an-ip', 'return_finding': str(finding.pk)})
        self.assertRedirects(response, reverse('monitor:finding_detail', args=[finding.pk]), fetch_redirect_response=False)
        self.get.assert_not_called()


class FindingReputationIntegrationTests(IPReputationViewTestCase):
    def setUp(self):
        super().setUp()
        self.public = Finding.objects.create(title='Possible port scan', description='', source_ip=PUBLIC_IP,
                                             destination_ip='10.10.0.5', risk_level=Finding.Risk.HIGH)
        self.lab = Finding.objects.create(title='Lab finding', description='', source_ip='203.0.113.45')

    def detail(self, user, finding):
        self.client.force_login(user)
        return self.client.get(reverse('monitor:finding_detail', args=[finding.pk]))

    def test_detail_offers_manual_check_for_public_source(self):
        response = self.detail(self.analyst, self.public)
        self.assertContains(response, 'IP reputation (AbuseIPDB)')
        self.assertContains(response, 'Not checked yet')
        self.assertContains(response, 'Check reputation</button>')
        # The private destination is shown but never offered for lookup.
        self.assertContains(response, 'It is not sent to AbuseIPDB')
        self.get.assert_not_called()  # viewing a finding never triggers a lookup

    def test_finding_page_form_sends_finding_id_not_url(self):
        html = self.detail(self.analyst, self.public).content.decode()
        self.assertIn(f'name="return_finding" value="{self.public.pk}"', html)
        self.assertNotIn('name="next"', html)

    def test_check_from_finding_returns_to_finding_with_score(self):
        detail = reverse('monitor:finding_detail', args=[self.public.pk])
        response = self.lookup(self.analyst, PUBLIC_IP, return_finding=str(self.public.pk))
        self.assertRedirects(response, detail)
        self.assertContains(response, 'Abuse confidence: High')
        self.assertContains(response, 'Refresh reputation</button>')

    def test_viewer_sees_cached_score_but_no_check_button(self):
        IPReputation.objects.create(ip_address=PUBLIC_IP, abuse_confidence_score=30, checked_at=timezone_now())
        response = self.detail(self.viewer, self.public)
        self.assertContains(response, 'Abuse confidence: Medium')
        self.assertNotContains(response, 'reputation</button>')

    def test_documentation_source_not_offered(self):
        response = self.detail(self.analyst, self.lab)
        self.assertContains(response, 'It is not sent to AbuseIPDB')
        self.assertNotContains(response, 'Check reputation</button>')

    def test_panel_hidden_without_reputation_permission(self):
        user = make_user('limited')
        user.user_permissions.add(Permission.objects.get(codename='view_finding'))
        response = self.detail(user, self.public)
        self.assertNotContains(response, 'IP reputation (AbuseIPDB)')

    def test_findings_list_shows_source_reputation(self):
        IPReputation.objects.create(ip_address=PUBLIC_IP, abuse_confidence_score=88, checked_at=timezone_now())
        self.client.force_login(self.viewer)
        response = self.client.get(reverse('monitor:findings'))
        self.assertContains(response, 'class="rep rep-high"')
        self.assertContains(response, '88%')
        self.assertContains(response, 'title="Private or documentation address">n/a')

    def test_upload_never_triggers_lookups(self):
        self.client.force_login(self.analyst)
        self.client.post(reverse('monitor:upload_logs'), {'file': sample_file(), 'authorized': 'on'})
        self.assertEqual(Finding.objects.filter(upload__isnull=False).count(), 5)
        self.get.assert_not_called()


def timezone_now():
    from django.utils import timezone
    return timezone.now()
