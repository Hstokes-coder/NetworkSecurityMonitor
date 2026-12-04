"""AbuseIPDB client: validation, caching, rate limiting, and error handling.

No test contacts AbuseIPDB. `requests.get` is replaced with a mock, and the API
URL is pointed at a reserved `.invalid` domain as a second safeguard.
The public addresses below appear only inside mocked responses.
"""

import time
from unittest import mock

from django.core.cache import cache

import requests

from monitor import abuseipdb
from monitor.models import IPReputation

from .helpers import *  # noqa: F401,F403 - shared imports, constants and factories

FAKE_KEY = 'test-key-not-real-0123456789'
PUBLIC_IP = '8.8.8.8'
PUBLIC_IPV6 = '2606:4700:4700::1111'


def api_response(status=200, score=42, headers=None, json_data=None, ip=PUBLIC_IP):
    response = mock.Mock(status_code=status, headers=headers or {})
    payload = json_data if json_data is not None else {'data': {
        'ipAddress': ip, 'isPublic': True, 'abuseConfidenceScore': score, 'countryCode': 'US',
        'usageType': 'Data Center/Web Hosting/Transit', 'isp': 'Example ISP', 'domain': 'example.net',
        'isTor': False, 'isWhitelisted': False, 'totalReports': 17, 'numDistinctUsers': 5,
        'lastReportedAt': '2026-11-30T18:22:05+00:00',
    }}
    response.json.return_value = payload
    return response


@override_settings(ABUSEIPDB_API_KEY=FAKE_KEY, ABUSEIPDB_API_URL='https://abuseipdb.invalid/api/v2/check',
                   ABUSEIPDB_CACHE_HOURS=24)
class AbuseIPDBClientTests(TestCase):
    def setUp(self):
        cache.clear()
        patcher = mock.patch('monitor.abuseipdb.requests.get')
        self.get = patcher.start()
        self.addCleanup(patcher.stop)
        self.get.return_value = api_response()

    # --- address validation -------------------------------------------------

    def test_invalid_ip_rejected_without_request(self):
        for value in ['not-an-ip', '999.1.1.1', '', '10.0.0.1; DROP TABLE']:
            with self.subTest(value=value), self.assertRaises(abuseipdb.InvalidIP):
                abuseipdb.check_ip(value)
        self.get.assert_not_called()

    def test_non_public_addresses_never_sent(self):
        for ip in ['10.10.0.5', '192.168.1.1', '127.0.0.1', '169.254.1.1', '192.0.2.77',
                   '198.51.100.66', '203.0.113.45', '224.0.0.1', '2001:db8::1', 'fe80::1', '::1']:
            with self.subTest(ip=ip), self.assertRaises(abuseipdb.NonPublicIP):
                abuseipdb.check_ip(ip)
        self.get.assert_not_called()

    # --- successful lookups and caching ---------------------------------------

    def test_successful_lookup_is_stored(self):
        user = make_user('analyst', ANALYST)
        result = abuseipdb.check_ip(PUBLIC_IP, user=user)
        self.assertFalse(result.from_cache)
        rep = result.reputation
        self.assertEqual((rep.ip_address, rep.abuse_confidence_score, rep.total_reports, rep.country_code),
                         (PUBLIC_IP, 42, 17, 'US'))
        self.assertEqual(rep.level, IPReputation.Level.MEDIUM)
        self.assertEqual(rep.checked_by, user)
        self.assertEqual(rep.last_reported_at.year, 2026)

    def test_request_parameters_and_auth_header(self):
        abuseipdb.check_ip(PUBLIC_IP)
        kwargs = self.get.call_args.kwargs
        self.assertEqual(kwargs['params'], {'ipAddress': PUBLIC_IP, 'maxAgeInDays': settings.ABUSEIPDB_MAX_AGE_DAYS})
        self.assertEqual(kwargs['headers']['Key'], FAKE_KEY)
        self.assertEqual(kwargs['timeout'], settings.ABUSEIPDB_TIMEOUT)

    def test_ipv6_normalized_and_checked(self):
        self.get.return_value = api_response(ip=PUBLIC_IPV6)
        result = abuseipdb.check_ip('2606:4700:4700:0:0:0:0:1111')
        self.assertEqual(result.reputation.ip_address, PUBLIC_IPV6)

    def test_fresh_cache_hit_makes_no_request(self):
        abuseipdb.check_ip(PUBLIC_IP)
        result = abuseipdb.check_ip(PUBLIC_IP)
        self.assertTrue(result.from_cache)
        self.assertEqual(self.get.call_count, 1)

    def test_expired_cache_is_refreshed(self):
        abuseipdb.check_ip(PUBLIC_IP)
        IPReputation.objects.update(checked_at=timezone_now() - timedelta(hours=25))
        self.get.return_value = api_response(score=90)
        result = abuseipdb.check_ip(PUBLIC_IP)
        self.assertFalse(result.from_cache)
        self.assertEqual(result.reputation.abuse_confidence_score, 90)
        self.assertEqual(IPReputation.objects.count(), 1)

    def test_force_refresh_bypasses_cache(self):
        abuseipdb.check_ip(PUBLIC_IP)
        abuseipdb.check_ip(PUBLIC_IP, force_refresh=True)
        self.assertEqual(self.get.call_count, 2)

    def test_score_levels(self):
        for score, level in [(0, 'none'), (1, 'low'), (24, 'low'), (25, 'medium'), (74, 'medium'), (75, 'high'), (100, 'high')]:
            with self.subTest(score=score):
                self.assertEqual(IPReputation(abuse_confidence_score=score).level, level)

    # --- configuration and errors ---------------------------------------------

    @override_settings(ABUSEIPDB_API_KEY='')
    def test_missing_key_raises_not_configured(self):
        with self.assertRaisesMessage(abuseipdb.NotConfigured, 'not configured'):
            abuseipdb.check_ip(PUBLIC_IP)
        self.get.assert_not_called()

    def test_rejected_key(self):
        self.get.return_value = api_response(status=401, json_data={'errors': [{'detail': 'Authentication failed'}]})
        with self.assertRaises(abuseipdb.NotConfigured) as ctx:
            abuseipdb.check_ip(PUBLIC_IP)
        self.assertNotIn(FAKE_KEY, str(ctx.exception))

    def test_api_rejects_address(self):
        self.get.return_value = api_response(status=422)
        with self.assertRaises(abuseipdb.InvalidIP):
            abuseipdb.check_ip(PUBLIC_IP)

    def test_server_error_timeout_and_connection_failure(self):
        cases = [
            (dict(return_value=api_response(status=503)), 'temporarily unavailable'),
            (dict(side_effect=requests.Timeout()), 'did not respond in time'),
            (dict(side_effect=requests.ConnectionError(f'failed with header Key={FAKE_KEY}')), 'Could not reach'),
        ]
        for config, message in cases:
            with self.subTest(message=message):
                self.get.reset_mock(return_value=True, side_effect=True)
                self.get.configure_mock(**config)
                with self.assertLogs('monitor.abuseipdb', level='WARNING') if 'reach' in message else nullcontext():
                    with self.assertRaisesMessage(abuseipdb.AbuseIPDBError, message) as ctx:
                        abuseipdb.check_ip(PUBLIC_IP)
                self.assertNotIn(FAKE_KEY, str(ctx.exception))

    def test_malformed_response(self):
        for payload in [{}, {'data': {}}, {'data': {'abuseConfidenceScore': 'high'}}]:
            with self.subTest(payload=payload):
                self.get.return_value = api_response(json_data=payload)
                with self.assertRaisesMessage(abuseipdb.AbuseIPDBError, 'could not be read'):
                    abuseipdb.check_ip(PUBLIC_IP)
        self.get.return_value = api_response()
        self.get.return_value.json.side_effect = ValueError('not json')
        with self.assertRaisesMessage(abuseipdb.AbuseIPDBError, 'could not be read'):
            abuseipdb.check_ip(PUBLIC_IP)
        self.assertEqual(IPReputation.objects.count(), 0)

    def test_out_of_range_values_are_clamped(self):
        self.get.return_value = api_response(score=250)
        self.assertEqual(abuseipdb.check_ip(PUBLIC_IP).reputation.abuse_confidence_score, 100)

    def test_api_key_never_logged(self):
        self.get.return_value = api_response(status=401)
        with self.assertLogs('monitor.abuseipdb', level='ERROR') as logs:
            with self.assertRaises(abuseipdb.NotConfigured):
                abuseipdb.check_ip(PUBLIC_IP)
        self.assertFalse(any(FAKE_KEY in line for line in logs.output))

    # --- stale fallback ----------------------------------------------------------

    def test_failure_falls_back_to_stale_cache(self):
        abuseipdb.check_ip(PUBLIC_IP)
        IPReputation.objects.update(checked_at=timezone_now() - timedelta(days=3))
        self.get.return_value = api_response(status=503)
        result = abuseipdb.check_ip(PUBLIC_IP)
        self.assertTrue(result.stale)
        self.assertIn('temporarily unavailable', result.warning)
        self.assertEqual(result.reputation.abuse_confidence_score, 42)

    # --- rate limiting -------------------------------------------------------------

    def test_429_pauses_lookups_until_retry_after(self):
        self.get.return_value = api_response(status=429, headers={'Retry-After': '120'})
        with self.assertRaises(abuseipdb.RateLimited) as ctx:
            abuseipdb.check_ip(PUBLIC_IP)
        self.assertAlmostEqual(ctx.exception.retry_at.timestamp(), time.time() + 120, delta=5)
        # While paused, no further requests are sent.
        with self.assertRaises(abuseipdb.RateLimited):
            abuseipdb.check_ip('1.1.1.1')
        self.assertEqual(self.get.call_count, 1)

    def test_pause_uses_reset_header_when_no_retry_after(self):
        reset = str(int(time.time()) + 300)
        self.get.return_value = api_response(status=429, headers={'X-RateLimit-Reset': reset})
        with self.assertRaises(abuseipdb.RateLimited) as ctx:
            abuseipdb.check_ip(PUBLIC_IP)
        self.assertAlmostEqual(ctx.exception.retry_at.timestamp(), int(reset), delta=5)

    def test_last_request_in_quota_pauses_further_lookups(self):
        self.get.return_value = api_response(headers={'X-RateLimit-Remaining': '0', 'Retry-After': '600'})
        self.assertEqual(abuseipdb.check_ip(PUBLIC_IP).reputation.abuse_confidence_score, 42)
        self.assertIsNotNone(abuseipdb.paused_until())
        with self.assertRaises(abuseipdb.RateLimited):
            abuseipdb.check_ip('1.1.1.1')
        self.assertEqual(self.get.call_count, 1)

    def test_cached_results_still_served_while_paused(self):
        abuseipdb.check_ip(PUBLIC_IP)
        abuseipdb._pause(300)
        self.assertTrue(abuseipdb.check_ip(PUBLIC_IP).from_cache)

    def test_pause_length_is_capped(self):
        self.get.return_value = api_response(status=429, headers={'Retry-After': str(10 ** 9)})
        with self.assertRaises(abuseipdb.RateLimited) as ctx:
            abuseipdb.check_ip(PUBLIC_IP)
        self.assertLessEqual(ctx.exception.retry_at.timestamp(), time.time() + abuseipdb.MAX_PAUSE_SECONDS + 5)


def timezone_now():
    from django.utils import timezone
    return timezone.now()


class nullcontext:
    def __enter__(self):
        return None

    def __exit__(self, *exc):
        return False
