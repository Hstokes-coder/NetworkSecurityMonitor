"""MCP server: service-layer behaviour and end-to-end calls over the MCP protocol.

Service tests call monitor.mcp_tools directly. Protocol tests connect an
in-process MCP client to the real server; the SDK runs sync tools in a worker
thread with its own DB connection, so those use TransactionTestCase.
AbuseIPDB is always mocked.
"""

import asyncio
from unittest import mock

from django.core.cache import cache
from django.core.management import call_command
from django.test import TransactionTestCase
from mcp import Client as MCPClient  # aliased: helpers exports Django's test Client
from mcp.server.mcpserver.exceptions import ToolError

from monitor import mcp_tools
from monitor.mcp_server import build_server
from monitor.models import IPReputation

from .helpers import *  # noqa: F401,F403 - shared imports, constants and factories
from .test_abuseipdb import FAKE_KEY, PUBLIC_IP, api_response

AGENT = 'mcp-agent'


def make_agent(role=ANALYST):
    call_command('setup_mcp_agent', role=role, stdout=open('/dev/null', 'w'))
    return get_user_model().objects.get(username=AGENT)


class AgentAccountTests(TestCase):
    def test_setup_creates_passwordless_analyst(self):
        agent = make_agent()
        self.assertFalse(agent.has_usable_password())
        self.assertFalse(agent.is_staff or agent.is_superuser)
        self.assertEqual(list(agent.groups.values_list('name', flat=True)), [ANALYST])
        self.assertTrue(agent.has_perm('monitor.change_finding'))
        self.assertFalse(agent.has_perm('monitor.confirm_attack'))

    def test_setup_is_idempotent_and_resets_privileges(self):
        agent = make_agent()
        agent.is_superuser = True
        agent.set_password('should-be-removed')
        agent.save()
        agent = make_agent()
        self.assertFalse(agent.is_superuser)
        self.assertFalse(agent.has_usable_password())
        self.assertEqual(get_user_model().objects.filter(username=AGENT).count(), 1)

    def test_agent_cannot_log_in_to_web_ui(self):
        make_agent()
        # Through the real login form (django-axes needs the request to identify the client).
        for password in ['', 'mcp-agent', '!']:
            self.client.post(reverse('login'), {'username': AGENT, 'password': password})
            self.assertNotIn('_auth_user_id', self.client.session)

    def test_missing_or_inactive_agent_gives_setup_instructions(self):
        with self.assertRaisesMessage(ToolError, 'python manage.py setup_mcp_agent'):
            mcp_tools.get_agent_user()
        agent = make_agent()
        agent.is_active = False
        agent.save()
        with self.assertRaisesMessage(ToolError, 'does not exist or is inactive'):
            mcp_tools.get_agent_user()


class ServiceLayerTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.upload = import_log_csv(sample_file())
        cls.agent = make_agent()

    def setUp(self):
        cache.clear()

    def test_summary(self):
        s = mcp_tools.security_summary(self.agent)
        self.assertEqual((s.open_findings, s.confirmed_attacks, s.log_uploads), (5, 0, 1))
        self.assertEqual(s.open_by_risk, {'Critical': 1, 'High': 3, 'Medium': 1, 'Low': 0})
        self.assertEqual(s.events_ingested, self.upload.imported_rows)

    def test_alerts_sorted_by_risk_with_filters_and_truncation(self):
        result = mcp_tools.list_alerts(self.agent)
        self.assertEqual(result.total_matching, 5)
        self.assertEqual(result.alerts[0].risk, 'Critical')
        self.assertTrue(all(a.verdict == 'Suspicious activity' for a in result.alerts))
        self.assertEqual(mcp_tools.list_alerts(self.agent, min_risk='high').total_matching, 4)
        self.assertEqual(mcp_tools.list_alerts(self.agent, rule='sensitive_port').total_matching, 2)
        self.assertEqual(mcp_tools.list_alerts(self.agent, ip='198.51.100.66').total_matching, 1)
        self.assertEqual(mcp_tools.list_alerts(self.agent, since=date(2026, 12, 2)).total_matching, 0)
        limited = mcp_tools.list_alerts(self.agent, limit=2)
        self.assertEqual((limited.returned, limited.truncated), (2, True))

    def test_alerts_status_filter_includes_closed_only_when_asked(self):
        finding = Finding.objects.get(rule='port_scan')
        finding.set_status('resolved', note='handled')
        self.assertEqual(mcp_tools.list_alerts(self.agent).total_matching, 4)
        self.assertEqual(mcp_tools.list_alerts(self.agent, status='resolved').total_matching, 1)
        self.assertEqual(mcp_tools.list_alerts(self.agent, status='all').total_matching, 5)

    def test_alerts_invalid_ip_filter(self):
        with self.assertRaisesMessage(ToolError, 'not a valid'):
            mcp_tools.list_alerts(self.agent, ip='not-an-ip')

    def test_finding_detail_with_capped_events_history_and_reputation(self):
        finding = Finding.objects.get(rule='port_scan')
        finding.set_status('investigating', user=self.agent, actor='mcp-agent', note='triage started')
        IPReputation.objects.create(ip_address='10.10.0.5', abuse_confidence_score=0,
                                    checked_at=finding.created_at)  # any cached row for an involved IP
        detail = mcp_tools.finding_detail(self.agent, finding.pk, max_events=5)
        self.assertEqual((detail.event_count, len(detail.events), detail.events_truncated), (40, 5, True))
        self.assertEqual(detail.history[0].changed_by, AGENT)
        self.assertEqual(detail.history[0].explanation, 'triage started')
        self.assertEqual([r.ip for r in detail.reputations], ['10.10.0.5'])
        self.assertIn('not a confirmed attack', detail.description)
        self.assertEqual(detail.log_file, 'lab_network_logs.csv')

    def test_finding_not_found(self):
        with self.assertRaisesMessage(ToolError, 'Finding 999999 not found'):
            mcp_tools.finding_detail(self.agent, 999999)

    def test_update_status_is_audited_as_agent(self):
        finding = Finding.objects.get(rule='repeated_denied')
        result = mcp_tools.update_status(self.agent, finding.pk, 'investigating',
                                         'Reviewing 35 denied SSH attempts from 203.0.113.45')
        self.assertEqual((result.old_status, result.new_status, result.changed_by), ('Open', 'Investigating', AGENT))
        change = finding.status_history.get()
        self.assertEqual((change.changed_by, change.actor), (self.agent, 'mcp-agent'))
        self.assertEqual(change.note, 'Reviewing 35 denied SSH attempts from 203.0.113.45')

    def test_update_status_all_four_statuses_allowed(self):
        finding = Finding.objects.get(rule='large_transfer')
        for status in ['investigating', 'false_positive', 'open', 'resolved']:
            with self.subTest(status=status):
                mcp_tools.update_status(self.agent, finding.pk, status, f'Moving finding to {status} after review')
        finding.refresh_from_db()
        self.assertEqual(finding.status, 'resolved')
        self.assertEqual(finding.status_history.count(), 4)

    def test_false_positive_withdraws_human_confirmation(self):
        lead = make_user('lead', LEAD_ANALYST)
        finding = Finding.objects.get(rule='port_scan')
        finding.set_verdict('confirmed', user=lead, note='confirmed by lead')
        result = mcp_tools.update_status(self.agent, finding.pk, 'false_positive', 'Authorized scanner in lab')
        self.assertEqual(result.verdict, 'Suspicious activity')

    def test_update_status_rejections(self):
        finding = Finding.objects.get(rule='port_scan')
        with self.assertRaisesMessage(ToolError, 'at least 10 characters'):
            mcp_tools.update_status(self.agent, finding.pk, 'resolved', '   ok    ')
        with self.assertRaisesMessage(ToolError, 'already has status "Open"'):
            mcp_tools.update_status(self.agent, finding.pk, 'open', 'No change should be recorded here')
        with self.assertRaisesMessage(ToolError, 'Finding 999999 not found'):
            mcp_tools.update_status(self.agent, 999999, 'resolved', 'Finding does not exist at all')
        self.assertEqual(finding.status_history.count(), 0)

    def test_viewer_agent_is_read_only(self):
        viewer = make_user('viewer-agent', VIEWER)
        mcp_tools.list_alerts(viewer)  # reading is allowed
        finding = Finding.objects.first()
        with self.assertRaisesMessage(ToolError, 'missing monitor.change_finding'):
            mcp_tools.update_status(viewer, finding.pk, 'resolved', 'Viewer should not be able to do this')
        with self.assertRaisesMessage(ToolError, 'missing monitor.check_ipreputation'):
            mcp_tools.check_reputation(viewer, PUBLIC_IP)

    def test_user_without_role_denied_everything(self):
        nobody = make_user('nobody')
        for call in [lambda: mcp_tools.security_summary(nobody), lambda: mcp_tools.list_alerts(nobody),
                     lambda: mcp_tools.finding_detail(nobody, Finding.objects.first().pk)]:
            with self.assertRaisesMessage(ToolError, 'not permitted'):
                call()

    @override_settings(ABUSEIPDB_API_KEY=FAKE_KEY, ABUSEIPDB_API_URL='https://abuseipdb.invalid/api/v2/check')
    def test_check_reputation(self):
        with mock.patch('monitor.abuseipdb.requests.get', return_value=api_response(score=91)) as get:
            result = mcp_tools.check_reputation(self.agent, PUBLIC_IP)
            self.assertFalse(result.from_cache)
            self.assertEqual((result.reputation.abuse_confidence_score, result.reputation.level), (91, 'High'))
            self.assertTrue(mcp_tools.check_reputation(self.agent, PUBLIC_IP).from_cache)
            with self.assertRaisesMessage(ToolError, 'not sent to AbuseIPDB'):
                mcp_tools.check_reputation(self.agent, '203.0.113.45')
            self.assertEqual(get.call_count, 1)
        self.assertEqual(IPReputation.objects.get().checked_by, self.agent)


def call(server, tool, args=None):
    async def run():
        async with MCPClient(server) as client:
            return await client.call_tool(tool, args or {})
    return asyncio.run(run())


class MCPProtocolTests(TransactionTestCase):
    """End-to-end over the MCP protocol with an in-process client."""

    def setUp(self):
        cache.clear()
        import_log_csv(sample_file())
        self.agent = make_agent()
        self.server = build_server()

    def test_lists_six_tools_with_annotations(self):
        async def run():
            async with MCPClient(self.server) as client:
                return (await client.list_tools()).tools
        tools = {t.name: t for t in asyncio.run(run())}
        self.assertEqual(set(tools), {'get_security_summary', 'get_alerts', 'get_finding',
                                      'check_ip_reputation', 'update_finding_status', 'save_report'})
        self.assertFalse(tools['save_report'].annotations.destructive_hint)
        for name in ['get_security_summary', 'get_alerts', 'get_finding']:
            self.assertTrue(tools[name].annotations.read_only_hint, name)
        self.assertTrue(tools['check_ip_reputation'].annotations.open_world_hint)
        update = tools['update_finding_status']
        self.assertFalse(update.annotations.read_only_hint)
        self.assertFalse(update.annotations.destructive_hint)
        self.assertEqual(set(update.input_schema['required']), {'finding_id', 'status', 'explanation'})
        self.assertNotIn('confirmed', str(update.input_schema))  # no way to confirm attacks
        self.assertIn('suspicious', (update.description + self.server.instructions).lower())

    def test_read_tools_return_structured_content(self):
        summary = call(self.server, 'get_security_summary')
        self.assertFalse(summary.is_error)
        self.assertEqual(summary.structured_content['open_findings'], 5)
        alerts = call(self.server, 'get_alerts', {'min_risk': 'critical'}).structured_content
        self.assertEqual(alerts['total_matching'], 1)
        detail = call(self.server, 'get_finding', {'finding_id': alerts['alerts'][0]['id'], 'max_events': 3})
        self.assertEqual(len(detail.structured_content['events']), 3)

    def test_update_over_protocol_writes_audit_trail(self):
        finding = Finding.objects.get(rule='sensitive_port', source_ip='10.10.0.20')
        result = call(self.server, 'update_finding_status', {
            'finding_id': finding.pk, 'status': 'false_positive',
            'explanation': 'Telnet to 203.0.113.9 is the lab console; documented and authorized.'})
        self.assertFalse(result.is_error, result.content)
        change = finding.status_history.get()
        self.assertEqual((change.changed_by.username, change.actor, change.new_status),
                         (AGENT, 'mcp-agent', 'false_positive'))

    def test_schema_validation_rejects_bad_arguments(self):
        finding = Finding.objects.first()
        cases = [
            ('update_finding_status', {'finding_id': finding.pk, 'status': 'confirmed', 'explanation': 'x' * 20}),
            ('update_finding_status', {'finding_id': finding.pk, 'status': 'resolved', 'explanation': 'short'}),
            ('update_finding_status', {'finding_id': finding.pk, 'status': 'resolved'}),
            ('get_alerts', {'limit': 500}),
            ('get_alerts', {'min_risk': 'extreme'}),
            ('get_finding', {'finding_id': 0}),
        ]
        for tool, args in cases:
            with self.subTest(tool=tool, args=args):
                self.assertTrue(call(self.server, tool, args).is_error)
        self.assertFalse(FindingStatusChange.objects.exists())

    def test_anticipated_errors_reach_the_agent(self):
        result = call(self.server, 'get_finding', {'finding_id': 999999})
        self.assertTrue(result.is_error)
        self.assertIn('Finding 999999 not found', result.content[0].text)

    def test_missing_agent_account_reported_clearly(self):
        get_user_model().objects.filter(username=AGENT).delete()
        result = call(self.server, 'get_alerts')
        self.assertTrue(result.is_error)
        self.assertIn('setup_mcp_agent', result.content[0].text)

    @override_settings(ABUSEIPDB_API_KEY=FAKE_KEY, ABUSEIPDB_API_URL='https://abuseipdb.invalid/api/v2/check')
    def test_check_ip_over_protocol_never_leaks_key(self):
        with mock.patch('monitor.abuseipdb.requests.get', return_value=api_response(status=401)):
            result = call(self.server, 'check_ip_reputation', {'ip': PUBLIC_IP})
        self.assertTrue(result.is_error)
        self.assertNotIn(FAKE_KEY, str(result.content))
        self.assertIn('rejected the API key', result.content[0].text)
