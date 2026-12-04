"""Security reports: safe Markdown rendering, the save_report MCP tool, and the Reports pages."""

import asyncio

from django.core.management import call_command
from django.test import TransactionTestCase
from mcp import Client as MCPClient  # aliased: helpers exports Django's test Client
from mcp.server.mcpserver.exceptions import ToolError

from monitor import mcp_tools
from monitor.markdown_render import render_markdown
from monitor.mcp_server import build_server
from monitor.models import SecurityReport

from .helpers import *  # noqa: F401,F403 - shared imports, constants and factories

SAMPLE_REPORT = """# Security Findings Report

**Scope:** open findings · all risks

## Risk overview

| Risk | Count |
|---|---|
| Critical | 1 |

## Findings

### Finding #7: Potential brute-force attempt
- **Verdict:** Suspicious activity (unconfirmed)
- See [finding 7](/findings/7/) and `203.0.113.45`

> Automated detection; requires analyst review.

1. Block at the perimeter
2. Review SSH exposure

---

```
raw <evidence> line
```
"""


def make_agent():
    call_command('setup_mcp_agent', stdout=open('/dev/null', 'w'))
    return get_user_model().objects.get(username='mcp-agent')


class MarkdownRenderTests(TestCase):
    def test_supported_subset(self):
        out = str(render_markdown(SAMPLE_REPORT))
        for fragment in ['<h1>Security Findings Report</h1>', '<h2>Risk overview</h2>', '<th>Risk</th>',
                         '<td>Critical</td>', '<strong>Verdict:</strong>', '<a href="/findings/7/">finding 7</a>',
                         '<code>203.0.113.45</code>', '<blockquote>', '<ol><li>Block at the perimeter</li>',
                         '<hr>', '<pre><code>raw &lt;evidence&gt; line</code></pre>', '<ul><li>']:
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, out)

    def test_raw_html_is_escaped(self):
        attacks = ['<script>alert(1)</script>', '<img src=x onerror=alert(1)>',
                   '<a href="javascript:alert(1)">x</a>', '# <svg onload=alert(1)>',
                   '| <iframe src=//evil> | x |\n|---|---|\n| a | b |']
        for attack in attacks:
            with self.subTest(attack=attack):
                out = str(render_markdown(attack))
                self.assertNotRegex(out, r'<(script|img|iframe|svg)\b')
                self.assertNotIn('<a href="javascript', out)

    def test_unsafe_link_targets_dropped(self):
        for url in ['javascript:alert(1)', 'JaVaScRiPt:alert(1)', 'data:text/html;base64,xx',
                    'http://insecure.example.com', '//evil.example.com', 'vbscript:x']:
            with self.subTest(url=url):
                out = str(render_markdown(f'[click]({url})'))
                self.assertNotIn('<a ', out)
                self.assertIn('click', out)

    def test_link_attribute_breakout_prevented(self):
        out = str(render_markdown('[x](/ok"onmouseover="alert(1))'))
        self.assertNotIn('" onmouseover', out)
        self.assertNotIn('"onmouseover="', out)

    def test_external_https_links_get_rel(self):
        out = str(render_markdown('[AbuseIPDB](https://www.abuseipdb.com/check/8.8.8.8)'))
        self.assertIn('rel="noopener noreferrer nofollow"', out)


class SaveReportServiceTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        import_log_csv(sample_file())
        cls.agent = make_agent()
        cls.ids = list(Finding.objects.values_list('pk', flat=True))

    def test_saves_report_linked_to_findings_without_changing_them(self):
        before = list(Finding.objects.values_list('pk', 'status', 'verdict', 'updated_at'))
        result = mcp_tools.save_report(self.agent, 'Open findings report', SAMPLE_REPORT, self.ids,
                                       scope='Open findings, all risks')
        report = SecurityReport.objects.get(pk=result.report_id)
        self.assertEqual((report.created_by, report.actor, report.findings.count()), (self.agent, 'mcp-agent', 5))
        self.assertEqual(result.path, reverse('monitor:report_detail', args=[report.pk]))
        self.assertEqual(list(Finding.objects.values_list('pk', 'status', 'verdict', 'updated_at')), before)
        self.assertFalse(FindingStatusChange.objects.exists())

    def test_rejects_unknown_finding_ids(self):
        with self.assertRaisesMessage(ToolError, 'Unknown finding IDs: [999999]'):
            mcp_tools.save_report(self.agent, 'Report title', SAMPLE_REPORT, self.ids + [999999])
        self.assertFalse(SecurityReport.objects.exists())

    def test_rejects_bad_title_empty_and_oversized_body(self):
        with self.assertRaisesMessage(ToolError, 'title'):
            mcp_tools.save_report(self.agent, '  ab ', SAMPLE_REPORT, [])
        with self.assertRaisesMessage(ToolError, 'must not be empty'):
            mcp_tools.save_report(self.agent, 'Report title', '   ', [])
        with self.assertRaisesMessage(ToolError, 'too long'):
            mcp_tools.save_report(self.agent, 'Report title', 'x' * (SecurityReport.MAX_MARKDOWN_CHARS + 1), [])

    def test_viewer_cannot_save(self):
        with self.assertRaisesMessage(ToolError, 'missing monitor.add_securityreport'):
            mcp_tools.save_report(make_user('v', VIEWER), 'Report title', SAMPLE_REPORT, [])


class SaveReportProtocolTests(TransactionTestCase):
    def test_save_report_over_mcp(self):
        import_log_csv(sample_file())
        make_agent()
        ids = list(Finding.objects.values_list('pk', flat=True))

        async def run():
            async with MCPClient(build_server()) as client:
                return await client.call_tool('save_report', {
                    'title': 'MCP saved report', 'markdown': SAMPLE_REPORT, 'finding_ids': ids})
        result = asyncio.run(run())
        self.assertFalse(result.is_error, result.content)
        self.assertEqual(result.structured_content['finding_count'], 5)
        self.assertEqual(SecurityReport.objects.get().title, 'MCP saved report')


class ReportPageTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        import_log_csv(sample_file())
        cls.agent = make_agent()
        cls.viewer = make_user('viewer', VIEWER)
        result = mcp_tools.save_report(cls.agent, 'Weekly lab report', SAMPLE_REPORT + '\n<script>x</script>',
                                       list(Finding.objects.values_list('pk', flat=True)), scope='Open findings')
        cls.report = SecurityReport.objects.get(pk=result.report_id)

    def test_anonymous_redirected(self):
        for url in [reverse('monitor:reports'), reverse('monitor:report_detail', args=[self.report.pk]),
                    reverse('monitor:report_download', args=[self.report.pk])]:
            with self.subTest(url=url):
                self.assertEqual(self.client.get(url).status_code, 302)

    def test_no_role_forbidden(self):
        self.client.force_login(make_user('nobody'))
        self.assertEqual(self.client.get(reverse('monitor:reports')).status_code, 403)
        self.assertEqual(self.client.get(reverse('monitor:report_detail', args=[self.report.pk])).status_code, 403)

    def test_list_and_search(self):
        self.client.force_login(self.viewer)
        response = self.client.get(reverse('monitor:reports'))
        self.assertContains(response, 'Weekly lab report')
        self.assertContains(response, 'mcp-agent')
        self.assertEqual(self.client.get(reverse('monitor:reports'), {'q': 'nomatch'}).context['page'].paginator.count, 0)

    def test_detail_renders_safely_with_linked_findings(self):
        self.client.force_login(self.viewer)
        response = self.client.get(reverse('monitor:report_detail', args=[self.report.pk]))
        self.assertContains(response, '<h1>Security Findings Report</h1>', html=False)
        self.assertNotContains(response, '<script>x</script>')
        self.assertContains(response, '&lt;script&gt;x&lt;/script&gt;')
        self.assertEqual(len(response.context['findings']), 5)
        self.assertContains(response, 'Findings covered (5)')

    def test_download_markdown(self):
        self.client.force_login(self.viewer)
        response = self.client.get(reverse('monitor:report_download', args=[self.report.pk]))
        self.assertEqual(response['Content-Type'], 'text/markdown; charset=utf-8')
        self.assertIn('attachment; filename="weekly-lab-report-', response['Content-Disposition'])
        self.assertEqual(response.content.decode(), self.report.markdown)

    def test_missing_report_404(self):
        self.client.force_login(self.viewer)
        self.assertEqual(self.client.get(reverse('monitor:report_detail', args=[999999])).status_code, 404)
