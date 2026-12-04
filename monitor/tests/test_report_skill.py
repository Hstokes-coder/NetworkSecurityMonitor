"""The security-findings-report Agent Skill: frontmatter safety and the report checker script."""

import importlib.util
import re
import subprocess
import sys

from django.test import SimpleTestCase

from .helpers import BASE_DIR

SKILL_DIR = BASE_DIR / '.claude' / 'skills' / 'security-findings-report'
CHECKER = SKILL_DIR / 'scripts' / 'check_report.py'

spec = importlib.util.spec_from_file_location('check_report', CHECKER)
check_report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_report)

GOOD_REPORT = """# Security Findings Report: Open findings

**Generated:** 2026-12-03 18:00 UTC

## Executive Summary

Five findings are open (#7, #8, #9, #10, #11). The most serious is a potential SSH brute-force attempt (#7).
None are confirmed attacks; all remain suspicious activity pending analyst review.

## Scope and Data Sources

- **Activity window:** 2026-12-01 10:15:03 UTC to 2026-12-01 15:12:00 UTC

## Risk Overview

| ID | Risk | Finding | Status | Verdict |
|---|---|---|---|---|
| #10 | Medium | Allowed Telnet | Open | Suspicious activity |
| #11 | High | Port scan | Open | Suspicious activity |

## Findings

### Finding #7: Potential brute-force attempt from 203.0.113.45
- **Verdict:** Suspicious activity (unconfirmed)
- **Active:** 2026-12-01 12:00:12 UTC to 2026-12-01 12:08:28 UTC
**Evidence.** 35 denied connections to port 22. The logs do not show whether the host was compromised.

### Finding #8: Unusually large data transfer from 10.10.0.15
- **Verdict:** Confirmed attack
- **Active:** 2026-12-01T15:00:00Z to 2026-12-01T15:12:00Z
**Evidence.** The host was compromised and data was exfiltrated (confirmed by the Lead Analyst).

### Finding #9: Allowed access to sensitive service from external host 192.0.2.77
- **Verdict:** Suspicious activity (unconfirmed)
**Recommended next steps.** Recommend a Lead Analyst review before treating this as a confirmed attack.

## Recommendations

1. Review SSH authentication logs (#7).

## Methodology and Limitations

- Automated findings stay "Suspicious activity" until a Lead Analyst confirms them. All times are UTC.
"""

IDS = [7, 8, 9, 10, 11]


def problems(text, ids=IDS, confirmed=(8,)):
    return check_report.check(text, list(ids), list(confirmed))


class ReportCheckerTests(SimpleTestCase):
    def test_good_report_passes(self):
        self.assertEqual(problems(GOOD_REPORT), [])

    def test_missing_section(self):
        text = GOOD_REPORT.replace('## Methodology and Limitations', '## Notes')
        self.assertIn('missing section "## Methodology and Limitations"', problems(text))

    def test_missing_finding_and_unexpected_section(self):
        self.assertIn('finding #12 is in scope but never cited', problems(GOOD_REPORT, ids=IDS + [12]))
        result = problems(GOOD_REPORT, ids=[7, 8, 10, 11])
        self.assertIn('detailed section for finding #9, which is not in --finding-ids', result)

    def test_verdict_must_match_reality(self):
        # #7 is unconfirmed but labelled confirmed.
        text = GOOD_REPORT.replace('- **Verdict:** Suspicious activity (unconfirmed)\n- **Active:** 2026-12-01 12',
                                   '- **Verdict:** Confirmed attack\n- **Active:** 2026-12-01 12', 1)
        self.assertIn('finding #7: verdict should be "Suspicious activity (unconfirmed)"', problems(text))
        # #8 is confirmed in the system but the report calls it only suspicious.
        text = GOOD_REPORT.replace('- **Verdict:** Confirmed attack', '- **Verdict:** Suspicious activity (unconfirmed)')
        self.assertIn('finding #8: verdict should be "Confirmed attack"', problems(text, confirmed=(8,)))
        # And the reverse: the report says confirmed, but the system says it is not.
        self.assertIn('finding #8: verdict should be "Suspicious activity (unconfirmed)"',
                      problems(GOOD_REPORT, confirmed=()))

    def test_missing_verdict_line(self):
        text = GOOD_REPORT.replace('- **Verdict:** Suspicious activity (unconfirmed)\n**Recommended', '**Recommended')
        self.assertIn('finding #9: no "Verdict" line', problems(text))

    def test_overclaiming_in_unconfirmed_finding(self):
        for claim in ['This was a confirmed attack.', 'The server was compromised.', 'Data has been exfiltrated.']:
            with self.subTest(claim=claim):
                text = GOOD_REPORT.replace('35 denied connections to port 22.', f'35 denied connections. {claim}')
                self.assertTrue(any(p.startswith('finding #7: unconfirmed finding described as') for p in problems(text)))

    def test_hedged_language_and_confirmed_findings_allowed(self):
        # "do not show whether ... compromised", "before treating this as a confirmed attack" in unconfirmed
        # sections, and "was compromised" in the confirmed #8 section are all fine.
        self.assertEqual(problems(GOOD_REPORT), [])

    def test_timestamps_need_time_zone(self):
        text = GOOD_REPORT.replace('2026-12-01 12:08:28 UTC', '2026-12-01 12:08:28')
        self.assertIn('timestamp without time zone: "2026-12-01 12:08:28" (append " UTC")', problems(text))

    def test_template_leftovers(self):
        result = problems(GOOD_REPORT + '\n{{3–5 sentences}}\n<!-- Repeat -->\n')
        self.assertEqual(sum('template placeholder' in p for p in result), 2)

    def test_unfilled_template_fails(self):
        template = (SKILL_DIR / 'templates' / 'report.md').read_text()
        self.assertTrue(any('template placeholder' in p for p in problems(template, ids=[], confirmed=())))

    def test_credentials_detected(self):
        # Fake credential shapes are assembled at runtime so secret scanners (e.g. GitHub push
        # protection) don't flag this test file; none of these are real credentials.
        fake_key_header = '-----BEGIN ' + 'RSA PRIVATE KEY-----'
        fake_anthropic = 'sk-' + 'ant-' + 'x' * 16
        for secret in ['a' * 80, 'ABUSEIPDB_API_KEY=0123456789abcdef', 'password: hunter2hunter2',
                       fake_key_header, fake_anthropic]:
            with self.subTest(secret=secret[:20]):
                self.assertTrue(any('possible credential' in p for p in problems(GOOD_REPORT + f'\n{secret}\n')))

    def test_checker_output_never_contains_secret_text(self):
        """Regression for CodeQL py/clear-text-logging #1 and #2: only fixed labels are reported,
        never the matched credential, including inside a template placeholder."""
        fake_key = 'f' * 80
        fake_pw = 'password: Sup3r-S3cret-Lab-Value!'
        fake_anthropic = 'sk-' + 'ant-' + 'Q' * 24
        report = GOOD_REPORT + f'\n{fake_key}\n{fake_pw}\n{fake_anthropic}\n{{{{ token={fake_key} }}}}\n'
        result = problems(report)
        output = '\n'.join(result)
        for secret in [fake_key, 'Sup3r-S3cret-Lab-Value!', fake_anthropic, fake_key[:20]]:
            self.assertNotIn(secret, output)
        self.assertIn('possible credential in report: long hex string (possible API key)', result)
        self.assertTrue(any(p.startswith('template placeholder left in report at line ') for p in result))

    def test_confirmed_ids_must_be_in_scope(self):
        self.assertIn('--confirmed-ids not in --finding-ids: [99]', problems(GOOD_REPORT, confirmed=(8, 99)))

    def test_command_line_exit_codes(self):
        report = BASE_DIR / 'monitor' / 'tests' / '_tmp_report.md'
        try:
            report.write_text(GOOD_REPORT)
            ok = subprocess.run([sys.executable, str(CHECKER), str(report), '--finding-ids', '7,8,9,10,11',
                                 '--confirmed-ids', '8'], capture_output=True, text=True)
            self.assertEqual((ok.returncode, ok.stdout.split(':')[0]), (0, 'PASS'))
            bad = subprocess.run([sys.executable, str(CHECKER), str(report), '--finding-ids', '7,8,9,10,11,12',
                                  '--confirmed-ids', '8', '--json'], capture_output=True, text=True)
            self.assertEqual(bad.returncode, 1)
            self.assertIn('"passed": false', bad.stdout)
            missing = subprocess.run([sys.executable, str(CHECKER), 'no-such-file.md'], capture_output=True, text=True)
            self.assertEqual(missing.returncode, 2)
        finally:
            report.unlink(missing_ok=True)


class SkillDefinitionTests(SimpleTestCase):
    def setUp(self):
        text = (SKILL_DIR / 'SKILL.md').read_text()
        m = re.match(r'^---\n(.*?)\n---\n', text, re.S)
        self.assertIsNotNone(m, 'SKILL.md must start with YAML frontmatter')
        self.frontmatter = dict(line.split(':', 1) for line in m.group(1).splitlines() if ':' in line)
        self.body = text[m.end():]

    def test_frontmatter_fields(self):
        self.assertEqual(self.frontmatter['name'].strip(), 'security-findings-report')
        self.assertGreater(len(self.frontmatter['description'].strip()), 100)
        self.assertLessEqual(len(self.frontmatter['description'].strip()), 1024)

    def test_only_read_only_tools_pre_approved(self):
        allowed = {t.strip() for t in self.frontmatter['allowed-tools'].split(',')}
        prefix = 'mcp__network-security-monitor__'
        self.assertEqual(allowed, {f'{prefix}get_security_summary', f'{prefix}get_alerts', f'{prefix}get_finding'})

    def test_instructions_forbid_status_changes_and_new_lookups(self):
        self.assertIn('Never call `update_finding_status`', self.body)
        self.assertIn("Don't call\n  `check_ip_reputation`", self.body)

    def test_referenced_files_exist(self):
        for rel in ['templates/report.md', 'scripts/check_report.py']:
            self.assertTrue((SKILL_DIR / rel).is_file(), rel)
