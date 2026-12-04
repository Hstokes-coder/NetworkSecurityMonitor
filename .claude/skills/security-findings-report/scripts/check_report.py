#!/usr/bin/env python3
"""Validate a security findings report before it is saved or shared.

Usage:
    python check_report.py REPORT.md --finding-ids 7,8,9 [--confirmed-ids 8] [--json]

Checks:
  1. required sections         every "## " heading from the template is present
  2. finding coverage          every --finding-ids value is cited as "#<id>"; detailed
                               sections ("### Finding #<id>") cover only those IDs
  3. verdicts                  each detailed finding has a Verdict line that matches its
                               real verdict (--confirmed-ids = findings with "Confirmed attack")
  4. no overclaiming           unconfirmed finding sections don't call the activity a
                               confirmed attack / breach / compromise
  5. UTC timestamps            every date-time carries "UTC", "Z" or "+00:00"
  6. no template leftovers     no "{{...}}" placeholders or HTML comments
  7. no credentials            nothing that looks like an API key, private key or password

Exit status: 0 = PASS, 1 = FAIL (problems listed), 2 = usage error.
Standard library only, so it runs without the Django project.
"""

import argparse
import json
import re
import sys
from pathlib import Path

REQUIRED_SECTIONS = [
    'Executive Summary',
    'Scope and Data Sources',
    'Risk Overview',
    'Findings',
    'Recommendations',
    'Methodology and Limitations',
]

SECTION_RE = re.compile(r'^##\s+(.+?)\s*$', re.M)
FINDING_RE = re.compile(r'^###\s+Finding\s+#(\d+)\b.*$', re.M)
DATETIME_RE = re.compile(r'\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?')
TZ_AFTER_RE = re.compile(r'^(?:Z|\s*UTC|\+00:00)')
PLACEHOLDER_RE = re.compile(r'\{\{.*?\}\}|<!--')
OVERCLAIM_RE = re.compile(
    r'confirmed\s+(?:attack|breach|compromise|intrusion|malicious)'
    r'|\b(?:was|were|has\s+been|have\s+been|is|got)\s+(?:compromised|breached|hacked|exfiltrated)\b'
    r'|\bconfirmed\s+malicious\b',
    re.I,
)
NEGATIONS = ('not ', 'no ', 'un', 'until', 'pending', 'recommend', 'whether', 'if ', 'before ', 'without ')
SECRET_PATTERNS = [
    ('long hex string (possible API key)', re.compile(r'\b[0-9a-f]{40,}\b', re.I)),
    ('private key block', re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----')),
    ('Anthropic API key', re.compile(r'\bsk-ant-[A-Za-z0-9_-]{10,}')),
    ('credential assignment', re.compile(
        # Also matches names embedded in longer variables, e.g. ABUSEIPDB_API_KEY=...
        r'(?i)(?:api[_-]?key|secret[_-]?key|password|passwd|token)\w*\s*[:=]\s*["\']?[^\s"\'`]{8,}')),
]


def parse_ids(value):
    if value is None or not value.strip():
        return []
    try:
        return sorted({int(v) for v in value.replace(' ', '').split(',') if v})
    except ValueError:
        raise SystemExit(f'usage error: IDs must be comma-separated integers, got "{value}"')


def finding_sections(text):
    """Return {id: section_text} for each '### Finding #id' block."""
    matches = list(FINDING_RE.finditer(text))
    sections = {}
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        next_h2 = SECTION_RE.search(text, m.end())
        if next_h2 and next_h2.start() < end:
            end = next_h2.start()
        sections[int(m.group(1))] = text[m.start():end]
    return sections


def check(text, finding_ids, confirmed_ids):
    problems = []

    # 1. required sections
    headings = {h.strip().lower() for h in SECTION_RE.findall(text)}
    for section in REQUIRED_SECTIONS:
        if section.lower() not in headings:
            problems.append(f'missing section "## {section}"')
    if not re.search(r'^#\s+\S', text, re.M):
        problems.append('missing report title ("# ..." heading)')

    # 2. coverage
    unknown_confirmed = sorted(set(confirmed_ids) - set(finding_ids))
    if unknown_confirmed:
        problems.append(f'--confirmed-ids not in --finding-ids: {unknown_confirmed}')
    for fid in finding_ids:
        if not re.search(rf'#{fid}\b', text):
            problems.append(f'finding #{fid} is in scope but never cited')
    sections = finding_sections(text)
    for fid in sorted(set(sections) - set(finding_ids)):
        problems.append(f'detailed section for finding #{fid}, which is not in --finding-ids')

    # 3 and 4. verdicts and overclaiming, per detailed finding
    for fid, body in sorted(sections.items()):
        verdict_line = next((ln for ln in body.splitlines() if 'verdict' in ln.lower()), None)
        confirmed = fid in confirmed_ids
        if verdict_line is None:
            problems.append(f'finding #{fid}: no "Verdict" line')
        else:
            v = verdict_line.lower()
            if confirmed and 'confirmed attack' not in v:
                problems.append(f'finding #{fid}: verdict should be "Confirmed attack"')
            if not confirmed and ('suspicious' not in v or re.search(r'(?<!un)confirmed attack', v)):
                problems.append(f'finding #{fid}: verdict should be "Suspicious activity (unconfirmed)"')
        if not confirmed:
            for m in OVERCLAIM_RE.finditer(body):
                before = body[max(0, m.start() - 30):m.start()].lower()
                if 'verdict' in body[body.rfind('\n', 0, m.start()) + 1:m.start()].lower():
                    continue  # the verdict line itself is checked above
                if any(neg in before for neg in NEGATIONS):
                    continue
                problems.append(f'finding #{fid}: unconfirmed finding described as "{m.group(0)}"')

    # 5. timestamps
    for m in DATETIME_RE.finditer(text):
        if not TZ_AFTER_RE.match(text[m.end():m.end() + 6]):
            problems.append(f'timestamp without time zone: "{m.group(0)}" (append " UTC")')

    # 6. template leftovers (reported by line number only: placeholder text is arbitrary report
    #    content and could contain a pasted secret, so it is never echoed)
    for m in PLACEHOLDER_RE.finditer(text):
        problems.append(f'template placeholder left in report at line {text.count(chr(10), 0, m.start()) + 1}')

    # 7. credentials. Only the fixed pattern label is reported; the matched text is never
    #    stored or printed (see the CodeQL py/clear-text-logging dismissal in the development log).
    for label, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            problems.append(f'possible credential in report: {label}')

    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description='Validate a security findings report.')
    parser.add_argument('report', type=Path)
    parser.add_argument('--finding-ids', default='', help='Comma-separated IDs of every finding in scope.')
    parser.add_argument('--confirmed-ids', default='', help='Comma-separated IDs whose verdict is Confirmed attack.')
    parser.add_argument('--json', action='store_true', help='Print machine-readable output.')
    args = parser.parse_args(argv)

    if not args.report.is_file():
        print(f'usage error: report not found: {args.report}', file=sys.stderr)
        return 2
    text = args.report.read_text(encoding='utf-8')
    problems = check(text, parse_ids(args.finding_ids), parse_ids(args.confirmed_ids))

    if args.json:
        print(json.dumps({'passed': not problems, 'problems': problems}, indent=2))
    elif problems:
        print(f'FAIL: {len(problems)} problem(s) in {args.report}')
        for p in problems:
            print(f'  - {p}')
    else:
        print(f'PASS: {args.report}')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
