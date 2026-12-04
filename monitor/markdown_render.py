"""Minimal, safe Markdown-to-HTML rendering for security reports.

Security model: every line is HTML-escaped *before* any formatting is added,
so raw HTML in a report can never reach the page. The only tags produced are
the fixed set below. Links are emitted only for site-relative paths ("/...")
and https:// URLs, so `javascript:` and `data:` URLs cannot appear.

Supported subset (what the report template uses): ATX headings, paragraphs,
unordered/ordered lists, pipe tables, blockquotes, fenced code blocks,
horizontal rules, **bold**, *italic*, `inline code`, and [links](/path).
"""

import html
import re

from django.utils.safestring import mark_safe

_TABLE_SEP = re.compile(r'^\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?\s*$')
_HEADING = re.compile(r'^(#{1,6})\s+(.*?)\s*#*\s*$')
_UL = re.compile(r'^\s*[-*+]\s+(.*)$')
_OL = re.compile(r'^\s*\d+[.)]\s+(.*)$')
_HR = re.compile(r'^\s*([-*_])(\s*\1){2,}\s*$')
_CODE = re.compile(r'`([^`]+)`')
_BOLD = re.compile(r'\*\*(.+?)\*\*')
_ITALIC = re.compile(r'(?<![*\w])\*(?!\s)(.+?)(?<!\s)\*(?![*\w])')
_LINK = re.compile(r'\[([^\]]+)\]\(([^)\s]+)\)')


def _safe_url(url):
    # `url` is already HTML-escaped; check the unescaped scheme.
    raw = html.unescape(url).strip()
    if raw.startswith('/') and not raw.startswith('//'):
        return url
    if raw.lower().startswith('https://'):
        return url
    return None


def _inline(escaped):
    """Apply inline formatting to an already-escaped string."""
    codes = []

    def stash(m):
        codes.append(f'<code>{m.group(1)}</code>')
        return f'\x00{len(codes) - 1}\x00'

    text = _CODE.sub(stash, escaped)

    def link(m):
        label, url = m.group(1), m.group(2)
        safe = _safe_url(url)
        if safe is None:
            return label  # drop unsafe link targets, keep the text
        rel = '' if safe.startswith('/') else ' rel="noopener noreferrer nofollow"'
        return f'<a href="{safe}"{rel}>{label}</a>'

    text = _LINK.sub(link, text)
    text = _BOLD.sub(r'<strong>\1</strong>', text)
    text = _ITALIC.sub(r'<em>\1</em>', text)
    return re.sub(r'\x00(\d+)\x00', lambda m: codes[int(m.group(1))], text)


def _cells(line):
    line = line.strip()
    if line.startswith('|'):
        line = line[1:]
    if line.endswith('|'):
        line = line[:-1]
    return [c.strip() for c in line.split('|')]


def render_markdown(source):
    """Render the supported Markdown subset to safe HTML."""
    lines = [html.escape(line, quote=True) for line in source.replace('\r\n', '\n').split('\n')]
    out, i, n = [], 0, len(lines)
    paragraph = []

    def flush_paragraph():
        if paragraph:
            out.append(f'<p>{_inline(" ".join(paragraph))}</p>')
            paragraph.clear()

    while i < n:
        line = lines[i]
        stripped = line.strip()

        if stripped.startswith('```'):
            flush_paragraph()
            i += 1
            block = []
            while i < n and not lines[i].strip().startswith('```'):
                block.append(lines[i])
                i += 1
            out.append(f'<pre><code>{chr(10).join(block)}</code></pre>')
            i += 1
            continue

        if not stripped:
            flush_paragraph()
            i += 1
            continue

        m = _HEADING.match(stripped)
        if m:
            flush_paragraph()
            level = len(m.group(1))
            out.append(f'<h{level}>{_inline(m.group(2))}</h{level}>')
            i += 1
            continue

        if stripped.startswith('|') and i + 1 < n and _TABLE_SEP.match(lines[i + 1].strip()):
            flush_paragraph()
            header = _cells(stripped)
            i += 2
            rows = []
            while i < n and lines[i].strip().startswith('|'):
                rows.append(_cells(lines[i]))
                i += 1
            head = ''.join(f'<th>{_inline(c)}</th>' for c in header)
            body = ''.join('<tr>' + ''.join(f'<td>{_inline(c)}</td>' for c in r) + '</tr>' for r in rows)
            out.append(f'<div class="table-wrap"><table class="table"><thead><tr>{head}</tr></thead>'
                       f'<tbody>{body}</tbody></table></div>')
            continue

        if _HR.match(stripped):
            flush_paragraph()
            out.append('<hr>')
            i += 1
            continue

        if stripped.startswith('&gt;'):
            flush_paragraph()
            quote = []
            while i < n and lines[i].strip().startswith('&gt;'):
                quote.append(lines[i].strip()[4:].strip())
                i += 1
            out.append(f'<blockquote>{_inline(" ".join(quote))}</blockquote>')
            continue

        for pattern, tag in ((_UL, 'ul'), (_OL, 'ol')):
            if pattern.match(line):
                flush_paragraph()
                items = []
                while i < n and pattern.match(lines[i]):
                    items.append(f'<li>{_inline(pattern.match(lines[i]).group(1))}</li>')
                    i += 1
                out.append(f'<{tag}>{"".join(items)}</{tag}>')
                break
        else:
            paragraph.append(stripped)
            i += 1

    flush_paragraph()
    return mark_safe('\n'.join(out))
