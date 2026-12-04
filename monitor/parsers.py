"""CSV network log parsing and import.

Expected columns (header names are case-insensitive, order does not matter):

    required: timestamp, src_ip, dst_ip, dst_port, protocol, action
    optional: src_port, bytes_sent

Invalid rows are skipped and reported with their line number; valid rows are
imported. The whole import runs in one transaction, so a failure part-way
through never leaves a half-imported upload behind.
"""

import csv
import hashlib
import io
import ipaddress
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone

from django.conf import settings
from django.db import IntegrityError, transaction

from .models import LogUpload, NetworkEvent

REQUIRED_COLUMNS = ('timestamp', 'src_ip', 'dst_ip', 'dst_port', 'protocol', 'action')
OPTIONAL_COLUMNS = ('src_port', 'bytes_sent')
ALLOWED_EXTENSIONS = ('.csv',)

# Common firewall vocabulary mapped to our canonical actions.
ACTION_ALIASES = {
    'ALLOW': 'ALLOW', 'ACCEPT': 'ALLOW', 'PERMIT': 'ALLOW', 'PASS': 'ALLOW',
    'DENY': 'DENY', 'REJECT': 'DENY', 'BLOCK': 'DENY',
    'DROP': 'DROP',
}
PROTOCOLS = {'TCP', 'UDP', 'ICMP', 'OTHER'}
BULK_BATCH_SIZE = 1000
MAX_BYTES = 2**63 - 1  # PostgreSQL bigint upper bound


class LogImportError(Exception):
    """The file as a whole cannot be imported (wrong type, too large, bad header, duplicate)."""


class RowError(ValueError):
    """A single row failed validation."""


@dataclass
class ParseResult:
    events: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    total_rows: int = 0


# ---------------------------------------------------------------------------
# Field validators
# ---------------------------------------------------------------------------

def _is_uint(value):
    # isdigit() alone accepts characters like '²' that int() rejects.
    return value.isascii() and value.isdigit() and len(value) <= 20


def _parse_timestamp(value):
    if not value:
        raise RowError('timestamp is required')
    try:
        ts = datetime.fromisoformat(value)
    except ValueError:
        raise RowError(f'invalid timestamp "{value[:40]}" (use ISO 8601, e.g. 2026-12-01T14:03:22Z)')
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)  # naive times are treated as UTC


def _parse_ip(value, name):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise RowError(f'invalid {name} "{value[:45]}"')


def _parse_port(value, name, required):
    if value == '':
        if required:
            raise RowError(f'{name} is required')
        return None
    if not _is_uint(value) or not 0 <= int(value) <= 65535:
        raise RowError(f'{name} must be an integer 0-65535, got "{value[:10]}"')
    return int(value)


def _parse_choice(value, name, mapping):
    key = value.upper()
    if key not in mapping:
        raise RowError(f'invalid {name} "{value[:20]}" (allowed: {", ".join(sorted(set(mapping)))})')
    return mapping[key]


def _parse_bytes(value):
    if value == '':
        return 0
    if not _is_uint(value) or int(value) > MAX_BYTES:
        raise RowError(f'bytes_sent must be a non-negative integer, got "{value[:20]}"')
    return int(value)


def parse_row(row):
    """Validate one CSV row (dict with normalized keys) and return NetworkEvent kwargs."""
    get = lambda key: (row.get(key) or '').strip()  # noqa: E731
    return {
        'timestamp': _parse_timestamp(get('timestamp')),
        'src_ip': _parse_ip(get('src_ip'), 'src_ip'),
        'src_port': _parse_port(get('src_port'), 'src_port', required=False),
        'dst_ip': _parse_ip(get('dst_ip'), 'dst_ip'),
        'dst_port': _parse_port(get('dst_port'), 'dst_port', required=True),
        'protocol': _parse_choice(get('protocol'), 'protocol', {p: p for p in PROTOCOLS}),
        'action': _parse_choice(get('action'), 'action', ACTION_ALIASES),
        'bytes_sent': _parse_bytes(get('bytes_sent')),
    }


# ---------------------------------------------------------------------------
# File-level parsing
# ---------------------------------------------------------------------------

def parse_csv_text(text):
    """Parse decoded CSV text into validated event kwargs and line-numbered errors."""
    reader = csv.DictReader(io.StringIO(text, newline=''))
    if not reader.fieldnames:
        raise LogImportError('The file is empty.')

    reader.fieldnames = [(name or '').strip().lower() for name in reader.fieldnames]
    missing = [c for c in REQUIRED_COLUMNS if c not in reader.fieldnames]
    if missing:
        raise LogImportError(f'Missing required column(s): {", ".join(missing)}. '
                             f'Expected: {", ".join(REQUIRED_COLUMNS + OPTIONAL_COLUMNS)}.')

    result = ParseResult()
    try:
        for row in reader:
            if not any((v or '').strip() for k, v in row.items() if k is not None):
                continue  # skip blank lines
            result.total_rows += 1
            try:
                result.events.append(parse_row(row))
            except RowError as exc:
                result.errors.append(f'Line {reader.line_num}: {exc}')
    except csv.Error as exc:
        raise LogImportError(f'Malformed CSV near line {reader.line_num}: {exc}')
    return result


def import_log_csv(uploaded_file, user=None, detect=True):
    """Validate, parse, and store an uploaded CSV file, then run detection rules.

    Returns the LogUpload. Detection runs in the same transaction as the import.

    Raises LogImportError when the file cannot be imported at all.
    """
    filename = os.path.basename(uploaded_file.name or 'upload.csv')[:255]
    if not filename.lower().endswith(ALLOWED_EXTENSIONS):
        raise LogImportError('Only .csv files are accepted.')

    max_size = settings.MAX_LOG_UPLOAD_SIZE
    if uploaded_file.size > max_size:
        raise LogImportError(f'File is too large ({uploaded_file.size:,} bytes). '
                             f'Maximum is {max_size:,} bytes.')

    raw = uploaded_file.read(max_size + 1)
    if len(raw) > max_size:  # never trust the reported size alone
        raise LogImportError(f'File is too large. Maximum is {max_size:,} bytes.')

    sha256 = hashlib.sha256(raw).hexdigest()
    existing = LogUpload.objects.filter(sha256=sha256).first()
    if existing:
        raise LogImportError(f'This file was already imported as "{existing.original_filename}".')

    try:
        text = raw.decode('utf-8-sig')  # tolerate a BOM from Excel exports
    except UnicodeDecodeError:
        raise LogImportError('File must be UTF-8 encoded text.')
    if '\x00' in text:
        raise LogImportError('File contains binary data and is not a valid CSV.')

    result = parse_csv_text(text)
    if result.total_rows == 0:
        raise LogImportError('The file has a header but no data rows.')

    if not result.events:
        status = LogUpload.Status.FAILED
    elif result.errors:
        status = LogUpload.Status.PARTIAL
    else:
        status = LogUpload.Status.PROCESSED

    try:
        with transaction.atomic():
            upload = LogUpload.objects.create(
                original_filename=filename, sha256=sha256, size_bytes=len(raw), uploaded_by=user,
                status=status, total_rows=result.total_rows, imported_rows=len(result.events),
                rejected_rows=len(result.errors), errors=result.errors[:LogUpload.MAX_STORED_ERRORS],
            )
            NetworkEvent.objects.bulk_create(
                (NetworkEvent(upload=upload, **kwargs) for kwargs in result.events),
                batch_size=BULK_BATCH_SIZE,
            )
            if detect and result.events:
                from .detection import run_detection  # local import avoids a cycle
                run_detection(upload)
    except IntegrityError:
        # Lost a race with a concurrent upload of the same file.
        raise LogImportError('This file was already imported.')
    return upload
