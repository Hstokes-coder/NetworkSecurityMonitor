"""Rule-based detection over the events of one LogUpload.

Every rule produces *suspicious activity*, never a confirmed attack: the
finding's verdict stays "Suspicious activity" until an analyst confirms it.

Rules (thresholds come from settings.DETECTION):

  port_scan        one source reaches >= N distinct ports on one target within W minutes
  repeated_denied  one source has >= N denied/dropped attempts to the same target and
                   port within W minutes (a pattern consistent with brute force)
  sensitive_port   an ALLOWED connection to a sensitive service port (Telnet, SMB, RDP, databases)
  large_transfer   one source sends >= N bytes to one target within W minutes

Each rule creates at most one finding per source IP per upload (enforced by a
database constraint) and links the exact events that triggered it. Running
detection again on the same upload creates nothing new and never overwrites
an analyst's status changes.
"""

import ipaddress
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from django.conf import settings
from django.db import transaction

from .models import Finding, NetworkEvent

DEFAULTS = {
    'PORT_SCAN_MIN_PORTS': 20,
    'PORT_SCAN_WINDOW_MINUTES': 5,
    'BRUTE_FORCE_MIN_ATTEMPTS': 20,
    'BRUTE_FORCE_WINDOW_MINUTES': 10,
    'BRUTE_FORCE_CRITICAL_PORTS': [22, 3389],
    'LARGE_TRANSFER_MIN_BYTES': 500_000_000,
    'LARGE_TRANSFER_WINDOW_MINUTES': 60,
    'SENSITIVE_PORTS': {23: 'Telnet', 445: 'SMB', 3389: 'RDP',
                        1433: 'Microsoft SQL Server', 3306: 'MySQL', 5432: 'PostgreSQL'},
    'INTERNAL_NETWORKS': ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'],
}

# Display names for well-known ports, used only in finding descriptions.
# This does not change which ports are "sensitive" (settings.DETECTION['SENSITIVE_PORTS']).
SERVICE_NAMES = {
    20: 'FTP data', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP',
    110: 'POP3', 123: 'NTP', 143: 'IMAP', 161: 'SNMP', 389: 'LDAP', 443: 'HTTPS', 445: 'SMB',
    465: 'SMTPS', 587: 'SMTP submission', 993: 'IMAPS', 995: 'POP3S', 1433: 'Microsoft SQL Server',
    1521: 'Oracle DB', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis',
    8080: 'HTTP alternate', 8443: 'HTTPS alternate', 27017: 'MongoDB',
}

REVIEW_NOTE = ('This is an automated detection of suspicious activity, not a confirmed attack. '
               'An analyst should review the linked events before confirming or dismissing it.')
DENIED_ACTIONS = {NetworkEvent.Action.DENY, NetworkEvent.Action.DROP}


def get_config():
    return {**DEFAULTS, **getattr(settings, 'DETECTION', {})}


@dataclass
class Candidate:
    """A finding the rules want to create, before it is saved."""
    rule: str
    source_ip: str
    risk_level: int
    title: str
    description: str
    events: list = field(default_factory=list)
    destination_ip: str | None = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _group(events, key):
    groups = defaultdict(list)
    for event in events:
        groups[key(event)].append(event)
    return groups


def _flag_windows(events, window, add, remove, meets):
    """Slide a time window over time-sorted events.

    `add`/`remove` update a running state as events enter/leave the window;
    `meets(state, count)` decides whether the current window crosses the threshold.
    Returns (flagged_events, peak) where flagged_events are all events that fall
    inside at least one qualifying window.
    """
    flagged, left, state, peak = set(), 0, {}, None
    for right, event in enumerate(events):
        add(state, event)
        while events[left].timestamp < event.timestamp - window:
            remove(state, events[left])
            left += 1
        score = meets(state, right - left + 1)
        if score is not None:
            flagged.update(range(left, right + 1))
            peak = score if peak is None else max(peak, score)
    return [events[i] for i in sorted(flagged)], peak


def _is_internal(ip, networks):
    address = ipaddress.ip_address(ip)
    return any(address in network for network in networks)


def _targets(events):
    return sorted({e.dst_ip for e in events})


def _single_target(events):
    targets = _targets(events)
    return targets[0] if len(targets) == 1 else None


def _service_name(port, cfg):
    """Human-readable service for a port, e.g. 22 -> 'SSH'."""
    return cfg['SENSITIVE_PORTS'].get(port) or SERVICE_NAMES.get(port, 'unknown service')


def _fmt_bytes(n):
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if n < 1000 or unit == 'TB':
            return f'{n:,.0f} {unit}' if unit == 'B' else f'{n:,.1f} {unit}'
        n /= 1000


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

def detect_port_scans(events, cfg):
    window = timedelta(minutes=cfg['PORT_SCAN_WINDOW_MINUTES'])
    min_ports = cfg['PORT_SCAN_MIN_PORTS']

    def add(state, e):
        state.setdefault('ports', Counter())[e.dst_port] += 1

    def remove(state, e):
        ports = state['ports']
        ports[e.dst_port] -= 1
        if not ports[e.dst_port]:
            del ports[e.dst_port]

    def meets(state, count):
        distinct = len(state['ports'])
        return distinct if distinct >= min_ports else None

    per_source = defaultdict(lambda: {'events': [], 'peak': 0})
    for (src, _dst), group in _group(events, lambda e: (e.src_ip, e.dst_ip)).items():
        flagged, peak = _flag_windows(group, window, add, remove, meets)
        if flagged:
            per_source[src]['events'] += flagged
            per_source[src]['peak'] = max(per_source[src]['peak'], peak)

    for src, hit in per_source.items():
        evs = sorted(hit['events'], key=lambda e: e.timestamp)
        targets = _targets(evs)
        denied = sum(e.action in DENIED_ACTIONS for e in evs)
        yield Candidate(
            rule=Finding.Rule.PORT_SCAN, source_ip=src, risk_level=Finding.Risk.HIGH,
            title=f'Possible port scan from {src}',
            description=(
                f'{src} connected to up to {hit["peak"]} distinct ports on a single host within '
                f'{cfg["PORT_SCAN_WINDOW_MINUTES"]} minutes (threshold: {min_ports}). '
                f'Target(s): {", ".join(targets)}. {denied} of {len(evs)} connection attempts were denied or dropped. '
                f'This pattern is consistent with reconnaissance.\n\n{REVIEW_NOTE}'
            ),
            events=evs, destination_ip=_single_target(evs),
        )


def detect_repeated_denied(events, cfg):
    window = timedelta(minutes=cfg['BRUTE_FORCE_WINDOW_MINUTES'])
    min_attempts = cfg['BRUTE_FORCE_MIN_ATTEMPTS']
    critical_ports = set(cfg['BRUTE_FORCE_CRITICAL_PORTS'])
    denied = [e for e in events if e.action in DENIED_ACTIONS]

    def meets(state, count):
        return count if count >= min_attempts else None

    per_source = defaultdict(lambda: {'events': [], 'peak': 0, 'ports': set()})
    # Group by target *and port*: repeated attempts at one service. A port scan
    # touches each port once, so it does not also trigger this rule.
    for (src, _dst, port), group in _group(denied, lambda e: (e.src_ip, e.dst_ip, e.dst_port)).items():
        flagged, peak = _flag_windows(group, window, lambda s, e: None, lambda s, e: None, meets)
        if flagged:
            hit = per_source[src]
            hit['events'] += flagged
            hit['peak'] = max(hit['peak'], peak)
            hit['ports'].add(port)

    for src, hit in per_source.items():
        evs = sorted(hit['events'], key=lambda e: e.timestamp)
        ports = sorted(hit['ports'])
        critical = bool(critical_ports & hit['ports'])
        services = ', '.join(f'{p} ({_service_name(p, cfg)})' for p in ports)
        yield Candidate(
            rule=Finding.Rule.REPEATED_DENIED, source_ip=src,
            risk_level=Finding.Risk.CRITICAL if critical else Finding.Risk.HIGH,
            title=f'Potential brute-force attempt from {src}',
            description=(
                f'{src} made up to {hit["peak"]} denied or dropped connection attempts to the same '
                f'service within {cfg["BRUTE_FORCE_WINDOW_MINUTES"]} minutes (threshold: {min_attempts}). '
                f'Port(s): {services}. Target(s): {", ".join(_targets(evs))}. '
                f'The firewall blocked these attempts; the log does not show whether any credentials were tried '
                f'or whether any attempt succeeded.'
                + (' Risk is Critical because the targeted service provides remote administrative access.' if critical else '')
                + f'\n\n{REVIEW_NOTE}'
            ),
            events=evs, destination_ip=_single_target(evs),
        )


def detect_sensitive_ports(events, cfg):
    sensitive = cfg['SENSITIVE_PORTS']
    networks = [ipaddress.ip_network(n) for n in cfg['INTERNAL_NETWORKS']]
    hits = [e for e in events if e.action == NetworkEvent.Action.ALLOW and e.dst_port in sensitive]

    for src, evs in _group(hits, lambda e: e.src_ip).items():
        external = not _is_internal(src, networks)
        services = ', '.join(f'{sensitive[p]} ({p})' for p in sorted({e.dst_port for e in evs}))
        yield Candidate(
            rule=Finding.Rule.SENSITIVE_PORT, source_ip=src,
            risk_level=Finding.Risk.HIGH if external else Finding.Risk.MEDIUM,
            title=f'Allowed access to sensitive service from {"external" if external else "internal"} host {src}',
            description=(
                f'{len(evs)} allowed connection(s) from {src} to {services} on {", ".join(_targets(evs))}. '
                + ('The source is outside the internal lab networks, so a sensitive service is reachable from outside. '
                   if external else
                   'The source is an internal host; this may be legitimate administration or lateral movement. ')
                + f'Verify that this access is expected and authorized.\n\n{REVIEW_NOTE}'
            ),
            events=evs, destination_ip=_single_target(evs),
        )


def detect_large_transfers(events, cfg):
    window = timedelta(minutes=cfg['LARGE_TRANSFER_WINDOW_MINUTES'])
    min_bytes = cfg['LARGE_TRANSFER_MIN_BYTES']
    allowed = [e for e in events if e.action == NetworkEvent.Action.ALLOW and e.bytes_sent]

    def add(state, e):
        state['bytes'] = state.get('bytes', 0) + e.bytes_sent

    def remove(state, e):
        state['bytes'] -= e.bytes_sent

    def meets(state, count):
        return state['bytes'] if state['bytes'] >= min_bytes else None

    per_source = defaultdict(lambda: {'events': [], 'peak': 0})
    for (src, _dst), group in _group(allowed, lambda e: (e.src_ip, e.dst_ip)).items():
        flagged, peak = _flag_windows(group, window, add, remove, meets)
        if flagged:
            per_source[src]['events'] += flagged
            per_source[src]['peak'] = max(per_source[src]['peak'], peak)

    for src, hit in per_source.items():
        evs = sorted(hit['events'], key=lambda e: e.timestamp)
        yield Candidate(
            rule=Finding.Rule.LARGE_TRANSFER, source_ip=src, risk_level=Finding.Risk.HIGH,
            title=f'Unusually large data transfer from {src}',
            description=(
                f'{src} sent up to {_fmt_bytes(hit["peak"])} to a single destination within '
                f'{cfg["LARGE_TRANSFER_WINDOW_MINUTES"]} minutes (threshold: {_fmt_bytes(min_bytes)}). '
                f'Destination(s): {", ".join(_targets(evs))}. Large outbound transfers can indicate data '
                f'exfiltration, but are also caused by backups and software updates.\n\n{REVIEW_NOTE}'
            ),
            events=evs, destination_ip=_single_target(evs),
        )


RULES = (detect_port_scans, detect_repeated_denied, detect_sensitive_ports, detect_large_transfers)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run_detection(upload):
    """Run every rule over one upload's events. Returns the list of newly created findings."""
    cfg = get_config()
    events = list(upload.events.order_by('timestamp', 'id'))
    created = []
    with transaction.atomic():
        for rule in RULES:
            for cand in rule(events, cfg):
                if Finding.objects.filter(rule=cand.rule, source_ip=cand.source_ip, upload=upload).exists():
                    continue  # already detected; never overwrite analyst changes
                finding = Finding.objects.create(
                    rule=cand.rule, source_ip=cand.source_ip, destination_ip=cand.destination_ip,
                    upload=upload, risk_level=cand.risk_level, title=cand.title,
                    description=cand.description, event_count=len(cand.events),
                    first_seen=min(e.timestamp for e in cand.events),
                    last_seen=max(e.timestamp for e in cand.events),
                )
                finding.events.set(cand.events)
                created.append(finding)
    return created
