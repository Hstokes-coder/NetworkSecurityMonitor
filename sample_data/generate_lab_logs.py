"""Generate synthetic firewall logs for the Network Security Monitor.

All data is fabricated. Addresses come only from:
  * 10.10.0.0/24           private lab network (RFC 1918)
  * 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
                           documentation ranges (RFC 5737), never routed on the internet

Planted scenarios (for the Phase 2 detection rules):
  * Port scan         198.51.100.66 probes 40 ports on 10.10.0.5 in ~2 minutes
  * Brute force       203.0.113.45 makes 35 denied SSH attempts on 10.10.0.5
  * Sensitive ports   192.0.2.77 reaches RDP (3389) on 10.10.0.12; 10.10.0.20 uses Telnet (23) outbound
  * Large transfer    10.10.0.15 sends ~750 MB to 203.0.113.200
plus ~300 rows of ordinary background traffic.

Usage:  python sample_data/generate_lab_logs.py
"""

import csv
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEED = 601  # fixed seed: output is identical on every run
OUT_DIR = Path(__file__).resolve().parent
START = datetime(2026, 12, 1, 8, 0, tzinfo=timezone.utc)
HEADER = ['timestamp', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'protocol', 'action', 'bytes_sent']

WEB_SERVER = '10.10.0.5'
WORKSTATIONS = [f'10.10.0.{n}' for n in range(10, 31)]
EXTERNAL = [f'203.0.113.{n}' for n in (9, 14, 27, 88)] + [f'198.51.100.{n}' for n in (4, 31, 120)]
DNS_SERVER = '192.0.2.53'


def row(rng, ts, src, dst, dport, proto='TCP', action='ALLOW', size=None):
    return [ts.strftime('%Y-%m-%dT%H:%M:%SZ'), src, rng.randint(49152, 65535), dst, dport,
            proto, action, size if size is not None else rng.randint(200, 60_000)]


def generate():
    rng = random.Random(SEED)
    rows = []

    # Background traffic across an 8-hour window.
    for _ in range(300):
        ts = START + timedelta(seconds=rng.randint(0, 8 * 3600))
        kind = rng.random()
        if kind < 0.5:
            rows.append(row(rng, ts, rng.choice(WORKSTATIONS), rng.choice(EXTERNAL), rng.choice([443, 443, 80])))
        elif kind < 0.75:
            rows.append(row(rng, ts, rng.choice(WORKSTATIONS), DNS_SERVER, 53, 'UDP', size=rng.randint(60, 512)))
        else:
            rows.append(row(rng, ts, rng.choice(EXTERNAL), WEB_SERVER, 443))

    # Port scan: 40 distinct ports within ~2 minutes, mostly denied.
    t = START + timedelta(hours=2, minutes=15)
    for port in rng.sample(range(1, 1025), 40):
        t += timedelta(seconds=rng.randint(1, 4))
        rows.append(row(rng, t, '198.51.100.66', WEB_SERVER, port,
                        action='ALLOW' if port in (80, 443) else 'DENY', size=0))

    # SSH brute force: 35 denied attempts over ~10 minutes.
    t = START + timedelta(hours=4)
    for _ in range(35):
        t += timedelta(seconds=rng.randint(5, 25))
        rows.append(row(rng, t, '203.0.113.45', WEB_SERVER, 22, action='DENY', size=0))

    # Sensitive ports: inbound RDP and outbound Telnet that were allowed.
    t = START + timedelta(hours=5, minutes=30)
    for i in range(3):
        rows.append(row(rng, t + timedelta(minutes=i * 7), '192.0.2.77', '10.10.0.12', 3389))
    rows.append(row(rng, START + timedelta(hours=6), '10.10.0.20', '203.0.113.9', 23))

    # Large outbound transfer: ~750 MB in five chunks.
    t = START + timedelta(hours=7)
    for i in range(5):
        rows.append(row(rng, t + timedelta(minutes=i * 3), '10.10.0.15', '203.0.113.200', 443,
                        size=150_000_000 + rng.randint(0, 5_000_000)))

    rows.sort(key=lambda r: r[0])
    with open(OUT_DIR / 'lab_network_logs.csv', 'w', newline='') as fh:
        writer = csv.writer(fh)
        writer.writerow(HEADER)
        writer.writerows(rows)

    # A small file with deliberate mistakes, to demonstrate row-level validation.
    bad_rows = [
        ['2026-12-01T09:00:00Z', '10.10.0.10', '51000', '203.0.113.9', '443', 'TCP', 'ALLOW', '1200'],
        ['2026-12-01T09:00:05Z', '10.10.0.999', '51001', '203.0.113.9', '443', 'TCP', 'ALLOW', '900'],
        ['yesterday', '10.10.0.11', '51002', '203.0.113.9', '443', 'TCP', 'ALLOW', '900'],
        ['2026-12-01T09:00:10Z', '10.10.0.12', '51003', '203.0.113.9', '70000', 'TCP', 'ALLOW', '900'],
        ['2026-12-01T09:00:15Z', '10.10.0.13', '51004', '203.0.113.9', '443', 'SCTP', 'ALLOW', '900'],
        ['2026-12-01T09:00:20Z', '10.10.0.14', '', '192.0.2.53', '53', 'UDP', 'ACCEPT', '80'],
        ['2026-12-01T09:00:25Z', '10.10.0.15', '51005', '203.0.113.9', '443', 'TCP', 'MAYBE', '900'],
    ]
    with open(OUT_DIR / 'lab_network_logs_with_errors.csv', 'w', newline='') as fh:
        writer = csv.writer(fh)
        writer.writerow(HEADER)
        writer.writerows(bad_rows)

    return len(rows), len(bad_rows)


if __name__ == '__main__':
    good, bad = generate()
    print(f'Wrote lab_network_logs.csv ({good} rows) and lab_network_logs_with_errors.csv ({bad} rows).')
