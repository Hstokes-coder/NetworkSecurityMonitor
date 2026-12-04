"""Shared imports, constants and factories for the monitor test suite.

All network data is synthetic: RFC 1918 (10.10.0.0/24) and RFC 5737
documentation addresses only.
"""

import os  # noqa: F401
import subprocess  # noqa: F401
import sys  # noqa: F401
from datetime import date, datetime, timedelta, timezone as dt_timezone  # noqa: F401
from pathlib import Path

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission  # noqa: F401
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import IntegrityError, transaction  # noqa: F401
from django.test import Client, TestCase, override_settings  # noqa: F401
from django.urls import reverse  # noqa: F401

from monitor.detection import run_detection  # noqa: F401
from monitor.models import Finding, FindingStatusChange, LogUpload, NetworkEvent  # noqa: F401
from monitor.parsers import LogImportError, import_log_csv, parse_csv_text  # noqa: F401
from monitor.roles import ANALYST, LEAD_ANALYST, VIEWER  # noqa: F401

BASE_DIR = Path(settings.BASE_DIR)
SAMPLE_DIR = BASE_DIR / 'sample_data'
TEST_PASSWORD = 'Lab-Test-Passw0rd!'  # test-only credential for throwaway test users

LAB_SRC = '203.0.113.10'
LAB_DST = '192.0.2.20'

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=dt_timezone.utc)
SCANNER, ATTACKER, EXTERNAL_HOST = '198.51.100.66', '203.0.113.45', '192.0.2.77'
SERVER, WORKSTATION, REMOTE = '10.10.0.5', '10.10.0.20', '203.0.113.200'

HEADER = 'timestamp,src_ip,src_port,dst_ip,dst_port,protocol,action,bytes_sent\n'
GOOD_ROW = '2026-12-01T09:00:00Z,203.0.113.10,51000,192.0.2.20,443,TCP,ALLOW,1200\n'


def make_upload(sha='a' * 64, **kwargs):
    return LogUpload.objects.create(original_filename='lab.csv', sha256=sha, size_bytes=100, **kwargs)


def csv_file(body, name='lab.csv', header=HEADER):
    return SimpleUploadedFile(name, (header + body).encode('utf-8'), content_type='text/csv')


def sample_file(name='lab_network_logs.csv'):
    return SimpleUploadedFile(name, (SAMPLE_DIR / name).read_bytes(), content_type='text/csv')


def make_user(username, role=None, **extra):
    """Create a user, optionally in one of the monitor role groups."""
    user = get_user_model().objects.create_user(username, password=TEST_PASSWORD, **extra)
    if role:
        user.groups.add(Group.objects.get(name=role))
    return user
