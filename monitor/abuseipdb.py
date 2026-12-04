"""AbuseIPDB v2 client with database caching and rate-limit handling.

    from monitor.abuseipdb import check_ip
    result = check_ip('203.0.113.7')      # -> ReputationResult
    result.reputation.abuse_confidence_score

Design notes
- Only public, globally routable unicast addresses are sent to AbuseIPDB.
  Private, loopback, link-local, documentation, reserved and multicast
  addresses raise NonPublicIP without any network call.
- Results are cached in the IPReputation table for ABUSEIPDB_CACHE_HOURS.
- On HTTP 429, or when the API reports zero remaining requests, all lookups
  pause until the reset time; no requests are sent while paused.
- If a live lookup fails and an older cached result exists, that result is
  returned with `stale=True` so callers can label it.
- The API key is sent only in the request header and never appears in
  exceptions, log messages or stored data.
"""

import ipaddress
import logging
import time
from dataclasses import dataclass
from datetime import datetime, timezone as dt_timezone

from django.conf import settings
from django.core.cache import cache
from django.utils import timezone
from django.utils.dateparse import parse_datetime

import requests

from .models import IPReputation

logger = logging.getLogger(__name__)

PAUSE_CACHE_KEY = 'abuseipdb:paused_until'
DEFAULT_PAUSE_SECONDS = 60
MAX_PAUSE_SECONDS = 24 * 60 * 60


class AbuseIPDBError(Exception):
    """Lookup failed. The message is safe to show to users."""


class NotConfigured(AbuseIPDBError):
    pass


class InvalidIP(AbuseIPDBError):
    pass


class NonPublicIP(AbuseIPDBError):
    pass


class RateLimited(AbuseIPDBError):
    def __init__(self, message, retry_at):
        super().__init__(message)
        self.retry_at = retry_at


@dataclass
class ReputationResult:
    reputation: IPReputation
    from_cache: bool
    stale: bool = False
    warning: str = ''


# ---------------------------------------------------------------------------
# Address validation
# ---------------------------------------------------------------------------

def normalize_ip(value):
    """Return the canonical string form of an IP address, or raise InvalidIP."""
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        raise InvalidIP(f'"{str(value)[:45]}" is not a valid IPv4 or IPv6 address.')


def is_checkable(ip):
    """True if the address is public unicast and may be sent to AbuseIPDB."""
    address = ipaddress.ip_address(ip)
    return address.is_global and not address.is_multicast


# ---------------------------------------------------------------------------
# Rate-limit pause
# ---------------------------------------------------------------------------

def paused_until():
    """Return the datetime until which lookups are paused, or None."""
    ts = cache.get(PAUSE_CACHE_KEY)
    if ts and ts > time.time():
        return datetime.fromtimestamp(ts, tz=dt_timezone.utc)
    return None


def _pause(seconds):
    seconds = max(1, min(int(seconds), MAX_PAUSE_SECONDS))
    until = time.time() + seconds
    cache.set(PAUSE_CACHE_KEY, until, timeout=seconds)
    logger.warning('AbuseIPDB lookups paused for %s seconds (rate limit).', seconds)
    return datetime.fromtimestamp(until, tz=dt_timezone.utc)


def _seconds_until_reset(response):
    """Seconds to wait, from Retry-After or X-RateLimit-Reset (epoch seconds)."""
    retry_after = response.headers.get('Retry-After', '')
    if retry_after.isdigit():
        return int(retry_after)
    reset = response.headers.get('X-RateLimit-Reset', '')
    if reset.isdigit():
        return max(int(reset) - int(time.time()), 1)
    return DEFAULT_PAUSE_SECONDS


# ---------------------------------------------------------------------------
# API call
# ---------------------------------------------------------------------------

def _request(ip):
    """Call the AbuseIPDB check endpoint and return the `data` dict."""
    try:
        response = requests.get(
            settings.ABUSEIPDB_API_URL,
            headers={'Key': settings.ABUSEIPDB_API_KEY, 'Accept': 'application/json'},
            params={'ipAddress': ip, 'maxAgeInDays': settings.ABUSEIPDB_MAX_AGE_DAYS},
            timeout=settings.ABUSEIPDB_TIMEOUT,
        )
    except requests.Timeout:
        raise AbuseIPDBError('AbuseIPDB did not respond in time. Try again later.')
    except requests.RequestException as exc:
        # Log the exception type only; messages can include request details.
        logger.warning('AbuseIPDB request failed: %s', type(exc).__name__)
        raise AbuseIPDBError('Could not reach AbuseIPDB. Check the network connection.')

    status = response.status_code
    if status == 429:
        retry_at = _pause(_seconds_until_reset(response))
        raise RateLimited('AbuseIPDB rate limit reached.', retry_at)
    if status in (401, 403):
        logger.error('AbuseIPDB rejected the API key (HTTP %s).', status)
        raise NotConfigured('AbuseIPDB rejected the API key. Check ABUSEIPDB_API_KEY in the server configuration.')
    if status == 422:
        raise InvalidIP('AbuseIPDB rejected this address as invalid.')
    if status >= 500:
        raise AbuseIPDBError(f'AbuseIPDB is temporarily unavailable (HTTP {status}).')
    if status != 200:
        raise AbuseIPDBError(f'Unexpected response from AbuseIPDB (HTTP {status}).')

    # A successful response that used the last request in the quota pauses
    # further lookups until the quota resets.
    if response.headers.get('X-RateLimit-Remaining') == '0':
        _pause(_seconds_until_reset(response))

    try:
        data = response.json()['data']
        int(data['abuseConfidenceScore'])
    except (ValueError, KeyError, TypeError):
        raise AbuseIPDBError('AbuseIPDB returned a response that could not be read.')
    return data


def _text(value, limit):
    return str(value or '')[:limit]


def _save(ip, data, user):
    score = min(max(int(data['abuseConfidenceScore']), 0), 100)
    last = parse_datetime(data['lastReportedAt']) if data.get('lastReportedAt') else None
    reputation, _ = IPReputation.objects.update_or_create(
        ip_address=ip,
        defaults={
            'abuse_confidence_score': score,
            'total_reports': max(int(data.get('totalReports') or 0), 0),
            'num_distinct_users': max(int(data.get('numDistinctUsers') or 0), 0),
            'last_reported_at': last,
            'country_code': _text(data.get('countryCode'), 2),
            'usage_type': _text(data.get('usageType'), 100),
            'isp': _text(data.get('isp'), 255),
            'domain': _text(data.get('domain'), 255),
            'is_tor': bool(data.get('isTor')),
            'is_whitelisted': data.get('isWhitelisted'),
            'checked_at': timezone.now(),
            'checked_by': user,
        },
    )
    return reputation


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def check_ip(value, user=None, force_refresh=False):
    """Return the reputation of a public IP, using the cache when it is fresh.

    Raises InvalidIP, NonPublicIP, NotConfigured, RateLimited or AbuseIPDBError.
    """
    ip = normalize_ip(value)
    if not is_checkable(ip):
        raise NonPublicIP(f'{ip} is a private, reserved or documentation address. '
                          'It is not sent to AbuseIPDB.')

    cached = IPReputation.objects.filter(ip_address=ip).first()
    if cached and cached.is_fresh() and not force_refresh:
        return ReputationResult(cached, from_cache=True)

    def fallback(exc):
        if cached:
            return ReputationResult(cached, from_cache=True, stale=True,
                                    warning=f'{exc} Showing the result cached on '
                                            f'{cached.checked_at:%Y-%m-%d %H:%M} UTC.')
        raise exc

    if not settings.ABUSEIPDB_API_KEY:
        return fallback(NotConfigured('AbuseIPDB is not configured. Set ABUSEIPDB_API_KEY in the server environment.'))

    until = paused_until()
    if until:
        return fallback(RateLimited(f'AbuseIPDB rate limit reached; lookups resume at {until:%H:%M} UTC.', until))

    try:
        data = _request(ip)
    except AbuseIPDBError as exc:
        return fallback(exc)
    return ReputationResult(_save(ip, data, user), from_cache=False)
