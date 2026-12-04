from django import template

from monitor.abuseipdb import is_checkable
from monitor.models import IPReputation

register = template.Library()


@register.filter
def rep_level(score):
    """Map an abuse confidence score (0-100) to an IPReputation.Level."""
    if score is None:
        return ''
    return IPReputation(abuse_confidence_score=score).level


@register.filter
def checkable_ip(ip):
    """True if the IP is public and may be sent to AbuseIPDB."""
    try:
        return bool(ip) and is_checkable(ip)
    except ValueError:
        return False
