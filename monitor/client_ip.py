"""Client IP resolution for login lockouts (django-axes).

Behind N trusted reverse proxies, each proxy appends the address it received
the request from to X-Forwarded-For, so the real client is the Nth entry from
the right. Entries further left are supplied by the client and can be forged,
so they are never used. With TRUSTED_PROXY_COUNT = 0 (the default, for direct
connections) the header is ignored and REMOTE_ADDR is used.
"""

import ipaddress

from django.conf import settings


def get_client_ip(request):
    remote = request.META.get('REMOTE_ADDR', '')
    count = getattr(settings, 'TRUSTED_PROXY_COUNT', 0)
    if count <= 0:
        return remote or None
    forwarded = [p.strip() for p in request.META.get('HTTP_X_FORWARDED_FOR', '').split(',') if p.strip()]
    if len(forwarded) < count:
        return remote or None  # fewer hops than configured: don't trust the header
    candidate = forwarded[-count]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return remote or None
