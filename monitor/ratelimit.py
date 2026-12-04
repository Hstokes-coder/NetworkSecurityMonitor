"""Small fixed-window rate limiter on the shared (PostgreSQL) cache.

Counts are shared by every worker process because CACHES uses the database
backend. Used for registration; login attempts are limited by django-axes.
"""

from django.core.cache import cache


def hit(key, limit, window_seconds):
    """Record one event for `key`; return True if the limit is now exceeded."""
    cache.add(key, 0, timeout=window_seconds)  # no-op if the window already exists
    try:
        count = cache.incr(key)
    except ValueError:  # key expired between add() and incr()
        cache.set(key, 1, timeout=window_seconds)
        count = 1
    return count > limit


def count(key):
    return cache.get(key, 0)
