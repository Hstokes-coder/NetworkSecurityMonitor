"""Gunicorn production configuration: `gunicorn -c gunicorn.conf.py config.wsgi`.

Values can be overridden with environment variables set on the host.
"""

import multiprocessing
import os

bind = os.environ.get('GUNICORN_BIND', f"0.0.0.0:{os.environ.get('PORT', '8000')}")
workers = int(os.environ.get('WEB_CONCURRENCY', min(multiprocessing.cpu_count() * 2 + 1, 4)))
timeout = int(os.environ.get('GUNICORN_TIMEOUT', '60'))   # CSV import + detection must finish in this time
graceful_timeout = 30
keepalive = 5

# Request-size hardening. Upload bodies are limited in Django (MAX_LOG_UPLOAD_SIZE,
# SizeLimitedUploadHandler) and by the reverse proxy; these cap request headers.
limit_request_line = 4094
limit_request_fields = 100
limit_request_field_size = 8190

# Only trust X-Forwarded-* from the local reverse proxy (nginx on the same host). On a PaaS whose
# instances are reachable only through its load balancer (e.g. Render), set GUNICORN_FORWARDED_ALLOW_IPS='*'.
forwarded_allow_ips = os.environ.get('GUNICORN_FORWARDED_ALLOW_IPS', '127.0.0.1')

accesslog = '-'
errorlog = '-'
# Don't log query strings (they can contain search terms and IPs). Log the X-Forwarded-For chain so the
# number of trusted proxies (DJANGO_TRUSTED_PROXY_COUNT) can be verified on the host.
access_log_format = '%(h)s xff="%({x-forwarded-for}i)s" "%(m)s %(U)s" %(s)s %(B)s %(M)sms'
