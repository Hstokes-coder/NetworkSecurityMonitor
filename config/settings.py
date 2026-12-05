"""
Django settings for the Network Security Monitor project.

All secrets and environment-specific values are read from environment
variables (loaded from a local, git-ignored `.env` file in development).
See `.env.example` for the full list of supported variables.
"""

import os
from datetime import timedelta
from pathlib import Path

import dj_database_url
from django.core.exceptions import ImproperlyConfigured
from django.utils.csp import CSP
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent

# Load variables from .env (if present). Real environment variables win.
load_dotenv(BASE_DIR / '.env', override=False)


def env_bool(name, default=False):
    return os.environ.get(name, str(default)).strip().lower() in {'1', 'true', 'yes', 'on'}


def env_list(name, default=''):
    return [item.strip() for item in os.environ.get(name, default).split(',') if item.strip()]


# ---------------------------------------------------------------------------
# Core security
# ---------------------------------------------------------------------------

# DEBUG is OFF unless explicitly enabled.
DEBUG = env_bool('DJANGO_DEBUG', False)

SECRET_KEY = os.environ.get('DJANGO_SECRET_KEY', '')
if not SECRET_KEY:
    if DEBUG:
        # Throwaway key for local development only; never used in production.
        SECRET_KEY = 'dev-only-insecure-key-do-not-use-in-production'
    else:
        raise ImproperlyConfigured('DJANGO_SECRET_KEY must be set when DJANGO_DEBUG is off.')

ALLOWED_HOSTS = env_list('DJANGO_ALLOWED_HOSTS', 'localhost,127.0.0.1' if DEBUG else '')
CSRF_TRUSTED_ORIGINS = env_list('DJANGO_CSRF_TRUSTED_ORIGINS')


# ---------------------------------------------------------------------------
# Applications
# ---------------------------------------------------------------------------

INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'axes',  # login attempt limiting
    'monitor.apps.MonitorConfig',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'whitenoise.middleware.WhiteNoiseMiddleware',  # serves static files in production
    'django.middleware.csp.ContentSecurityPolicyMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    # Every view requires login unless explicitly marked @login_not_required.
    'django.contrib.auth.middleware.LoginRequiredMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    # Must be last: turns locked-out login attempts into the lockout page.
    'axes.middleware.AxesMiddleware',
]

AUTHENTICATION_BACKENDS = [
    'axes.backends.AxesStandaloneBackend',  # must be first: refuses locked-out attempts
    'django.contrib.auth.backends.ModelBackend',
]

ROOT_URLCONF = 'config.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
                'monitor.context_processors.pending_account_requests',
            ],
        },
    },
]

WSGI_APPLICATION = 'config.wsgi.application'


# ---------------------------------------------------------------------------
# Database — PostgreSQL. In production, set DATABASE_URL (with sslmode=require);
# locally, the DB_* variables are used. DB_ENGINE=sqlite is for offline testing only.
# ---------------------------------------------------------------------------

if os.environ.get('DATABASE_URL'):
    DATABASES = {'default': dj_database_url.parse(
        os.environ['DATABASE_URL'],
        conn_max_age=int(os.environ.get('DB_CONN_MAX_AGE', '60')),
        conn_health_checks=True,
        # Required behind a transaction-mode pooler such as Neon's PgBouncer ("-pooler" host).
        disable_server_side_cursors=env_bool('DB_DISABLE_SERVER_SIDE_CURSORS', False),
    )}
    if not DATABASES['default']['ENGINE'].endswith('postgresql'):
        raise ImproperlyConfigured('DATABASE_URL must point to a PostgreSQL database.')
elif os.environ.get('DB_ENGINE', 'postgresql').lower() == 'sqlite':
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': BASE_DIR / 'db.sqlite3',
        }
    }
else:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.postgresql',
            'NAME': os.environ.get('DB_NAME', 'network_security_monitor'),
            'USER': os.environ.get('DB_USER', 'nsm_user'),
            'PASSWORD': os.environ.get('DB_PASSWORD', ''),
            'HOST': os.environ.get('DB_HOST', 'localhost'),
            'PORT': os.environ.get('DB_PORT', '5432'),
            'CONN_MAX_AGE': int(os.environ.get('DB_CONN_MAX_AGE', '60')),
            'CONN_HEALTH_CHECKS': True,
            'OPTIONS': {'sslmode': os.environ.get('DB_SSLMODE', 'prefer')},
        }
    }

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'


# ---------------------------------------------------------------------------
# Password validation
# ---------------------------------------------------------------------------

AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator', 'OPTIONS': {'min_length': 12}},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]


# ---------------------------------------------------------------------------
# Internationalization
# ---------------------------------------------------------------------------

LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True


# ---------------------------------------------------------------------------
# Static and uploaded files
# ---------------------------------------------------------------------------

STATIC_URL = 'static/'
STATICFILES_DIRS = [BASE_DIR / 'static']
STATIC_ROOT = BASE_DIR / 'staticfiles'

# Production: hashed, compressed files built by `collectstatic` and served by WhiteNoise.
STORAGES = {
    'default': {'BACKEND': 'django.core.files.storage.FileSystemStorage'},
    'staticfiles': {'BACKEND': (
        'django.contrib.staticfiles.storage.StaticFilesStorage' if DEBUG
        else 'whitenoise.storage.CompressedManifestStaticFilesStorage')},
}

MEDIA_URL = 'media/'
MEDIA_ROOT = BASE_DIR / 'media'

# Upper bound for uploaded CSV log files (bytes). Default 5 MB.
MAX_LOG_UPLOAD_SIZE = int(os.environ.get('MAX_LOG_UPLOAD_SIZE', str(5 * 1024 * 1024)))

# Non-file request bodies (forms) are small; uploads are limited separately below.
DATA_UPLOAD_MAX_MEMORY_SIZE = 1024 * 1024

FILE_UPLOAD_HANDLERS = [
    'monitor.uploads.SizeLimitedUploadHandler',  # aborts oversized files while streaming
    'django.core.files.uploadhandler.MemoryFileUploadHandler',
    'django.core.files.uploadhandler.TemporaryFileUploadHandler',
]
# Owner-only permissions on any temporary upload files.
FILE_UPLOAD_PERMISSIONS = 0o600


# ---------------------------------------------------------------------------
# Authentication & sessions
# ---------------------------------------------------------------------------

LOGIN_URL = 'login'
LOGIN_REDIRECT_URL = 'monitor:dashboard'
LOGOUT_REDIRECT_URL = 'login'
SESSION_COOKIE_AGE = int(os.environ.get('DJANGO_SESSION_COOKIE_AGE', str(8 * 60 * 60)))  # one work shift
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
SESSION_COOKIE_SAMESITE = 'Lax'
CSRF_COOKIE_HTTPONLY = True

# ---------------------------------------------------------------------------
# Login attempt limiting (django-axes). A username + client IP pair is locked
# for 30 minutes after 5 failures, so an attacker elsewhere can't lock out a
# real user. Attempts are stored in PostgreSQL, so all workers share them.
# ---------------------------------------------------------------------------

AXES_FAILURE_LIMIT = int(os.environ.get('AXES_FAILURE_LIMIT', '5'))
AXES_COOLOFF_TIME = timedelta(minutes=int(os.environ.get('AXES_COOLOFF_MINUTES', '30')))
AXES_LOCKOUT_PARAMETERS = [['username', 'ip_address']]
AXES_RESET_ON_SUCCESS = True
AXES_LOCKOUT_TEMPLATE = 'registration/locked_out.html'
AXES_CLIENT_IP_CALLABLE = 'monitor.client_ip.get_client_ip'
# Number of reverse proxies in front of Django that append to X-Forwarded-For.
# 0 (default) ignores the header entirely, so clients cannot spoof their IP.
TRUSTED_PROXY_COUNT = int(os.environ.get('DJANGO_TRUSTED_PROXY_COUNT', '0'))

# Self-service account requests (per client IP, on the shared cache).
REGISTRATION_MAX_ATTEMPTS_PER_HOUR = int(os.environ.get('REGISTRATION_MAX_ATTEMPTS_PER_HOUR', '10'))
REGISTRATION_MAX_ACCOUNTS_PER_DAY = int(os.environ.get('REGISTRATION_MAX_ACCOUNTS_PER_DAY', '3'))
REGISTRATION_MAX_PENDING = int(os.environ.get('REGISTRATION_MAX_PENDING', '100'))  # site-wide cap


# ---------------------------------------------------------------------------
# Detection rule thresholds (see monitor/detection.py). Integers can be
# overridden with environment variables of the same name prefixed DETECTION_.
# ---------------------------------------------------------------------------

def env_int(name, default):
    return int(os.environ.get(name, default))


DETECTION = {
    'PORT_SCAN_MIN_PORTS': env_int('DETECTION_PORT_SCAN_MIN_PORTS', 20),
    'PORT_SCAN_WINDOW_MINUTES': env_int('DETECTION_PORT_SCAN_WINDOW_MINUTES', 5),
    'BRUTE_FORCE_MIN_ATTEMPTS': env_int('DETECTION_BRUTE_FORCE_MIN_ATTEMPTS', 20),
    'BRUTE_FORCE_WINDOW_MINUTES': env_int('DETECTION_BRUTE_FORCE_WINDOW_MINUTES', 10),
    'BRUTE_FORCE_CRITICAL_PORTS': [22, 3389],
    'LARGE_TRANSFER_MIN_BYTES': env_int('DETECTION_LARGE_TRANSFER_MIN_BYTES', 500_000_000),
    'LARGE_TRANSFER_WINDOW_MINUTES': env_int('DETECTION_LARGE_TRANSFER_WINDOW_MINUTES', 60),
    'SENSITIVE_PORTS': {
        23: 'Telnet', 445: 'SMB', 3389: 'RDP',
        1433: 'Microsoft SQL Server', 3306: 'MySQL', 5432: 'PostgreSQL',
    },
    # Sources outside these networks are treated as external.
    'INTERNAL_NETWORKS': ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'],
}


# ---------------------------------------------------------------------------
# Third-party API credentials (used in later phases)
# ---------------------------------------------------------------------------

ABUSEIPDB_API_KEY = os.environ.get('ABUSEIPDB_API_KEY', '')
ABUSEIPDB_API_URL = 'https://api.abuseipdb.com/api/v2/check'
ABUSEIPDB_MAX_AGE_DAYS = min(max(env_int('ABUSEIPDB_MAX_AGE_DAYS', 90), 1), 365)  # API accepts 1-365
ABUSEIPDB_CACHE_HOURS = env_int('ABUSEIPDB_CACHE_HOURS', 24)
ABUSEIPDB_TIMEOUT = (5, 10)  # (connect, read) seconds

# Django account the MCP server acts as (see `python manage.py setup_mcp_agent`).
MCP_AGENT_USERNAME = os.environ.get('MCP_AGENT_USERNAME', 'mcp-agent')


# ---------------------------------------------------------------------------
# Production hardening (active whenever DEBUG is off)
# ---------------------------------------------------------------------------

SESSION_COOKIE_HTTPONLY = True
X_FRAME_OPTIONS = 'DENY'

# Content Security Policy: the app uses no inline scripts or styles and loads
# nothing from other origins. Enforced in production; report-only while DEBUG
# so Django's debug pages (which use inline styles) still render.
_CSP = {
    'default-src': [CSP.NONE],
    'script-src': [CSP.SELF],
    'style-src': [CSP.SELF],
    'img-src': [CSP.SELF, 'data:'],
    'font-src': [CSP.SELF],
    'connect-src': [CSP.SELF],
    'form-action': [CSP.SELF],
    'base-uri': [CSP.NONE],
    'frame-ancestors': [CSP.NONE],
}
if DEBUG:
    SECURE_CSP_REPORT_ONLY = _CSP
else:
    SECURE_CSP = _CSP
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = 'same-origin'

if not DEBUG:
    SECURE_SSL_REDIRECT = env_bool('DJANGO_SECURE_SSL_REDIRECT', True)
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    # __Secure- prefix: browsers accept these cookies only over HTTPS with Secure set.
    SESSION_COOKIE_NAME = '__Secure-sessionid'
    CSRF_COOKIE_NAME = '__Secure-csrftoken'
    SECURE_HSTS_SECONDS = int(os.environ.get('DJANGO_SECURE_HSTS_SECONDS', '31536000'))
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD = env_bool('DJANGO_SECURE_HSTS_PRELOAD', False)
    # Most PaaS hosts terminate TLS at a proxy and set this header.
    SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')


# ---------------------------------------------------------------------------
# Cache — PostgreSQL-backed so every worker process shares it (used for the
# AbuseIPDB rate-limit pause). Create the table with `manage.py createcachetable`.
# ---------------------------------------------------------------------------

CACHES = {
    'default': {
        'BACKEND': 'django.core.cache.backends.db.DatabaseCache',
        'LOCATION': 'nsm_cache',
    }
}


# ---------------------------------------------------------------------------
# Email & logging
# ---------------------------------------------------------------------------

MAILERS = {
    'default': {
        'BACKEND': os.environ.get(
            'DJANGO_EMAIL_BACKEND',
            'django.core.mail.backends.console.EmailBackend' if DEBUG
            else 'django.core.mail.backends.smtp.EmailBackend',
        ),
    },
}

LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'handlers': {'console': {'class': 'logging.StreamHandler'}},
    'root': {'handlers': ['console'], 'level': os.environ.get('DJANGO_LOG_LEVEL', 'INFO')},
}
