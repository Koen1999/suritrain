"""Django settings for the SuriTrain platform.

Deployment-specific values (secrets, domain, database credentials, time zone, ...) are read
from environment variables. With Docker Compose these come from the `.env` file in the repository
root; see `.env.example` for every option and its default.

For the full list of Django settings, see https://docs.djangoproject.com/en/5.2/ref/settings/
"""

import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured


def env_str(name: str, default: str = "") -> str:
    """Read a string from the environment, treating an empty value as unset."""
    value = os.environ.get(name, "").strip()
    return value if value != "" else default


def env_bool(name: str, default: bool) -> bool:
    value = env_str(name)
    if value == "":
        return default
    return value.lower() in ("1", "true", "yes", "on")


# Build paths inside the project like this: BASE_DIR / 'subdir'.
BASE_DIR = Path(__file__).resolve().parent.parent

# SECURITY WARNING: don't run with debug turned on in production!
DEBUG = env_bool("DJANGO_DEBUG", False)

# SECURITY WARNING: keep the secret key used in production secret!
SECRET_KEY = env_str("DJANGO_SECRET_KEY")
if SECRET_KEY == "":
    if not DEBUG:
        raise ImproperlyConfigured(
            "DJANGO_SECRET_KEY is not set. Copy .env.example to .env and set a long random value."
        )
    SECRET_KEY = "insecure-development-key"  # noqa: S105

# The public domain name of this SuriTrain instance, e.g. used in absolute links.
SURITRAIN_DOMAIN = env_str("SURITRAIN_DOMAIN", "suritrain.teuwen.net")
SURITRAIN_URL = f"https://{SURITRAIN_DOMAIN}"
# Contact address shown on the website.
SURITRAIN_CONTACT_EMAIL = env_str("SURITRAIN_CONTACT_EMAIL")
# Shown in the website footer.
SURITRAIN_ORGANIZER_NAME = env_str(
    "SURITRAIN_ORGANIZER_NAME", "The SuriTrain organizers"
)

ALLOWED_HOSTS = [
    SURITRAIN_DOMAIN,
    f"www.{SURITRAIN_DOMAIN}",
    "localhost",
    "127.0.0.1",
    "django.localhost",
    "host.docker.internal",
]
CSRF_TRUSTED_ORIGINS = [f"https://{SURITRAIN_DOMAIN}", f"https://*.{SURITRAIN_DOMAIN}"]

INTERNAL_IPS = ["localhost"]
INTERNAL_IPS += ["172.30.1.%d" % i for i in range(256)]
INTERNAL_IPS += ["172.30.2.%d" % i for i in range(256)]
INTERNAL_IPS += ["172.30.3.%d" % i for i in range(256)]
INTERNAL_IPS += ["192.168.178.%d" % i for i in range(256)]

# Setup support for proxy headers
USE_X_FORWARDED_HOST = True
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")


# Application definition

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "main",
    "debug_toolbar",
    "django.contrib.sitemaps",
]

MIDDLEWARE = [
    # "django.middleware.gzip.GZipMiddleware", # handled by nginx
    "debug_toolbar.middleware.DebugToolbarMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    # "django.middleware.locale.LocaleMiddleware"
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    # Site-wide page caching is intentionally not enabled: nearly every page is user-specific and
    # live (test results, leaderboard), so caching whole responses would show stale data.
    "django.middleware.http.ConditionalGetMiddleware",
]

ROOT_URLCONF = "djangosite.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "djangosite.context_processors.handout",
                "djangosite.context_processors.platform_settings",
            ],
        },
    },
]

WSGI_APPLICATION = "djangosite.wsgi.application"


# Database
# https://docs.djangoproject.com/en/5.2/ref/settings/#databases

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "HOST": env_str("DATABASE_HOST", "postgres"),
        "PORT": 5432,
        "USER": "postgres",
        "PASSWORD": env_str("POSTGRES_PASSWORD"),
        "NAME": "django",
        "CONN_MAX_AGE": 0,
        "CONN_HEALTH_CHECKS": True,
        "OPTIONS": {
            "pool": {
                "min_size": 1,
                # One connection for each thread of a web server process.
                "max_size": max(2, int(env_str("UWSGI_THREADS", "2"))),
                "timeout": 10,
            },
        },
    }
}


# Password validation
# https://docs.djangoproject.com/en/5.2/ref/settings/#auth-password-validators

AUTH_PASSWORD_VALIDATORS = [
    # {
    #     "NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator",
    # },
    # {
    #     "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
    #     "OPTIONS": {
    #         "min_length": 6,
    #     },
    # },
    # {
    #     "NAME": "django.contrib.auth.password_validation.CommonPasswordValidator",
    # },
    # {
    #     "NAME": "django.contrib.auth.password_validation.NumericPasswordValidator",
    # },
]

PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher",
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.BCryptSHA256PasswordHasher",
]

# Internationalization
# https://docs.djangoproject.com/en/5.2/topics/i18n/

LANGUAGE_CODE = "en-us"
USE_I18N = True

USE_TZ = True
TIME_ZONE = env_str("TIME_ZONE", "Europe/Amsterdam")


# Static files (CSS, JavaScript, Images)
# https://docs.djangoproject.com/en/5.2/howto/static-files/

STATIC_ROOT = "/djangosite_dynamic/static/"
STATIC_URL = "static/"

STATICFILES_DIRS = [
    BASE_DIR / "static",
]

STATICFILES_FINDERS = (
    "django.contrib.staticfiles.finders.FileSystemFinder",
    "django.contrib.staticfiles.finders.AppDirectoriesFinder",
)

MEDIA_URL = "media/"
MEDIA_ROOT = "/djangosite_data/media/"

SITE_ID = 1

# Default primary key field type
# https://docs.djangoproject.com/en/5.2/ref/settings/#default-auto-field

DEFAULT_AUTO_FIELD = "django.db.models.AutoField"

# Security settings
X_FRAME_OPTIONS = "DENY"
SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "strict-origin"
CSRF_COOKIE_SECURE = True


# Logging
LOG_DIR = Path(env_str("DJANGO_LOG_DIR", "/djangosite_data/logs"))

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "verbose": {
            "format": "{levelname} {asctime} {module} {process:d} {thread:d} {message}",
            "style": "{",
        },
        "simple": {
            "format": "{levelname} {message}",
            "style": "{",
        },
    },
    "handlers": {
        "console": {
            "level": "DEBUG",
            "class": "logging.StreamHandler",
            "formatter": "simple",
        },
        "file": {
            "level": "DEBUG",
            "class": "logging.handlers.TimedRotatingFileHandler",
            "filename": str(LOG_DIR / "django.log"),
            "formatter": "verbose",
            "interval": 1,
            "backupCount": 7,
        },
    },
    "loggers": {
        "root": {
            "handlers": ["file", "console"],
            "level": "INFO",
            "propagate": True,
        },
        "django": {
            "handlers": ["file", "console"],
            "level": "INFO",
            "propagate": False,
        },
        "djangosite": {
            "handlers": ["file", "console"],
            "level": "DEBUG",
            "propagate": False,
        },
        "main": {
            "handlers": ["file", "console"],
            "level": "DEBUG",
            "propagate": False,
        },
    },
}

LOGIN_REDIRECT_URL = "/"

# Web analytics (optional). Without a website ID, the Umami tracking script is disabled.
UMAMI_SCRIPT_URL = f"https://umami.{SURITRAIN_DOMAIN}/script.js"
UMAMI_WEBSITE_ID = env_str("UMAMI_WEBSITE_ID")

# CTF Platform settings

# True if you want participants to sign up themselves, False if you want to add them manually.
REGISTRATION_ALLOWED: bool = env_bool("REGISTRATION_ALLOWED", True)
# The code required for participants to register themselves. When set to an empty value, anyone can
# register without a code.
REGISTRATION_PASSWORD: str = os.environ.get("REGISTRATION_PASSWORD", "SOC").strip()
# The leaderboard group participants are assigned to when they register themselves. This option can be
# changed between consecutive experiments to hide other participant groups from the new group while
# keeping their data in the backend.
REGISTRATION_LEADERBOARD_GROUP: str = env_str(
    "REGISTRATION_LEADERBOARD_GROUP", "Leaderboard - SOC"
)
# The group participants are assigned to when they register themselves. This option is only relevant to
# uniquely identify experiment groups in postprocessing the collected data for research.
REGISTRATION_EXPERIMENT_GROUP: str = "Experiment Group - 1"
# Contains the handout of each experiment group, e.g. group1/handout.pdf for "Experiment Group - 1".
HANDOUT_DIR: Path = BASE_DIR / "handouts"

# True if scenarios should be presented in a random order, mostly relevant to scientific experiments.
# False if you want to present them in the order they are added to the database after the provided priority.
RANDOMIZED_SCENARIO_ORDER: bool = env_bool("RANDOMIZED_SCENARIO_ORDER", True)
# True if scenarios should be locked until the previous scenario is completed, False if you want to allow
# participants to access all scenarios at once.
REQUIRE_SCENARIO_UNLOCKING: bool = env_bool("REQUIRE_SCENARIO_UNLOCKING", True)
# The number of seconds after which a scenario is automatically unlocked after the previous scenario is
# attempted. This prevents participants from being stuck in a scenario for too long, especially if they
# are not able to complete it.
UNLOCK_AFTER_SECONDS: int = 60 * 5

# The dashboard may consume additional computational resources and may not be necessary for all use
# cases. Set to True to disable the dashboard and save resources.
DISABLE_DASHBOARD: bool = env_bool("DISABLE_DASHBOARD", False)
# Seconds to wait between consecutive rebuilds of the dashboard data.
DASHBOARD_REFRESH_SECONDS: int = 60

# The base URL from which remote test workers download PCAPs (served by nginx under /media/).
PCAP_HOST_URL: str = SURITRAIN_URL

# Maximum time in seconds Suricata may take to validate a rule.
SURICATA_VALIDATE_TIMEOUT: int = 15
