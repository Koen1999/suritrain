from typing import Any

from django.conf import settings
from django.http import HttpRequest


def platform_settings(request: HttpRequest) -> dict[str, Any]:  # noqa: ARG001
    return {
        "REGISTRATION_ALLOWED": getattr(settings, "REGISTRATION_ALLOWED", False),
        "REGISTRATION_PASSWORD": getattr(settings, "REGISTRATION_PASSWORD", None),
        "SURITRAIN_DOMAIN": settings.SURITRAIN_DOMAIN,
        "SURITRAIN_URL": settings.SURITRAIN_URL,
        "SURITRAIN_CONTACT_EMAIL": settings.SURITRAIN_CONTACT_EMAIL,
        "SURITRAIN_ORGANIZER_NAME": settings.SURITRAIN_ORGANIZER_NAME,
        "UMAMI_SCRIPT_URL": settings.UMAMI_SCRIPT_URL,
        "UMAMI_WEBSITE_ID": settings.UMAMI_WEBSITE_ID,
    }
