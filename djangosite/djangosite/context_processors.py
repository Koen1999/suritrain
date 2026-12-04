from typing import Any

from django.conf import settings
from django.contrib.auth.models import User
from django.http import HttpRequest

from main.utils import get_suricata_docs_url, get_user_handout


def handout(request: HttpRequest) -> dict[str, Any]:
    # A function, so that the lookup only happens in templates that use it.
    def has_handout() -> bool:
        user = request.user
        return isinstance(user, User) and get_user_handout(user) is not None

    return {"has_handout": has_handout}


def platform_settings(request: HttpRequest) -> dict[str, Any]:  # noqa: ARG001
    return {
        "REGISTRATION_ALLOWED": getattr(settings, "REGISTRATION_ALLOWED", False),
        "REGISTRATION_PASSWORD": getattr(settings, "REGISTRATION_PASSWORD", None),
        "SURICATA_DOCS_URL": get_suricata_docs_url(),
        "SURITRAIN_DOMAIN": settings.SURITRAIN_DOMAIN,
        "SURITRAIN_URL": settings.SURITRAIN_URL,
        "SURITRAIN_CONTACT_EMAIL": settings.SURITRAIN_CONTACT_EMAIL,
        "SURITRAIN_ORGANIZER_NAME": settings.SURITRAIN_ORGANIZER_NAME,
        "UMAMI_SCRIPT_URL": settings.UMAMI_SCRIPT_URL,
        "UMAMI_WEBSITE_ID": settings.UMAMI_WEBSITE_ID,
    }
