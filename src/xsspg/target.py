
"""
target.py - XSS-PG Local Target Availability Checker

Checks whether an authorized local web application is reachable.

This module does not identify specific web applications,
crawl pages, or inspect application content.
"""

from urllib.error import HTTPError, URLError
from urllib.request import (
    HTTPRedirectHandler,
    ProxyHandler,
    Request,
    build_opener,
)

from .security import ScopeError, normalize_local_target

# REDIRECT PROTECTION

class _NoRedirectHandler(HTTPRedirectHandler):
    """Prevent requests from following redirects."""

    def redirect_request(
        self, request, file_pointer, code, message, headers, new_url
    ):
        return None

# TARGET AVAILABILITY CHECK

def check_target(
    target: str,
    timeout: float = 3.0,
) -> tuple[bool, str]:
    """
    Check whether a local application responds.

    Returns:
        (available, message)

    Only the configured local base URL is checked.
    Redirects are not followed.
    """

    try:
        target = normalize_local_target(target)

    except ScopeError as exc:
        return False, f"Target scope rejected: {exc}"

    request = Request(
        target,
        headers={
            "User-Agent": "XSS-PG-Local-Assessment/1.0",
        },
        method="GET",
    )

    opener = build_opener(
        ProxyHandler({}),
        _NoRedirectHandler(),
    )

    try:
        with opener.open(request, timeout=timeout) as response:

            status = response.status

            if 200 <= status < 400:
                return True, (
                    f"Local application is reachable. "
                    f"HTTP status: {status}"
                )

            return False, (
                f"Application returned HTTP status {status}."
            )

    except HTTPError as exc:

        # Redirect responses are not followed.
        if 300 <= exc.code < 400:
            return False, (
                f"Target returned HTTP redirect {exc.code}. "
                "Redirects are disabled for scope protection."
            )

        return False, (
            f"Target returned HTTP error {exc.code}."
        )

    except URLError as exc:

        reason = getattr(exc, "reason", None)

        if isinstance(reason, TimeoutError) or (
            "timed out" in str(reason).lower()
        ):
            return False, (
                f"Target did not respond within {timeout} seconds."
            )

        return False, (
            f"Local application is unavailable: {reason}"
        )

    except (TimeoutError, OSError) as exc:

        return False, (
            f"Unable to connect to local application: {exc}"
        )
