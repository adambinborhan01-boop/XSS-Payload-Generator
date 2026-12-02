
"""
security.py - XSS-PG Authorization and Scope Enforcement

Handles ethical-use confirmation and validates local assessment
targets before the testing process is allowed to continue.

Permits localhost applications with configurable application
base paths, such as DVWA and WebGoat.
"""

import re
from urllib.parse import urlsplit, urlunsplit


# --------------------------------------------------
# LOCAL SCOPE CONFIGURATION
# --------------------------------------------------

ALLOWED_HOSTS = {
    "127.0.0.1",
    "localhost",
    "::1",
}

DEFAULT_TARGET = "http://127.0.0.1:4280"


# --------------------------------------------------
# LEGAL NOTICE
# --------------------------------------------------

LEGAL_NOTICE = """
============================================================
                  ETHICAL USE NOTICE
============================================================

XSS-PG is a web application security testing tool intended
for educational purposes and authorized security assessments.

Only test applications that you own or have explicit
permission to assess.

Unauthorized access, testing, modification, or interference
with computer systems may violate the Malaysian Computer
Crimes Act 1997 and other applicable laws.

This version restricts assessment targets to local
loopback addresses.

The user is responsible for:
- Confirming authorization before testing.
- Defining an appropriate assessment scope.
- Avoiding disruption or damage to applications.
- Stopping testing when authorization is withdrawn.

Do not use this tool against systems without permission.

============================================================
""".strip()


# --------------------------------------------------
# CUSTOM SCOPE ERROR
# --------------------------------------------------

class ScopeError(ValueError):
    """Raised when a target falls outside the permitted scope."""


# --------------------------------------------------
# TARGET VALIDATION
# --------------------------------------------------

def normalize_local_target(raw_target: str) -> str:
    """
    Validate and normalize a locally hosted target URL.

    Permitted hosts:
        localhost
        127.0.0.1
        ::1

    Permitted scheme:
        http

    Permitted paths:
        /
        /WebGoat
        /other-local-application

    Ports:
        Valid TCP ports from 1 to 65535.

    Query parameters, fragments, embedded credentials,
    encoded paths and path traversal are not accepted.

    Returns:
        A normalized local target URL.

    Raises:
        ScopeError: If the target is outside the permitted scope.
    """

    candidate = (raw_target or "").strip() or DEFAULT_TARGET

    # Parse target URL.
    try:
        parts = urlsplit(candidate)

    except ValueError as exc:
        raise ScopeError("Invalid target URL.") from exc

    # Require HTTP.
    if parts.scheme.lower() != "http":
        raise ScopeError(
            "Only http:// local targets are permitted."
        )

    # Reject embedded credentials.
    if "@" in parts.netloc:
        raise ScopeError(
            "Credentials inside the target URL are not permitted."
        )

    # Validate hostname.
    host = (parts.hostname or "").lower()

    if host not in ALLOWED_HOSTS:
        raise ScopeError(
            "Target must use localhost, 127.0.0.1, or ::1."
        )

    # Validate port.
    try:
        port = parts.port

    except ValueError as exc:
        raise ScopeError(
            "Target contains an invalid port."
        ) from exc

    if port is None:
        port = 80

    if not 1 <= port <= 65535:
        raise ScopeError(
            "Port must be between 1 and 65535."
        )

    # Validate application base path.
    path = parts.path.rstrip("/")

    # Permit only simple URL path segments.
    # Encoded characters, backslashes and repeated slashes
    # are intentionally rejected.
    if path and not re.fullmatch(
        r"(?:/[A-Za-z0-9._~-]+)+",
        path
    ):
        raise ScopeError(
            "Application path contains unsupported characters."
        )

    # Reject path traversal.
    if any(segment in {".", ".."} for segment in path.split("/")):
        raise ScopeError(
            "Path traversal is not permitted."
        )

    # Reject query parameters and fragments.
    if parts.query or parts.fragment:
        raise ScopeError(
            "Target URL must not contain query parameters or fragments."
        )

    # Normalize hostname formatting.
    if host == "::1":
        formatted_host = "[::1]"
    else:
        formatted_host = host

    # Build normalized target.
    normalized_target = urlunsplit(
        (
            "http",
            f"{formatted_host}:{port}",
            path,
            "",
            "",
        )
    )

    return normalized_target


# --------------------------------------------------
# AUTHORIZATION CONFIRMATION
# --------------------------------------------------

def require_authorization() -> bool:
    """
    Require explicit user confirmation before assessment.

    The default response is No.

    Returns:
        True if the user confirms authorization.
        False if the user declines or does not confirm.
    """

    print("\n")
    print(LEGAL_NOTICE)
    print()

    try:
        answer = input(
            "Do you confirm that you own or have permission "
            "to test this local application? [y/N]: "
        )

    except (EOFError, KeyboardInterrupt):
        print("\n[ CANCELLED ] Authorization was not confirmed.")
        return False

    return answer.strip().lower() in {"y", "yes"}
