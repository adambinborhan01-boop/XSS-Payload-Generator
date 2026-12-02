
"""
payloads.py - XSS-PG Test Case Manager

Provides non-executable test markers for authorized input-handling
and reflection assessments.

Test markers are used to identify whether user-supplied input is
reflected in an application's response.
"""

from dataclasses import dataclass
from enum import Enum


# ==================================================
# PAYLOAD PROFILE
# ==================================================

class PayloadProfile(str, Enum):
    REFLECTED = "reflected"


# ==================================================
# GENERATED TEST CASE DATA
# ==================================================

@dataclass(frozen=True)
class GeneratedPayload:
    profile: PayloadProfile
    value: str
    description: str
    parameter: str


# ==================================================
# SAFE TEST MARKERS
# ==================================================

# These markers contain no executable JavaScript or HTML.
# They can be used to observe input reflection and handling.

REFLECTED_MARKER = "XSSPG_REFLECT_TEST_001"

REFLECTED_VARIANTS = {
    "basic_marker": "XSSPG_REFLECT_TEST_001",
    "uppercase_marker": "XSSPG_REFLECT_TEST_UPPER",
    "numeric_marker": "XSSPG_REFLECT_TEST_12345",
    "special_character_marker": "XSSPG_REFLECT_TEST_<>&",
}

ALLOWED_PAYLOADS = frozenset(REFLECTED_VARIANTS.values())


# ==================================================
# LIST TEST CASES
# ==================================================

def list_variants(
    profile: PayloadProfile = PayloadProfile.REFLECTED
) -> dict:
    """
    Return the available test markers for a selected profile.
    """

    try:
        selected = PayloadProfile(profile)
    except ValueError as exc:
        raise ValueError(
            f"Unsupported test profile: {profile}"
        ) from exc

    if selected is PayloadProfile.REFLECTED:
        return dict(REFLECTED_VARIANTS)

    raise ValueError(f"Unsupported test profile: {profile}")


# ==================================================
# GENERATE TEST CASE
# ==================================================

def generate_payload(
    profile: PayloadProfile = PayloadProfile.REFLECTED,
    variant: str | None = None,
) -> GeneratedPayload:
    """
    Generate a non-executable input test marker.

    The returned marker is intended for input reflection
    and response-handling analysis.
    """

    try:
        selected = PayloadProfile(profile)
    except ValueError as exc:
        raise ValueError(
            f"Unsupported test profile: {profile}"
        ) from exc

    if selected is not PayloadProfile.REFLECTED:
        raise ValueError(
            f"Unsupported test profile: {profile}"
        )

    key = variant or "basic_marker"

    if key not in REFLECTED_VARIANTS:
        raise ValueError(
            f"Unknown test case '{key}'. "
            f"Available tests: {', '.join(REFLECTED_VARIANTS)}"
        )

    value = REFLECTED_VARIANTS[key]

    return GeneratedPayload(
        profile=selected,
        value=value,
        description=(
            f"Non-executable input reflection marker: {key}. "
            "Used to observe how an application handles supplied input."
        ),
        parameter="user-configured",
    )


# ==================================================
# CUSTOM TEST CASE VALIDATION
# ==================================================

def validate_custom_test_case(
    name: str,
    value: str,
) -> tuple[bool, str]:
    """
    Validate a custom non-executable test marker.
    """

    if not name.strip():
        return False, "Test case name cannot be empty."

    if not value.strip():
        return False, "Test marker cannot be empty."

    if len(value) > 200:
        return False, "Test marker exceeds the 200-character limit."

    if any(
        ord(char) < 32 and char not in "\t\n\r"
        for char in value
    ):
        return False, "Test marker contains unsupported control characters."

    return True, "Test marker accepted."
