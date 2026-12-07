"""
url_based.py - XSS-PG URL-Based Catalogue

Category 5: URL-Based XSS

Contains five educational URL-related XSS references.

Security:
- Does not execute JavaScript.
- Does not navigate to untrusted destinations.
- Does not submit executable payloads.
- Uses harmless values for safe demonstrations.
- Requires manual review where appropriate.
"""


CATEGORY_ID = "CAT-05"
CATEGORY_NAME = "URL-Based XSS"
CATEGORY_TECHNIQUE = "URL-based input handling"
CATEGORY_CONTEXT = "URL and HTML URL attribute context"


VARIANTS = {

    "URL-01": {
        "variant_id": "URL-01",
        "name": "Anchor HREF Context",
        "technique": "Anchor href handling",
        "context": "HTML anchor URL attribute",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "user-controlled URLs are handled inside "
            "HTML anchor elements."
        ),

        "purpose": (
            "Demonstrates why applications should validate "
            "and safely handle URLs before placing them "
            "inside link destinations."
        ),

        "assessment_method": "Safe URL attribute inspection",
        "safe_demo_marker": "XSSPG_URL01_TEST",
        "automatic_submission": False,

        "execution_note": (
            "Educational reference only. Does not navigate "
            "to the supplied URL or execute code."
        )
    },

    "URL-02": {
        "variant_id": "URL-02",
        "name": "Image SRC Context",
        "technique": "Image source URL handling",
        "context": "HTML image source attribute",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "user-controlled URLs are handled inside "
            "HTML image source attributes."
        ),

        "purpose": (
            "Demonstrates why applications should validate "
            "image source URLs and prevent unsafe values."
        ),

        "assessment_method": "Safe URL attribute inspection",
        "safe_demo_marker": "XSSPG_URL02_TEST",
        "automatic_submission": False,

        "execution_note": (
            "Educational reference only. Does not load "
            "untrusted external resources."
        )
    },

    "URL-03": {
        "variant_id": "URL-03",
        "name": "URL Scheme Handling",
        "technique": "URL scheme validation",
        "context": "URL scheme and destination",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "browsers and applications interpret URL schemes."
        ),

        "purpose": (
            "Demonstrates why applications should allow "
            "only approved URL schemes and reject unsafe "
            "destinations."
        ),

        "assessment_method": "URL scheme inspection",
        "safe_demo_marker": "XSSPG_URL03_TEST",
        "automatic_submission": False,

        "execution_note": (
            "Uses URL parsing and validation only. "
            "Does not navigate to unsafe URL schemes."
        )
    },

    "URL-04": {
        "variant_id": "URL-04",
        "name": "Encoded URL Input",
        "technique": "URL encoding and decoding",
        "context": "Encoded URL input",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "URL-encoded input is represented and processed."
        ),

        "purpose": (
            "Demonstrates why applications must handle "
            "encoded input consistently during URL validation."
        ),

        "assessment_method": "Safe encoding inspection",
        "safe_demo_marker": "XSSPG_URL04_TEST",
        "automatic_submission": False,

        "execution_note": (
            "Uses harmless text for encoding comparisons. "
            "Does not execute or navigate to encoded input."
        )
    },

    "URL-05": {
        "variant_id": "URL-05",
        "name": "URL Validation",
        "technique": "URL validation and allowlisting",
        "context": "Application URL validation",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "applications validate user-supplied URLs."
        ),

        "purpose": (
            "Demonstrates how URL allowlisting and validation "
            "can help prevent unsafe URL handling."
        ),

        "assessment_method": "URL validation inspection",
        "safe_demo_marker": "XSSPG_URL05_TEST",
        "automatic_submission": False,

        "execution_note": (
            "Uses local parsing and validation. "
            "Does not open or request untrusted destinations."
        )
    }
}


def get_category_information():
    """
    Return the category information.
    """

    return {
        "category_id": CATEGORY_ID,
        "name": CATEGORY_NAME,
        "technique": CATEGORY_TECHNIQUE,
        "context": CATEGORY_CONTEXT,
        "variant_count": len(VARIANTS)
    }


def get_variants():
    """
    Return all URL-based variants.
    """

    return [
        variant.copy()
        for variant in VARIANTS.values()
    ]


def get_variant(variant_id):
    """
    Return one variant using its ID.

    Example: get_variant("URL-01")
    """

    if not isinstance(variant_id, str):
        return None

    variant_id = variant_id.strip().upper()

    result = VARIANTS.get(variant_id)

    if result is None:
        return None

    return result.copy()


def list_variants():
    """
    Display all available URL-based variants.
    """

    print("\n========== URL-BASED XSS ==========")

    for variant in VARIANTS.values():
        print(
            f"[{variant['variant_id']}] "
            f"{variant['name']}"
        )

    print("===================================")
