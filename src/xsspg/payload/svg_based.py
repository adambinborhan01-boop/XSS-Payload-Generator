"""
svg_based.py - XSS-PG SVG-Based Catalogue

Category 3: SVG-Based XSS

Contains four educational SVG-related XSS references.

Security:
- Does not execute JavaScript.
- Does not submit executable payloads.
- Uses harmless markers for safe demonstrations.
- Requires manual review where appropriate.
"""


CATEGORY_ID = "CAT-03"
CATEGORY_NAME = "SVG-Based XSS"
CATEGORY_TECHNIQUE = "Scalable Vector Graphics (SVG)"
CATEGORY_CONTEXT = "SVG element and attribute context"


VARIANTS = {

    "SVG-01": {
        "variant_id": "SVG-01",
        "name": "SVG Load Event",
        "technique": "SVG loading event",
        "context": "SVG element context",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "SVG elements handle loading-related events."
        ),

        "purpose": (
            "Demonstrates why applications must safely "
            "handle user-controlled content placed inside "
            "SVG elements."
        ),

        "assessment_method": "Safe markup inspection",
        "safe_demo_marker": "XSSPG_SVG01_TEST",
        "automatic_submission": False,

        "execution_note": (
            "Educational reference only. No executable "
            "event-handler code is submitted."
        )
    },

    "SVG-02": {
        "variant_id": "SVG-02",
        "name": "SVG Element Event",
        "technique": "SVG element event handling",
        "context": "SVG element attributes",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining event "
            "handling associated with different SVG elements."
        ),

        "purpose": (
            "Demonstrates how SVG elements and their "
            "attributes should be handled when processing "
            "untrusted input."
        ),

        "assessment_method": "Safe markup inspection",
        "safe_demo_marker": "XSSPG_SVG02_TEST",
        "automatic_submission": False,

        "execution_note": (
            "Educational reference only. No executable "
            "event-handler code is submitted."
        )
    },

    "SVG-03": {
        "variant_id": "SVG-03",
        "name": "SVG Animation Event",
        "technique": "SVG animation event handling",
        "context": "SVG animation elements",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "SVG animation elements behave in browsers."
        ),

        "purpose": (
            "Demonstrates why applications should review "
            "untrusted content involving SVG animation "
            "elements."
        ),

        "assessment_method": "Manual review",
        "safe_demo_marker": "XSSPG_SVG03_TEST",
        "automatic_submission": False,

        "execution_note": (
            "Requires review of SVG animation behaviour. "
            "No executable event-handler code is submitted."
        )
    },

    "SVG-04": {
        "variant_id": "SVG-04",
        "name": "SVG Embedded Content",
        "technique": "SVG embedded content",
        "context": "SVG document and embedded content",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "SVG content is embedded and interpreted "
            "by web browsers."
        ),

        "purpose": (
            "Demonstrates how browser parsing and SVG "
            "content handling can affect web application "
            "security."
        ),

        "assessment_method": "Manual review",
        "safe_demo_marker": "XSSPG_SVG04_TEST",
        "automatic_submission": False,

        "execution_note": (
            "Requires review of the SVG embedding method "
            "and browser behaviour. No executable code "
            "is submitted."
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
    Return all SVG variants.
    """

    return [
        variant.copy()
        for variant in VARIANTS.values()
    ]


def get_variant(variant_id):
    """
    Return one SVG variant using its ID.

    Example: get_variant("SVG-01")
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
    Display all available SVG variants.
    """

    print("\n========== SVG-BASED XSS ==========")

    for variant in VARIANTS.values():
        print(
            f"[{variant['variant_id']}] "
            f"{variant['name']}"
        )

    print("===================================")
