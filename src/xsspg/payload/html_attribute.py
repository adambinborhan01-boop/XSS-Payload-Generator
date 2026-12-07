"""
html_attribute.py - XSS-PG HTML Attribute Catalogue

Category 4: HTML Attribute Context

Contains five educational HTML attribute context references.

Security:
- Does not execute JavaScript.
- Does not submit executable payloads.
- Uses harmless markers for safe demonstrations.
- Requires manual review where appropriate.
"""


CATEGORY_ID = "CAT-04"
CATEGORY_NAME = "HTML Attribute Context"
CATEGORY_TECHNIQUE = "HTML attribute injection context"
CATEGORY_CONTEXT = "HTML attribute context"


VARIANTS = {

    "AT-01": {
        "variant_id": "AT-01",
        "name": "Double-Quoted Attribute",
        "technique": "Double-quoted HTML attribute",
        "context": "Double-quoted attribute value",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "user-controlled input is interpreted inside "
            "a double-quoted HTML attribute."
        ),

        "purpose": (
            "Demonstrates why applications must correctly "
            "encode untrusted input before placing it "
            "inside double-quoted attributes."
        ),

        "assessment_method": "Safe markup inspection",
        "safe_demo_marker": "XSSPG_AT01_TEST",

        "execution_note": (
            "Educational reference only. No executable "
            "attribute-breaking example is submitted."
        )
    },

    "AT-02": {
        "variant_id": "AT-02",
        "name": "Single-Quoted Attribute",
        "technique": "Single-quoted HTML attribute",
        "context": "Single-quoted attribute value",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "user-controlled input is interpreted inside "
            "a single-quoted HTML attribute."
        ),

        "purpose": (
            "Demonstrates why applications must correctly "
            "encode untrusted input before placing it "
            "inside single-quoted attributes."
        ),

        "assessment_method": "Safe markup inspection",
        "safe_demo_marker": "XSSPG_AT02_TEST",

        "execution_note": (
            "Educational reference only. No executable "
            "attribute-breaking example is submitted."
        )
    },

    "AT-03": {
        "variant_id": "AT-03",
        "name": "Unquoted Attribute",
        "technique": "Unquoted HTML attribute",
        "context": "Unquoted attribute value",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "browsers interpret values in HTML attributes "
            "that do not use quotation marks."
        ),

        "purpose": (
            "Demonstrates why applications should use "
            "properly quoted attributes and safe output "
            "encoding."
        ),

        "assessment_method": "Safe markup inspection",
        "safe_demo_marker": "XSSPG_AT03_TEST",

        "execution_note": (
            "Educational reference only. No executable "
            "attribute-breaking example is submitted."
        )
    },

    "AT-04": {
        "variant_id": "AT-04",
        "name": "Attribute Boundary",
        "technique": "HTML attribute boundary handling",
        "context": "HTML attribute boundary",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "special characters may affect the boundaries "
            "of an HTML attribute."
        ),

        "purpose": (
            "Demonstrates why special characters in "
            "untrusted input must be handled correctly "
            "to prevent changes to HTML structure."
        ),

        "assessment_method": "Safe markup inspection",
        "safe_demo_marker": "XSSPG_AT04_TEST",

        "execution_note": (
            "Educational reference only. Uses harmless "
            "markers to inspect attribute boundaries."
        )
    },

    "AT-05": {
        "variant_id": "AT-05",
        "name": "Event Attribute Context",
        "technique": "HTML event-handler attribute context",
        "context": "HTML event-handler attribute",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "event-handler attributes are interpreted "
            "in HTML elements."
        ),

        "purpose": (
            "Demonstrates why untrusted input should not "
            "be inserted into executable HTML event-handler "
            "attributes."
        ),

        "assessment_method": "Manual review",
        "safe_demo_marker": "XSSPG_AT05_TEST",

        "execution_note": (
            "Requires manual review of event-handler "
            "attributes. No executable JavaScript is submitted."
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
    Return all HTML attribute variants.
    """

    return list(VARIANTS.values())


def get_variant(variant_id):
    """
    Return one variant using its ID.

    Example: get_variant("AT-01")
    """

    return VARIANTS.get(variant_id)


def list_variants():
    """
    Display all available HTML attribute variants.
    """

    print("\n========== HTML ATTRIBUTE CONTEXT ==========")

    for variant in VARIANTS.values():
        print(
            f"[{variant['variant_id']}] "
            f"{variant['name']}"
        )

    print("============================================")
