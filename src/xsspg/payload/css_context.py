"""
css_context.py - XSS-PG CSS Context Catalogue

Category 8: CSS-Based XSS Context

Contains four educational CSS context references.

Security:
- Does not execute JavaScript.
- Does not submit executable payloads.
- Uses harmless markers for safe demonstrations.
- Focuses on CSS parsing and input handling.
- Requires manual review where appropriate.
"""


CATEGORY_ID = "CAT-08"
CATEGORY_NAME = "CSS-Based XSS Context"
CATEGORY_TECHNIQUE = "CSS context and input handling"
CATEGORY_CONTEXT = "CSS properties, style attributes and style elements"


VARIANTS = {

    "CSS-01": {
        "variant_id": "CSS-01",
        "name": "Inline Style Attribute",
        "technique": "HTML inline style attribute",
        "context": "CSS inside an HTML attribute",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "applications handle user-controlled values "
            "inside an HTML style attribute."
        ),

        "purpose": (
            "Demonstrates why applications should validate "
            "CSS values before placing them inside inline "
            "style attributes."
        ),

        "assessment_method": "HTML attribute inspection",
        "safe_demo_marker": "XSSPG_CSS01_TEST",

        "execution_note": (
            "Uses harmless text markers only. "
            "No executable code or unsafe CSS is submitted."
        )
    },

    "CSS-02": {
        "variant_id": "CSS-02",
        "name": "Style Element Context",
        "technique": "CSS style element handling",
        "context": "CSS inside an HTML style element",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "user-controlled content may be handled inside "
            "an HTML style element."
        ),

        "purpose": (
            "Demonstrates why untrusted input should not "
            "be inserted directly into CSS style content."
        ),

        "assessment_method": "HTML and CSS source inspection",
        "safe_demo_marker": "XSSPG_CSS02_TEST",

        "execution_note": (
            "Does not insert untrusted content into a "
            "style element. Manual review may be required."
        )
    },

    "CSS-03": {
        "variant_id": "CSS-03",
        "name": "CSS URL Handling",
        "technique": "URL values inside CSS properties",
        "context": "CSS URL and resource reference",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "applications handle URL values used by "
            "CSS properties."
        ),

        "purpose": (
            "Demonstrates why CSS resource URLs should "
            "be validated and restricted to approved "
            "resource types and destinations."
        ),

        "assessment_method": "CSS URL inspection",
        "safe_demo_marker": "XSSPG_CSS03_TEST",

        "execution_note": (
            "Does not navigate to or load untrusted "
            "external resources."
        )
    },

    "CSS-04": {
        "variant_id": "CSS-04",
        "name": "CSS Parsing Context",
        "technique": "CSS syntax and parsing",
        "context": "CSS declaration and parsing context",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "browsers parse CSS declarations and handle "
            "user-controlled CSS values."
        ),

        "purpose": (
            "Demonstrates why applications should validate "
            "CSS input and avoid treating untrusted values "
            "as unrestricted CSS code."
        ),

        "assessment_method": "CSS source inspection and manual review",
        "safe_demo_marker": "XSSPG_CSS04_TEST",

        "execution_note": (
            "No untrusted CSS is applied to the target page. "
            "Manual review may be required."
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
    Return all CSS context variants.
    """

    return list(VARIANTS.values())


def get_variant(variant_id):
    """
    Return one variant using its ID.

    Example: get_variant("CSS-01")
    """

    return VARIANTS.get(variant_id)


def list_variants():
    """
    Display all available CSS context variants.
    """

    print("\n========== CSS-BASED XSS CONTEXT ==========")

    for variant in VARIANTS.values():
        print(
            f"[{variant['variant_id']}] "
            f"{variant['name']}"
        )

    print("===========================================")
