"""
script_element.py - XSS-PG Script Element Category

Stores educational references and safe assessment information
for Script Element XSS techniques.

Security:
- Educational examples are displayed as escaped text.
- Executable examples are not submitted to targets.
- Automated assessment uses harmless text markers only.
- This module does not execute JavaScript.
"""


CATEGORY_INFO = {
    "category_id": "CAT-01",
    "category": "Script Element",
    "technique": "HTML script element",
    "description": (
        "Educational references involving HTML script elements "
        "and their handling by web applications."
    )
}


VARIANTS = {

    "ST-01": {
        "variant_id": "ST-01",
        "name": "Basic Script Element",
        "technique": "HTML script element",
        "context": "HTML element context",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference demonstrating a basic "
            "HTML script element in an XSS context."
        ),

        "purpose": (
            "Explains how user-controlled input may be interpreted "
            "as an HTML script element."
        ),

        "reference_example": (
            "&lt;script&gt;[educational example]&lt;/script&gt;"
        ),

        "assessment_method": "Safe HTML markup inspection",
        "safe_demo_marker": "XSSPG_ST01_TEST",
        "automatic_submission": False,

        "execution_note": (
            "Educational reference only. No executable "
            "JavaScript is submitted or evaluated."
        )
    },

    "ST-02": {
        "variant_id": "ST-02",
        "name": "Script Element with Attributes",
        "technique": "HTML script element with attributes",
        "context": "HTML element and attribute context",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining additional "
            "attributes associated with an HTML script element."
        ),

        "purpose": (
            "Demonstrates that script elements may contain "
            "attributes that affect how browsers process them."
        ),

        "reference_example": (
            "&lt;script [attribute examples]&gt;"
            "[educational example]&lt;/script&gt;"
        ),

        "assessment_method": "Safe HTML markup inspection",
        "safe_demo_marker": "XSSPG_ST02_TEST",
        "automatic_submission": False,

        "execution_note": (
            "Educational reference only. No executable "
            "JavaScript or script attributes are submitted."
        )
    },

    "ST-03": {
        "variant_id": "ST-03",
        "name": "Script Context Boundary",
        "technique": "HTML and script parsing boundary",
        "context": "HTML script context",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how HTML and "
            "JavaScript parsing boundaries affect user input."
        ),

        "purpose": (
            "Helps identify whether user-controlled input is "
            "handled safely within a script-related context."
        ),

        "reference_example": (
            "[Illustration of HTML and script context boundaries]"
        ),

        "assessment_method": "Context inspection and manual review",
        "safe_demo_marker": "XSSPG_ST03_TEST",
        "automatic_submission": False,

        "execution_note": (
            "Requires review of the HTML and script context. "
            "No executable content is submitted."
        )
    },

    "ST-04": {
        "variant_id": "ST-04",
        "name": "External Script Reference",
        "technique": "External script reference",
        "context": "HTML script source attribute",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how HTML script "
            "elements can reference external JavaScript resources."
        ),

        "purpose": (
            "Explains the security considerations of external "
            "script resources and their sources."
        ),

        "reference_example": (
            "&lt;script src=&quot;[example resource]&quot;&gt;"
            "&lt;/script&gt;"
        ),

        "assessment_method": "Safe markup inspection and manual review",
        "safe_demo_marker": "XSSPG_ST04_TEST",
        "automatic_submission": False,

        "execution_note": (
            "Educational reference only. No external script "
            "is loaded or executed during assessment."
        )
    }
}


def get_category_information():
    """
    Return category information in the format
    expected by payloads.py.
    """

    return {
        "category_id": CATEGORY_INFO["category_id"],
        "category_name": CATEGORY_INFO["category"],
        "technique": CATEGORY_INFO["technique"],
        "context": CATEGORY_INFO["description"],
        "variant_count": len(VARIANTS)
    }


def get_category_info():
    """Compatibility function for older code."""
    return get_category_information()


def get_variants():
    """Return all Script Element variants."""

    return [
        variant.copy()
        for variant in VARIANTS.values()
    ]


def get_variant(variant_id):
    """
    Return information for one variant.

    Example:
        get_variant("ST-01")
    """

    if not isinstance(variant_id, str):
        return None

    variant_id = variant_id.strip().upper()

    variant = VARIANTS.get(variant_id)

    if variant is None:
        return None

    return variant.copy()


def list_variants():
    """Return the available variant IDs and names."""

    return [
        {
            "variant_id": variant["variant_id"],
            "name": variant["name"]
        }
        for variant in VARIANTS.values()
    ]
