"""
html_event_handlers.py - XSS-PG HTML Event Handler Catalogue

Category 2: HTML Event Handlers

Contains five educational XSS technique references.

Security:
- Does not execute JavaScript.
- Does not submit executable payloads.
- Uses harmless markers for safe demonstrations.
- Requires manual review where appropriate.
"""


CATEGORY_ID = "CAT-02"
CATEGORY_NAME = "HTML Event Handlers"
CATEGORY_TECHNIQUE = "HTML event handler attributes"
CATEGORY_CONTEXT = "HTML attribute context"


VARIANTS = {

    "EH-01": {
        "variant_id": "EH-01",
        "name": "Image Event",
        "technique": "Image event handler",
        "context": "HTML image element attribute",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "event-handler attributes may be associated "
            "with HTML image elements."
        ),

        "purpose": (
            "Demonstrates why applications must safely "
            "handle user-controlled input placed in "
            "image-related HTML attributes."
        ),

        "assessment_method": "Safe markup inspection",
        "safe_demo_marker": "XSSPG_EH01_TEST",

        "execution_note": (
            "Educational reference only. No executable "
            "event-handler code is submitted."
        )
    },

    "EH-02": {
        "variant_id": "EH-02",
        "name": "Body Event",
        "technique": "Body event handler",
        "context": "HTML body element attribute",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining event "
            "handling associated with the HTML body element."
        ),

        "purpose": (
            "Demonstrates how user-controlled input in "
            "body-related attributes should be handled."
        ),

        "assessment_method": "Safe markup inspection",
        "safe_demo_marker": "XSSPG_EH02_TEST",

        "execution_note": (
            "Educational reference only. No executable "
            "event-handler code is submitted."
        )
    },

    "EH-03": {
        "variant_id": "EH-03",
        "name": "Input Focus Event",
        "technique": "Input focus event handler",
        "context": "HTML input element attribute",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining event "
            "handling when an input element receives focus."
        ),

        "purpose": (
            "Demonstrates why user-controlled input must "
            "be safely handled in interactive HTML elements."
        ),

        "assessment_method": "Manual review",
        "safe_demo_marker": "XSSPG_EH03_TEST",

        "execution_note": (
            "Requires review of the relevant HTML context. "
            "No executable event-handler code is submitted."
        )
    },

    "EH-04": {
        "variant_id": "EH-04",
        "name": "Button Click Event",
        "technique": "Button click event handler",
        "context": "HTML button element attribute",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining event "
            "handling when a button is clicked."
        ),

        "purpose": (
            "Demonstrates how applications should safely "
            "handle user-controlled input in button attributes."
        ),

        "assessment_method": "Manual review",
        "safe_demo_marker": "XSSPG_EH04_TEST",

        "execution_note": (
            "Requires review of the relevant HTML context. "
            "No executable event-handler code is submitted."
        )
    },

    "EH-05": {
        "variant_id": "EH-05",
        "name": "Media Event",
        "technique": "Media event handler",
        "context": "HTML audio and video element attributes",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining event "
            "handling associated with audio and video elements."
        ),

        "purpose": (
            "Demonstrates why user-controlled input in "
            "media-related HTML attributes needs safe handling."
        ),

        "assessment_method": "Safe markup inspection",
        "safe_demo_marker": "XSSPG_EH05_TEST",

        "execution_note": (
            "Educational reference only. No executable "
            "event-handler code is submitted."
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
    Return all variants in this category.
    """

    return list(VARIANTS.values())


def get_variant(variant_id):
    """
    Return one variant using its ID.

    Example: get_variant("EH-01")
    """

    return VARIANTS.get(variant_id)


def list_variants():
    """
    Display the available variants.
    """

    print("\n========== HTML EVENT HANDLERS ==========")

    for variant in VARIANTS.values():
        print(
            f"[{variant['variant_id']}] "
            f"{variant['name']}"
        )

    print("=========================================")
