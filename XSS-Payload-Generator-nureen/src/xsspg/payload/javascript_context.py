"""
javascript_context.py - XSS-PG JavaScript Context Catalogue

Category 6: JavaScript Context XSS

Contains five educational JavaScript context references.

Security:
- Does not execute JavaScript.
- Does not submit executable payloads.
- Uses harmless markers for safe demonstrations.
- Requires manual review where appropriate.
"""


CATEGORY_ID = "CAT-06"
CATEGORY_NAME = "JavaScript Context XSS"
CATEGORY_TECHNIQUE = "JavaScript context handling"
CATEGORY_CONTEXT = "JavaScript code and data context"


VARIANTS = {

    "JS-01": {
        "variant_id": "JS-01",
        "name": "Single-Quoted String",
        "technique": "Single-quoted JavaScript string",
        "context": "JavaScript string context",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "user-controlled input is represented inside "
            "a single-quoted JavaScript string."
        ),

        "purpose": (
            "Demonstrates why applications must safely "
            "encode untrusted data before placing it "
            "inside JavaScript strings."
        ),

        "assessment_method": "Safe response inspection",
        "safe_demo_marker": "XSSPG_JS01_TEST",

        "execution_note": (
            "Educational reference only. No executable "
            "JavaScript example is submitted or evaluated."
        )
    },

    "JS-02": {
        "variant_id": "JS-02",
        "name": "Double-Quoted String",
        "technique": "Double-quoted JavaScript string",
        "context": "JavaScript string context",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "user-controlled input is represented inside "
            "a double-quoted JavaScript string."
        ),

        "purpose": (
            "Demonstrates why applications must safely "
            "handle untrusted data inside double-quoted "
            "JavaScript strings."
        ),

        "assessment_method": "Safe response inspection",
        "safe_demo_marker": "XSSPG_JS02_TEST",

        "execution_note": (
            "Educational reference only. No executable "
            "JavaScript example is submitted or evaluated."
        )
    },

    "JS-03": {
        "variant_id": "JS-03",
        "name": "Template Literal",
        "technique": "JavaScript template literal",
        "context": "JavaScript template literal context",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "user-controlled input is represented inside "
            "JavaScript template literals."
        ),

        "purpose": (
            "Demonstrates why applications must safely "
            "handle untrusted data inside template literals."
        ),

        "assessment_method": "Safe response inspection",
        "safe_demo_marker": "XSSPG_JS03_TEST",

        "execution_note": (
            "Educational reference only. No executable "
            "JavaScript example is submitted or evaluated."
        )
    },

    "JS-04": {
        "variant_id": "JS-04",
        "name": "JavaScript Data Context",
        "technique": "JavaScript variable and data handling",
        "context": "JavaScript data assignment",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "user-controlled values are assigned to "
            "JavaScript variables or data structures."
        ),

        "purpose": (
            "Demonstrates the importance of safely "
            "representing untrusted data in JavaScript."
        ),

        "assessment_method": "Safe response inspection",
        "safe_demo_marker": "XSSPG_JS04_TEST",

        "execution_note": (
            "Educational reference only. No untrusted "
            "input is evaluated as JavaScript."
        )
    },

    "JS-05": {
        "variant_id": "JS-05",
        "name": "Script Boundary Context",
        "technique": "HTML and JavaScript parsing boundary",
        "context": "HTML script element boundary",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining the "
            "interaction between HTML parsing and "
            "JavaScript parsing inside script elements."
        ),

        "purpose": (
            "Demonstrates why applications must consider "
            "both HTML and JavaScript parsing rules when "
            "handling untrusted data."
        ),

        "assessment_method": "Manual review",
        "safe_demo_marker": "XSSPG_JS05_TEST",

        "execution_note": (
            "Requires review of the HTML and JavaScript "
            "output context. No executable code is submitted."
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
    Return all JavaScript context variants.
    """

    return list(VARIANTS.values())


def get_variant(variant_id):
    """
    Return one variant using its ID.

    Example: get_variant("JS-01")
    """

    return VARIANTS.get(variant_id)


def list_variants():
    """
    Display all available JavaScript context variants.
    """

    print("\n========== JAVASCRIPT CONTEXT XSS ==========")

    for variant in VARIANTS.values():
        print(
            f"[{variant['variant_id']}] "
            f"{variant['name']}"
        )

    print("============================================")
