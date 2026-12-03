"""
html_markup.py - XSS-PG HTML Markup Catalogue

Category 9: HTML Markup and Parsing Context

Contains five educational HTML parsing references.

Security:
- Does not execute JavaScript.
- Does not submit executable payloads.
- Uses harmless markers for safe demonstrations.
- Focuses on HTML parsing and output handling.
- Requires manual review where appropriate.
"""


CATEGORY_ID = "CAT-09"
CATEGORY_NAME = "HTML Markup and Parsing Context"
CATEGORY_TECHNIQUE = "HTML markup and parsing analysis"
CATEGORY_CONTEXT = "HTML elements, comments and document parsing"


VARIANTS = {

    "HTML-01": {
        "variant_id": "HTML-01",
        "name": "HTML Body Context",
        "technique": "HTML body content handling",
        "context": "HTML document body",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "user-controlled content is displayed inside "
            "the HTML body element."
        ),

        "purpose": (
            "Demonstrates why applications must encode "
            "untrusted data before displaying it as "
            "HTML body content."
        ),

        "assessment_method": "HTML response inspection",
        "safe_demo_marker": "XSSPG_HTML01_TEST",

        "execution_note": (
            "Uses harmless text markers only. "
            "No executable HTML or JavaScript is submitted."
        )
    },

    "HTML-02": {
        "variant_id": "HTML-02",
        "name": "HTML Comment Context",
        "technique": "HTML comment handling",
        "context": "HTML comment",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "browsers interpret content placed inside "
            "HTML comments."
        ),

        "purpose": (
            "Demonstrates why untrusted input should be "
            "handled carefully when included in HTML "
            "comments."
        ),

        "assessment_method": "HTML source inspection",
        "safe_demo_marker": "XSSPG_HTML02_TEST",

        "execution_note": (
            "Does not attempt to escape or modify HTML "
            "comments using executable content."
        )
    },

    "HTML-03": {
        "variant_id": "HTML-03",
        "name": "Nested HTML Elements",
        "technique": "Nested HTML element handling",
        "context": "HTML element structure",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "browsers interpret nested HTML elements "
            "and their relationships."
        ),

        "purpose": (
            "Demonstrates why applications should "
            "validate and safely encode user-controlled "
            "content within HTML structures."
        ),

        "assessment_method": "HTML structure inspection",
        "safe_demo_marker": "XSSPG_HTML03_TEST",

        "execution_note": (
            "Uses harmless markup inspection only. "
            "No executable content is inserted."
        )
    },

    "HTML-04": {
        "variant_id": "HTML-04",
        "name": "Malformed HTML Context",
        "technique": "Malformed HTML parsing",
        "context": "HTML parser error recovery",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "browsers recover from malformed or incomplete "
            "HTML markup."
        ),

        "purpose": (
            "Demonstrates why security testing should "
            "consider how browsers interpret malformed "
            "HTML rather than relying only on the original "
            "input string."
        ),

        "assessment_method": "Browser DOM inspection and manual review",
        "safe_demo_marker": "XSSPG_HTML04_TEST",

        "execution_note": (
            "Does not submit malformed executable markup. "
            "Manual review may be required."
        )
    },

    "HTML-05": {
        "variant_id": "HTML-05",
        "name": "HTML Entity Handling",
        "technique": "HTML character entity encoding",
        "context": "HTML entity interpretation",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "HTML character entities are represented "
            "and interpreted by browsers."
        ),

        "purpose": (
            "Demonstrates why applications should use "
            "appropriate output encoding when displaying "
            "untrusted text."
        ),

        "assessment_method": "HTML response and DOM inspection",
        "safe_demo_marker": "XSSPG_HTML05_TEST",

        "execution_note": (
            "Uses harmless text markers and entity inspection. "
            "No executable content is submitted."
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
    Return all HTML markup variants.
    """

    return list(VARIANTS.values())


def get_variant(variant_id):
    """
    Return one variant using its ID.

    Example: get_variant("HTML-01")
    """

    return VARIANTS.get(variant_id)


def list_variants():
    """
    Display all available HTML markup variants.
    """

    print("\n====== HTML MARKUP AND PARSING CONTEXT ======")

    for variant in VARIANTS.values():
        print(
            f"[{variant['variant_id']}] "
            f"{variant['name']}"
        )

    print("=============================================")
