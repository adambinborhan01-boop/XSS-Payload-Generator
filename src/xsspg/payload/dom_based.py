"""
dom_based.py - XSS-PG DOM-Based XSS Catalogue

Category 7: DOM-Based XSS

Contains eight educational DOM-based XSS references.

Security:
- Does not execute JavaScript.
- Does not submit executable payloads.
- Uses harmless markers for safe demonstrations.
- Identifies DOM sources and sinks.
- Requires manual review where appropriate.
"""


CATEGORY_ID = "CAT-07"
CATEGORY_NAME = "DOM-Based XSS"
CATEGORY_TECHNIQUE = "DOM source and sink analysis"
CATEGORY_CONTEXT = "Browser Document Object Model (DOM)"


VARIANTS = {

    "DOM-01": {
        "variant_id": "DOM-01",
        "name": "URL Query Source",
        "technique": "URL query parameter source",
        "context": "Browser URL query string",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "applications read user-controlled values "
            "from URL query parameters."
        ),

        "purpose": (
            "Demonstrates why URL query values must be "
            "treated as untrusted input before being "
            "used in the DOM."
        ),

        "assessment_method": "Browser URL and DOM inspection",
        "safe_demo_marker": "XSSPG_DOM01_TEST",

        "execution_note": (
            "Uses harmless query markers only. "
            "No executable JavaScript is evaluated."
        )
    },

    "DOM-02": {
        "variant_id": "DOM-02",
        "name": "URL Fragment Source",
        "technique": "URL fragment source",
        "context": "Browser URL fragment",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "applications read values from the URL "
            "fragment identifier."
        ),

        "purpose": (
            "Demonstrates why URL fragment values must "
            "be treated as untrusted data."
        ),

        "assessment_method": "Browser URL and DOM inspection",
        "safe_demo_marker": "XSSPG_DOM02_TEST",

        "execution_note": (
            "Uses harmless fragment markers only. "
            "No executable JavaScript is evaluated."
        )
    },

    "DOM-03": {
        "variant_id": "DOM-03",
        "name": "PostMessage Source",
        "technique": "Window postMessage input source",
        "context": "Cross-window message data",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "web applications receive data through "
            "the browser postMessage mechanism."
        ),

        "purpose": (
            "Demonstrates why applications should validate "
            "message origins and safely handle message data."
        ),

        "assessment_method": "Manual source code review",
        "safe_demo_marker": "XSSPG_DOM03_TEST",

        "execution_note": (
            "No cross-window messages are sent automatically. "
            "Manual review is required."
        )
    },

    "DOM-04": {
        "variant_id": "DOM-04",
        "name": "Web Storage Source",
        "technique": "Browser local and session storage source",
        "context": "Browser Web Storage API",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "applications retrieve values from localStorage "
            "and sessionStorage."
        ),

        "purpose": (
            "Demonstrates why stored browser data must "
            "be treated as untrusted input."
        ),

        "assessment_method": "Manual source code review",
        "safe_demo_marker": "XSSPG_DOM04_TEST",

        "execution_note": (
            "Does not read or modify browser storage. "
            "Manual review is required."
        )
    },

    "DOM-05": {
        "variant_id": "DOM-05",
        "name": "innerHTML Sink",
        "technique": "HTML parsing through innerHTML",
        "context": "DOM HTML insertion sink",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "the innerHTML property parses a supplied "
            "string as HTML."
        ),

        "purpose": (
            "Demonstrates why untrusted data should not "
            "be inserted into innerHTML without suitable "
            "validation and sanitisation."
        ),

        "assessment_method": "DOM sink inspection and manual review",
        "safe_demo_marker": "XSSPG_DOM05_TEST",

        "execution_note": (
            "Does not assign untrusted input to innerHTML. "
            "No HTML or JavaScript execution is attempted."
        )
    },

    "DOM-06": {
        "variant_id": "DOM-06",
        "name": "document.write Sink",
        "technique": "Document writing operation",
        "context": "Browser document parsing",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "document.write processes supplied content "
            "as part of the document."
        ),

        "purpose": (
            "Demonstrates the risks of writing untrusted "
            "data directly into a browser document."
        ),

        "assessment_method": "JavaScript source inspection",
        "safe_demo_marker": "XSSPG_DOM06_TEST",

        "execution_note": (
            "Does not call document.write or modify "
            "the target page."
        )
    },

    "DOM-07": {
        "variant_id": "DOM-07",
        "name": "insertAdjacentHTML Sink",
        "technique": "HTML insertion using insertAdjacentHTML",
        "context": "DOM HTML insertion position",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining how "
            "insertAdjacentHTML inserts and parses "
            "HTML at a selected DOM position."
        ),

        "purpose": (
            "Demonstrates why untrusted data must not "
            "be inserted as HTML without proper protection."
        ),

        "assessment_method": "DOM sink inspection and manual review",
        "safe_demo_marker": "XSSPG_DOM07_TEST",

        "execution_note": (
            "Does not call insertAdjacentHTML on the target. "
            "No HTML or JavaScript execution is attempted."
        )
    },

    "DOM-08": {
        "variant_id": "DOM-08",
        "name": "Script Evaluation Sink",
        "technique": "Dynamic JavaScript evaluation",
        "context": "JavaScript execution sink",
        "type": "Educational Payload Reference",

        "description": (
            "An educational reference explaining the risks "
            "of dynamically evaluating strings as JavaScript."
        ),

        "purpose": (
            "Demonstrates why applications should avoid "
            "evaluating untrusted input as executable code."
        ),

        "assessment_method": "JavaScript source code review",
        "safe_demo_marker": "XSSPG_DOM08_TEST",

        "execution_note": (
            "Does not use eval, Function, or other dynamic "
            "JavaScript execution methods."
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
    Return all DOM-based XSS variants.
    """

    return list(VARIANTS.values())


def get_variant(variant_id):
    """
    Return one variant using its ID.

    Example: get_variant("DOM-01")
    """

    return VARIANTS.get(variant_id)


def list_variants():
    """
    Display all available DOM-based XSS variants.
    """

    print("\n============== DOM-BASED XSS ==============")

    for variant in VARIANTS.values():
        print(
            f"[{variant['variant_id']}] "
            f"{variant['name']}"
        )

    print("===========================================")
