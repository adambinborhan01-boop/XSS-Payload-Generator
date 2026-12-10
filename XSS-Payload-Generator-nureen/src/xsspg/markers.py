"""
markers.py - XSS-PG Harmless Assessment Markers

Contains approved, non-executable text markers
used by the automated assessment components.

Security:
- Contains harmless text identifiers only.
- Does not contain executable JavaScript.
- Does not contain executable HTML payloads.
- Only registered markers are approved for assessment.
"""

GENERAL_MARKERS = {
    "XSSPG_REFLECT_TEST_001",
    "XSSPG_REFLECT_TEST_UPPER",
    "XSSPG_REFLECT_TEST_12345",
    "XSSPG_REFLECT_TEST_<>&",
}

SCRIPT_ELEMENT_MARKERS = {
    "XSSPG_ST01_TEST",
    "XSSPG_ST02_TEST",
    "XSSPG_ST03_TEST",
    "XSSPG_ST04_TEST",
}

HTML_EVENT_HANDLER_MARKERS = {
    "XSSPG_EH01_TEST",
    "XSSPG_EH02_TEST",
    "XSSPG_EH03_TEST",
    "XSSPG_EH04_TEST",
    "XSSPG_EH05_TEST",
}

SVG_MARKERS = {
    "XSSPG_SVG01_TEST",
    "XSSPG_SVG02_TEST",
    "XSSPG_SVG03_TEST",
    "XSSPG_SVG04_TEST",
}

HTML_ATTRIBUTE_MARKERS = {
    "XSSPG_AT01_TEST",
    "XSSPG_AT02_TEST",
    "XSSPG_AT03_TEST",
    "XSSPG_AT04_TEST",
    "XSSPG_AT05_TEST",
}

URL_MARKERS = {
    "XSSPG_URL01_TEST",
    "XSSPG_URL02_TEST",
    "XSSPG_URL03_TEST",
    "XSSPG_URL04_TEST",
    "XSSPG_URL05_TEST",
}

JAVASCRIPT_CONTEXT_MARKERS = {
    "XSSPG_JS01_TEST",
    "XSSPG_JS02_TEST",
    "XSSPG_JS03_TEST",
    "XSSPG_JS04_TEST",
    "XSSPG_JS05_TEST",
}

DOM_MARKERS = {
    "XSSPG_DOM01_TEST",
    "XSSPG_DOM02_TEST",
    "XSSPG_DOM03_TEST",
    "XSSPG_DOM04_TEST",
    "XSSPG_DOM05_TEST",
    "XSSPG_DOM06_TEST",
    "XSSPG_DOM07_TEST",
    "XSSPG_DOM08_TEST",
}


CSS_MARKERS = {
    "XSSPG_CSS01_TEST",
    "XSSPG_CSS02_TEST",
    "XSSPG_CSS03_TEST",
    "XSSPG_CSS04_TEST",
}

HTML_MARKUP_MARKERS = {
    "XSSPG_HTML01_TEST",
    "XSSPG_HTML02_TEST",
    "XSSPG_HTML03_TEST",
    "XSSPG_HTML04_TEST",
    "XSSPG_HTML05_TEST",
}

CATEGORY_MARKERS = (
    SCRIPT_ELEMENT_MARKERS
    | HTML_EVENT_HANDLER_MARKERS
    | SVG_MARKERS
    | HTML_ATTRIBUTE_MARKERS
    | URL_MARKERS
    | JAVASCRIPT_CONTEXT_MARKERS
    | DOM_MARKERS
    | CSS_MARKERS
    | HTML_MARKUP_MARKERS
)

ALLOWED_MARKERS = GENERAL_MARKERS | CATEGORY_MARKERS
ALLOWED_PAYLOADS = ALLOWED_MARKERS

def get_allowed_markers():
    """
    Return all approved harmless markers.
    """

    return sorted(ALLOWED_MARKERS)


def is_allowed_marker(marker):
    """
    Check whether a marker is registered.

    Returns:
        True  - marker is approved
        False - marker is not approved
    """

    return (
        isinstance(marker, str)
        and marker in ALLOWED_MARKERS
    )


def get_marker_count():
    """
    Return the number of approved markers.
    """

    return len(ALLOWED_MARKERS)


def get_category_marker_count():
    """
    Return the number of category-specific markers.
    """

    return len(CATEGORY_MARKERS)
