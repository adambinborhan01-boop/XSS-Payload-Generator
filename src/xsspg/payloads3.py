
"""
payloads3.py - XSS-PG Payload Generator

Provides a structured catalogue of XSS proof-of-concept examples
and informational references for authorized security testing.

This module generates and describes payload examples only.
It does not submit payloads to websites or execute JavaScript.
"""

from dataclasses import dataclass
from enum import Enum


# ==================================================
# PAYLOAD PROFILE
# ==================================================

class PayloadProfile(str, Enum):
    REFLECTED = "reflected"


# ==================================================
# GENERATED PAYLOAD DATA
# ==================================================

@dataclass(frozen=True)
class GeneratedPayload:
    profile: PayloadProfile
    value: str
    description: str
    parameter: str
    variant: str
    technique: str
    context: str
    purpose: str
    execution_note: str


# ==================================================
# PAYLOAD CATALOGUE
# ==================================================

PAYLOAD_CATALOG = {

    # --------------------------------------------------
    # EXISTING PAYLOAD EXAMPLES
    # --------------------------------------------------

    "script_tag": {
        "value": '<script>alert("XSS-PG")</script>',
        "technique": "HTML script element",
        "context": "HTML element context",
        "description": (
            "A reflected XSS proof-of-concept using a script element."
        ),
        "purpose": (
            "Demonstrates whether supplied input can introduce "
            "a script element into an HTML response."
        ),
        "execution_note": (
            "JavaScript execution depends on the output context "
            "and the application's security controls."
        ),
    },

    "img_onerror": {
        "value": '<img src=x onerror=alert("XSS-PG")>',
        "technique": "HTML image error event handler",
        "context": "HTML element and event-handler context",
        "description": (
            "A reflected XSS proof-of-concept using an image "
            "element with an error event handler."
        ),
        "purpose": (
            "Demonstrates whether an HTML event handler can be "
            "introduced through reflected input."
        ),
        "execution_note": (
            "Execution depends on browser parsing and the "
            "application's security controls."
        ),
    },

    "svg_onload": {
        "value": '<svg onload=alert("XSS-PG")>',
        "technique": "SVG load event handler",
        "context": "SVG element context",
        "description": (
            "A reflected XSS proof-of-concept using an SVG "
            "element and a load event handler."
        ),
        "purpose": (
            "Demonstrates whether SVG markup and event handlers "
            "are accepted in reflected input."
        ),
        "execution_note": (
            "Execution depends on browser parsing and the "
            "application's security controls."
        ),
    },

    "body_onload": {
        "value": '<body onload=alert("XSS-PG")>',
        "technique": "HTML body load event handler",
        "context": "HTML body element context",
        "description": (
            "A reflected XSS proof-of-concept using a body "
            "load event handler."
        ),
        "purpose": (
            "Demonstrates how reflected input containing a body "
            "event handler is handled."
        ),
        "execution_note": (
            "A body element inserted into an existing document "
            "may not trigger its load event. Execution is context-dependent."
        ),
    },


    # --------------------------------------------------
    # ADDITIONAL CATALOGUE REFERENCE ENTRIES
    # --------------------------------------------------

    "reflected_xss_reference": {
        "value": None,
        "technique": "Reflected XSS",
        "context": "Server-side response",
        "description": (
            "A reference entry covering reflected XSS, where "
            "user input may appear in an application's response."
        ),
        "purpose": (
            "Provides information about input reflection, response "
            "behaviour and contextual handling."
        ),
        "execution_note": (
            "Input reflection alone does not confirm XSS."
        ),
    },

    "stored_xss_reference": {
        "value": None,
        "technique": "Stored XSS",
        "context": "Stored application content",
        "description": (
            "A reference entry covering XSS involving input "
            "stored by an application and displayed later."
        ),
        "purpose": (
            "Provides information about stored input and how "
            "application content may be handled when displayed."
        ),
        "execution_note": (
            "Stored input is not automatically vulnerable to XSS. "
            "The output context and security controls must be considered."
        ),
    },

    "dom_xss_reference": {
        "value": None,
        "technique": "DOM-Based XSS",
        "context": "Client-side DOM processing",
        "description": (
            "A reference entry covering DOM-Based XSS and "
            "client-side processing of data."
        ),
        "purpose": (
            "Provides information about how client-side scripts "
            "process input and update page content."
        ),
        "execution_note": (
            "DOM changes or user-controlled data alone do not "
            "confirm JavaScript execution."
        ),
    },

    "html_context_reference": {
        "value": None,
        "technique": "HTML Context",
        "context": "HTML content",
        "description": (
            "A reference entry covering how user input is "
            "handled when placed within HTML content."
        ),
        "purpose": (
            "Provides information about HTML parsing and the "
            "importance of output encoding."
        ),
        "execution_note": (
            "The effect of input depends on its position within "
            "the HTML document and the application's handling."
        ),
    },

    "attribute_context_reference": {
        "value": None,
        "technique": "HTML Attribute Context",
        "context": "HTML attributes",
        "description": (
            "A reference entry covering user input placed "
            "within HTML attribute values."
        ),
        "purpose": (
            "Provides information about attribute handling, "
            "quoting and contextual output encoding."
        ),
        "execution_note": (
            "HTML attribute context and attribute type affect "
            "how input is interpreted by the browser."
        ),
    },

    "javascript_context_reference": {
        "value": None,
        "technique": "JavaScript Context",
        "context": "JavaScript code",
        "description": (
            "A reference entry covering user input included "
            "within JavaScript code or script-related contexts."
        ),
        "purpose": (
            "Provides information about JavaScript parsing and "
            "context-specific handling of application input."
        ),
        "execution_note": (
            "JavaScript contexts require appropriate handling "
            "rather than relying on HTML encoding alone."
        ),
    },

    "filter_encoding_reference": {
        "value": None,
        "technique": "Filtering and Encoding Behaviour",
        "context": "Input processing and output handling",
        "description": (
            "A reference entry covering filtering, sanitisation "
            "and encoding behaviour applied to user input."
        ),
        "purpose": (
            "Provides information about how security controls "
            "change or handle user-supplied content."
        ),
        "execution_note": (
            "Filtering and encoding are different processes. "
            "Their effectiveness depends on the implementation "
            "and the output context."
        ),
    },

    "browser_security_reference": {
        "value": None,
        "technique": "Browser Security Controls",
        "context": "Browser-side security enforcement",
        "description": (
            "A reference entry covering browser security controls, "
            "including Content Security Policy (CSP)."
        ),
        "purpose": (
            "Provides information about browser-enforced controls "
            "that may restrict script execution."
        ),
        "execution_note": (
            "Browser security controls may affect script execution "
            "even when input appears in the page."
        ),
    },
}


# ==================================================
# PAYLOAD VARIANTS
# ==================================================

def list_variants(
    profile: PayloadProfile = PayloadProfile.REFLECTED
) -> dict:
    """
    Return available generated payload names and values
    for a selected profile.

    Reference entries with no payload value are excluded.
    """

    try:
        selected = PayloadProfile(profile)
    except ValueError as exc:
        raise ValueError(
            f"Unsupported payload profile: {profile}"
        ) from exc

    if selected is PayloadProfile.REFLECTED:
        return {
            name: details["value"]
            for name, details in PAYLOAD_CATALOG.items()
            if details.get("value") is not None
        }

    raise ValueError(f"Unsupported payload profile: {profile}")


# ==================================================
# PAYLOAD METADATA
# ==================================================

def get_payload_metadata(variant: str) -> dict:
    """
    Return descriptive metadata for a selected catalogue entry.
    """

    if variant not in PAYLOAD_CATALOG:
        raise ValueError(
            f"Unknown payload variant: {variant}. "
            f"Available entries: {', '.join(PAYLOAD_CATALOG)}"
        )

    return dict(PAYLOAD_CATALOG[variant])


# ==================================================
# GENERATE PAYLOAD
# ==================================================

def generate_payload(
    profile: PayloadProfile = PayloadProfile.REFLECTED,
    variant: str | None = None,
) -> GeneratedPayload:
    """
    Generate a reflected XSS proof-of-concept example.

    Generation only:
    This function does not submit or execute the payload.

    Reference-only catalogue entries cannot be generated.
    """

    try:
        selected = PayloadProfile(profile)
    except ValueError as exc:
        raise ValueError(
            f"Unsupported payload profile: {profile}"
        ) from exc

    if selected is not PayloadProfile.REFLECTED:
        raise ValueError(
            f"Unsupported payload profile: {profile}"
        )

    key = variant or "script_tag"

    if key not in PAYLOAD_CATALOG:
        raise ValueError(
            f"Unknown payload variant '{key}'. "
            f"Available variants: {', '.join(PAYLOAD_CATALOG)}"
        )

    details = PAYLOAD_CATALOG[key]

    # Prevent reference-only entries from being generated.
    if details.get("value") is None:
        raise ValueError(
            f"'{key}' is a reference entry, not a generated payload."
        )

    return GeneratedPayload(
        profile=selected,
        value=details["value"],
        description=details["description"],
        parameter="name",
        variant=key,
        technique=details["technique"],
        context=details["context"],
        purpose=details["purpose"],
        execution_note=details["execution_note"],
    )


# ==================================================
# GENERATION INFORMATION
# ==================================================

def get_generator_information() -> dict:
    """
    Return general information about the payload generator.

    Only generated payload examples are counted.
    Reference-only entries are excluded from the total.
    """

    generated_variants = list_variants()

    return {
        "name": "XSS-PG Payload Generator",
        "profile": "Reflected XSS",
        "total_examples": len(generated_variants),
        "catalogue_entries": len(PAYLOAD_CATALOG),
        "generation_only": True,
        "automatic_submission": False,
        "supported_variants": list(generated_variants.keys()),
    }
