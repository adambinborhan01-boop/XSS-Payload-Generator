"""
poc_payloads.py - XSS-PG PoC and Variant Assessment Catalogue

Purpose:
- Define approved Reflected XSS Proof-of-Concept demonstrations.
- Map controlled PoCs to their educational XSS variants.
- Maintain assessment specifications for all 45 educational variants.
- Classify variants according to their assessment types.
- Define testing procedures and expected observations.
- Build a central catalogue using the educational variant definitions.
- Track PoC implementation and availability status.
- Provide functions to retrieve and filter variant assessment plans.
- Validate PoC definitions and catalogue consistency.

Security:
- Uses predefined PoC definitions.
- Limits browser PoC testing to explicitly assigned variants.
- Does not assign executable PoCs to every educational variant.
- Separates controlled PoC demonstrations from context-analysis procedures.
- Keeps non-executable specifications separate from browser PoCs.
- Uses controlled browser alerts for implemented PoC demonstrations.
- Does not include external data-exfiltration procedures.
"""

from copy import deepcopy
from .payloads import CATEGORY_CATALOG

POC_DEFINITIONS = {
    "POC-01": {
        "poc_id": "POC-01",
        "educational_variant_id": "ST-01",
        "name": "Basic Script Element",
        "variant_key": "script_tag",
        "value": '<script>alert("XSS-PG")</script>',
        "expected_alert": "XSS-PG",
        "procedure": "script_element",
        "description": "Controlled browser alert demonstration for a basic script element.",
    },
    "POC-02": {
        "poc_id": "POC-02",
        "educational_variant_id": "EH-01",
        "name": "Image Event Handler",
        "variant_key": "img_onerror",
        "value": '<img src=x onerror=alert("XSS-PG")>',
        "expected_alert": "XSS-PG",
        "procedure": "image_event",
        "description": "Controlled browser alert demonstration for an image event handler.",
    },
    "POC-03": {
        "poc_id": "POC-03",
        "educational_variant_id": "SVG-01",
        "name": "SVG Load Event",
        "variant_key": "svg_onload",
        "value": '<svg onload=alert("XSS-PG")>',
        "expected_alert": "XSS-PG",
        "procedure": "svg_load_event",
        "description": "Controlled browser alert demonstration for an SVG load event.",
    },
    "POC-04": {
        "poc_id": "POC-04",
        "educational_variant_id": "EH-02",
        "name": "Body Load Event",
        "variant_key": "body_onload",
        "value": '<body onload=alert("XSS-PG")>',
        "expected_alert": "XSS-PG",
        "procedure": "body_load_event",
        "description": "Controlled browser alert demonstration for a body load event.",
    },
}


VARIANT_POC_SPECIFICATIONS = {
    "ST-01": (
        "CONTROLLED_POC",
        "script_element",
        "Check whether a basic script element is reflected and whether the controlled browser alert executes.",
    ),
    "ST-02": (
        "HTML_CONTEXT_ANALYSIS",
        "script_element_attribute_review",
        "Inspect script element attributes and returned HTML context without executing scripts.",
    ),
    "ST-03": (
        "MANUAL_CONTEXT_VERIFICATION",
        "script_context_review",
        "Inspect whether input is placed inside an existing script context.",
    ),
    "ST-04": (
        "HTML_CONTEXT_ANALYSIS",
        "script_source_attribute_review",
        "Inspect script source attributes without loading external scripts.",
    ),
    "EH-01": (
        "CONTROLLED_POC",
        "image_event",
        "Check whether an image event handler is reflected and whether the controlled browser alert executes.",
    ),
    "EH-02": (
        "CONTROLLED_POC",
        "body_load_event",
        "Check whether a body load event handler is reflected and whether the controlled browser alert executes.",
    ),
    "EH-03": (
        "MANUAL_CONTEXT_VERIFICATION",
        "input_focus_event_review",
        "Inspect input focus event attributes and their browser context.",
    ),
    "EH-04": (
        "MANUAL_CONTEXT_VERIFICATION",
        "button_click_event_review",
        "Inspect button event attributes and their browser context.",
    ),
    "EH-05": (
        "MANUAL_CONTEXT_VERIFICATION",
        "media_event_review",
        "Inspect audio and video event attributes without loading external media.",
    ),
    "SVG-01": (
        "CONTROLLED_POC",
        "svg_load_event",
        "Check whether an SVG load event is reflected and whether the controlled browser alert executes.",
    ),
    "SVG-02": (
        "MANUAL_CONTEXT_VERIFICATION",
        "svg_attribute_review",
        "Inspect SVG elements and attributes in the returned document.",
    ),
    "SVG-03": (
        "MANUAL_CONTEXT_VERIFICATION",
        "svg_animation_review",
        "Inspect SVG animation elements and relevant event context.",
    ),
    "SVG-04": (
        "MANUAL_CONTEXT_VERIFICATION",
        "svg_embedded_content_review",
        "Inspect embedded SVG content and document handling.",
    ),
    "AT-01": (
        "HTML_CONTEXT_ANALYSIS",
        "double_quoted_attribute_review",
        "Inspect input inside double-quoted HTML attribute values.",
    ),
    "AT-02": (
        "HTML_CONTEXT_ANALYSIS",
        "single_quoted_attribute_review",
        "Inspect input inside single-quoted HTML attribute values.",
    ),
    "AT-03": (
        "HTML_CONTEXT_ANALYSIS",
        "unquoted_attribute_review",
        "Inspect input inside unquoted HTML attribute values.",
    ),
    "AT-04": (
        "HTML_CONTEXT_ANALYSIS",
        "attribute_boundary_review",
        "Inspect HTML attribute boundaries and output encoding.",
    ),
    "AT-05": (
        "MANUAL_CONTEXT_VERIFICATION",
        "event_attribute_context_review",
        "Inspect event-related attributes and their browser context.",
    ),
    "URL-01": (
        "URL_CONTEXT_ANALYSIS",
        "anchor_href_review",
        "Inspect anchor href handling and URL attribute output.",
    ),
    "URL-02": (
        "URL_CONTEXT_ANALYSIS",
        "image_src_review",
        "Inspect image src handling without loading external resources.",
    ),
    "URL-03": (
        "URL_CONTEXT_ANALYSIS",
        "url_scheme_review",
        "Inspect URL scheme validation using safe local test values.",
    ),
    "URL-04": (
        "URL_CONTEXT_ANALYSIS",
        "encoded_url_review",
        "Inspect URL encoding and decoding behaviour.",
    ),
    "URL-05": (
        "URL_CONTEXT_ANALYSIS",
        "url_validation_review",
        "Inspect URL validation and normalisation behaviour.",
    ),
    "JS-01": (
        "JAVASCRIPT_CONTEXT_ANALYSIS",
        "single_quoted_string_review",
        "Inspect input inside single-quoted JavaScript strings without executing the input.",
    ),
    "JS-02": (
        "JAVASCRIPT_CONTEXT_ANALYSIS",
        "double_quoted_string_review",
        "Inspect input inside double-quoted JavaScript strings without executing the input.",
    ),
    "JS-03": (
        "JAVASCRIPT_CONTEXT_ANALYSIS",
        "template_literal_review",
        "Inspect input inside JavaScript template literal contexts.",
    ),
    "JS-04": (
        "JAVASCRIPT_CONTEXT_ANALYSIS",
        "javascript_data_context_review",
        "Inspect how input is represented inside JavaScript data contexts.",
    ),
    "JS-05": (
        "MANUAL_CONTEXT_VERIFICATION",
        "javascript_boundary_review",
        "Manually inspect JavaScript context boundaries and encoding.",
    ),
    "DOM-01": (
        "DOM_CONTEXT_ANALYSIS",
        "dom_source_review",
        "Inspect user-controlled DOM sources and their data flow.",
    ),
    "DOM-02": (
        "DOM_CONTEXT_ANALYSIS",
        "dom_sink_review",
        "Inspect DOM output sinks and how input reaches them.",
    ),
    "DOM-03": (
        "DOM_CONTEXT_ANALYSIS",
        "innerhtml_review",
        "Inspect innerHTML usage and input handling.",
    ),
    "DOM-04": (
        "DOM_CONTEXT_ANALYSIS",
        "document_write_review",
        "Inspect document.write usage and input handling.",
    ),
    "DOM-05": (
        "DOM_CONTEXT_ANALYSIS",
        "location_source_review",
        "Inspect location-related DOM sources and their use.",
    ),
    "DOM-06": (
        "DOM_CONTEXT_ANALYSIS",
        "fragment_source_review",
        "Inspect URL fragment sources and their DOM data flow.",
    ),
    "DOM-07": (
        "DOM_CONTEXT_ANALYSIS",
        "dom_dynamic_content_review",
        "Inspect dynamically generated DOM content and input handling.",
    ),
    "DOM-08": (
        "MANUAL_CONTEXT_VERIFICATION",
        "dom_data_flow_review",
        "Manually inspect source-to-sink data flow in the DOM.",
    ),
    "CSS-01": (
        "CSS_CONTEXT_ANALYSIS",
        "style_attribute_review",
        "Inspect input inside HTML style attributes.",
    ),
    "CSS-02": (
        "CSS_CONTEXT_ANALYSIS",
        "style_element_review",
        "Inspect input inside style elements and CSS output.",
    ),
    "CSS-03": (
        "CSS_CONTEXT_ANALYSIS",
        "css_value_review",
        "Inspect user-controlled CSS values and output encoding.",
    ),
    "CSS-04": (
        "MANUAL_CONTEXT_VERIFICATION",
        "css_context_review",
        "Manually inspect CSS parsing and relevant browser context.",
    ),
    "HTML-01": (
        "HTML_CONTEXT_ANALYSIS",
        "html_element_review",
        "Inspect how input is represented as HTML element content.",
    ),
    "HTML-02": (
        "HTML_CONTEXT_ANALYSIS",
        "html_encoding_review",
        "Inspect HTML entity encoding and output handling.",
    ),
    "HTML-03": (
        "HTML_CONTEXT_ANALYSIS",
        "html_comment_review",
        "Inspect input placed inside HTML comment contexts.",
    ),
    "HTML-04": (
        "HTML_CONTEXT_ANALYSIS",
        "html_nesting_review",
        "Inspect HTML nesting and element parsing behaviour.",
    ),
    "HTML-05": (
        "MANUAL_CONTEXT_VERIFICATION",
        "html_markup_boundary_review",
        "Manually inspect HTML markup boundaries and browser parsing.",
    ),
}


POC_VARIANT_MAP = {
    poc["educational_variant_id"]: poc_id
    for poc_id, poc in POC_DEFINITIONS.items()
}


def _build_variant_catalogue():
    catalogue = {}

    for category_id, module in CATEGORY_CATALOG.items():
        for variant in module.get_variants():
            variant_id = variant.get("variant_id")

            if not variant_id:
                raise ValueError(f"Missing variant_id in {category_id}.")

            if variant_id in catalogue:
                raise ValueError(f"Duplicate educational variant: {variant_id}")

            specification = VARIANT_POC_SPECIFICATIONS.get(variant_id)

            if specification is None:
                raise ValueError(f"Missing PoC specification for {variant_id}.")

            assessment_type, procedure, description = specification

            poc_id = POC_VARIANT_MAP.get(variant_id)
            executable_poc = POC_DEFINITIONS.get(poc_id) if poc_id else None

            if poc_id and executable_poc is None:
                raise ValueError(f"Unknown PoC ID {poc_id} for {variant_id}.")

            if executable_poc:
                implementation_status = "EXECUTABLE_POC_DEFINED"
                poc_status = "AVAILABLE"
            else:
                implementation_status = "SPECIFICATION_DEFINED"
                poc_status = "NOT_EXECUTABLE"

            catalogue[variant_id] = {
                "poc_id": poc_id or f"SPEC-{variant_id}",
                "variant_id": variant_id,
                "category_id": category_id,
                "variant_name": variant.get("name"),
                "technique": variant.get("technique"),
                "context": variant.get("context"),
                "assessment_type": assessment_type,
                "procedure": procedure,
                "description": description,
                "test_objective": description,
                "expected_observation": (
                    "For executable PoCs, check for the expected browser alert. "
                    "For other specifications, inspect the returned content "
                    "or relevant application context without executing input."
                ),
                "implementation_status": implementation_status,
                "poc_status": poc_status,
                "poc": deepcopy(executable_poc),
            }

    return catalogue


VARIANT_POC_CATALOG = _build_variant_catalogue()

def get_poc_definition(poc_id):
    poc = POC_DEFINITIONS.get(poc_id)
    return deepcopy(poc) if poc else None


def get_variant_poc_definition(variant_id):
    mapping = VARIANT_POC_CATALOG.get(variant_id)

    if mapping is None:
        return None

    return {
        "mapping": deepcopy({
            key: value
            for key, value in mapping.items()
            if key != "poc"
        }),
        "poc": deepcopy(mapping["poc"]),
    }


def get_all_variant_poc_definitions():
    return deepcopy(VARIANT_POC_CATALOG)


def get_ready_variants():
    return {
        variant_id: deepcopy(details)
        for variant_id, details in VARIANT_POC_CATALOG.items()
        if details["poc_status"] == "AVAILABLE"
    }


def get_pending_variants():
    return {
        variant_id: deepcopy(details)
        for variant_id, details in VARIANT_POC_CATALOG.items()
        if details["poc_status"] != "AVAILABLE"
    }


def get_assessable_variants():
    return deepcopy(VARIANT_POC_CATALOG)


def get_variants_by_assessment_type(assessment_type):
    return {
        variant_id: deepcopy(details)
        for variant_id, details in VARIANT_POC_CATALOG.items()
        if details["assessment_type"] == assessment_type
    }


def validate_poc_catalog():
    expected_variant_count = 45

    errors = []
    missing_catalogue_entries = []
    unexpected_catalogue_entries = []
    invalid_poc_definitions = []
    invalid_assessment_types = []
    missing_specifications = []
    missing_poc_references = []
    mismatched_poc_assignments = []

    allowed_assessment_types = {
        "CONTROLLED_POC",
        "HTML_CONTEXT_ANALYSIS",
        "URL_CONTEXT_ANALYSIS",
        "JAVASCRIPT_CONTEXT_ANALYSIS",
        "DOM_CONTEXT_ANALYSIS",
        "CSS_CONTEXT_ANALYSIS",
        "MANUAL_CONTEXT_VERIFICATION",
    }

    educational_ids = set()

    for category_id, module in CATEGORY_CATALOG.items():
        for variant in module.get_variants():
            variant_id = variant.get("variant_id")

            if not variant_id:
                errors.append(f"Missing variant ID in {category_id}.")
                continue

            if variant_id in educational_ids:
                errors.append(f"Duplicate educational variant: {variant_id}")

            educational_ids.add(variant_id)

    catalogue_ids = set(VARIANT_POC_CATALOG)

    missing_catalogue_entries = sorted(educational_ids - catalogue_ids)
    unexpected_catalogue_entries = sorted(catalogue_ids - educational_ids)

    for variant_id in educational_ids:
        specification = VARIANT_POC_CATALOG.get(variant_id)

        if specification is None:
            missing_specifications.append(variant_id)
            continue

        if not specification.get("procedure"):
            missing_specifications.append(variant_id)

        if not specification.get("description"):
            missing_specifications.append(variant_id)

        if specification.get("assessment_type") not in allowed_assessment_types:
            invalid_assessment_types.append(variant_id)

        poc_id = specification.get("poc_id")
        poc = specification.get("poc")

        if specification.get("assessment_type") == "CONTROLLED_POC":
            if not poc_id or poc_id not in POC_DEFINITIONS:
                missing_poc_references.append(variant_id)

            if not poc:
                missing_poc_references.append(variant_id)

        elif poc is not None:
            errors.append(
                f"Non-executable specification has an executable PoC: {variant_id}"
            )

    required_poc_fields = (
        "poc_id",
        "educational_variant_id",
        "name",
        "variant_key",
        "value",
        "expected_alert",
        "procedure",
        "description",
    )

    for poc_id, poc in POC_DEFINITIONS.items():
        missing_fields = [
            field for field in required_poc_fields
            if not poc.get(field)
        ]

        if missing_fields:
            invalid_poc_definitions.append({
                "poc_id": poc_id,
                "missing_fields": missing_fields,
            })

        if poc.get("poc_id") != poc_id:
            invalid_poc_definitions.append({
                "poc_id": poc_id,
                "problem": "PoC ID does not match its catalogue key.",
            })

        variant_id = poc.get("educational_variant_id")
        assigned_poc = VARIANT_POC_CATALOG.get(variant_id)

        if assigned_poc is None or assigned_poc.get("poc_id") != poc_id:
            mismatched_poc_assignments.append({
                "poc_id": poc_id,
                "variant_id": variant_id,
            })

    total_variants = len(VARIANT_POC_CATALOG)
    ready_count = len(get_ready_variants())
    pending_count = len(get_pending_variants())

    valid = not any([
        errors,
        total_variants != expected_variant_count,
        missing_catalogue_entries,
        unexpected_catalogue_entries,
        invalid_poc_definitions,
        invalid_assessment_types,
        missing_specifications,
        missing_poc_references,
        mismatched_poc_assignments,
    ])

    return {
        "valid": valid,
        "total_variants": total_variants,
        "expected_variants": expected_variant_count,
        "variants_with_poc_specifications": total_variants,
        "ready_for_browser_poc": ready_count,
        "context_specifications": pending_count,
        "total_executable_poc_definitions": len(POC_DEFINITIONS),
        "missing_catalogue_entries": missing_catalogue_entries,
        "unexpected_catalogue_entries": unexpected_catalogue_entries,
        "missing_specifications": missing_specifications,
        "missing_poc_references": missing_poc_references,
        "invalid_poc_definitions": invalid_poc_definitions,
        "invalid_assessment_types": invalid_assessment_types,
        "mismatched_poc_assignments": mismatched_poc_assignments,
        "errors": errors,
    }