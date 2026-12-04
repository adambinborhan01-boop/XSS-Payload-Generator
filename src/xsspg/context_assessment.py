"""
context_assessment.py - XSS-PG Context Assessment Engine

Purpose:
- Perform read-only analysis of returned HTML.
- Inspect educational XSS contexts using approved markers.
- Support HTML, URL, JavaScript, DOM and CSS procedures.
- Provide observations for manual security verification.

Security:
- Does not generate executable JavaScript.
- Does not submit executable payloads.
- Does not interact with external websites.
- Does not execute target scripts.
- Does not automatically confirm XSS.
"""


import re
from html.parser import HTMLParser
from html import escape, unescape
from urllib.parse import unquote, urlsplit

from .markers import ALLOWED_MARKERS
from .poc_payloads import VARIANT_POC_CATALOG


MAX_HTML_SOURCE_SIZE = 2 * 1024 * 1024

SUPPORTED_CONTEXT_TYPES = {
    "HTML_CONTEXT_ANALYSIS",
    "URL_CONTEXT_ANALYSIS",
    "JAVASCRIPT_CONTEXT_ANALYSIS",
    "DOM_CONTEXT_ANALYSIS",
    "CSS_CONTEXT_ANALYSIS",
}


class HTMLDocumentInspector(HTMLParser):

    def __init__(self):
        super().__init__(convert_charrefs=False)

        self.elements = []
        self.comments = []
        self.text_parts = []
        self.attribute_details = []

    def handle_starttag(self, tag, attrs):

        normalized_attributes = {}

        for name, value in attrs:
            if name:
                normalized_name = str(name).lower()
                normalized_attributes[normalized_name] = value

                self.attribute_details.append({
                    "tag": tag.lower(),
                    "attribute": normalized_name,
                    "value": value,
                    "raw_attributes": attrs,
                })

        self.elements.append({
            "tag": tag.lower(),
            "attributes": normalized_attributes,
        })

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        pass

    def handle_data(self, data):
        self.text_parts.append(data)

    def handle_comment(self, data):
        self.comments.append(data)


def _marker_representations(marker):

    return {
        marker,
        escape(marker),
        escape(marker, quote=True),
        unescape(marker),
        unquote(marker),
        unquote(unquote(marker)),
    }


def _contains_marker(value, marker):

    if value is None:
        return False

    value = str(value)

    return any(
        representation and representation in value
        for representation in _marker_representations(marker)
    )


def _find_marker_locations(document, marker):

    locations = []

    for element in document.elements:

        for attribute, value in element["attributes"].items():

            if _contains_marker(value, marker):
                location = (
                    f"HTML attribute: <{element['tag']} "
                    f"{attribute}>"
                )

                if location not in locations:
                    locations.append(location)

    for text in document.text_parts:

        if _contains_marker(text, marker):
            if "HTML text content" not in locations:
                locations.append("HTML text content")

    for comment in document.comments:

        if _contains_marker(comment, marker):
            if "HTML comment" not in locations:
                locations.append("HTML comment")

    return locations


def _inspect_elements(document, tag_names):

    return [
        element
        for element in document.elements
        if element["tag"] in tag_names
    ]


def _inspect_attributes(document, attribute_names):

    return [
        item
        for item in document.attribute_details
        if item["attribute"] in attribute_names
    ]


def _find_source_indicators(source, patterns):

    findings = []

    for label, pattern in patterns:

        if re.search(pattern, source, re.IGNORECASE):
            findings.append(label)

    return findings


def _analyse_html_context(procedure, source, document, marker):

    findings = []
    locations = _find_marker_locations(document, marker)

    if procedure in {
        "script_element_attribute_review",
        "script_source_attribute_review",
    }:

        scripts = _inspect_elements(document, {"script"})

        findings.append(
            f"Script elements observed: {len(scripts)}"
        )

        scripts_with_src = sum(
            1
            for script in scripts
            if "src" in script["attributes"]
        )

        findings.append(
            f"Script elements with src attributes: {scripts_with_src}"
        )

        if _contains_marker(source, marker):
            findings.append(
                "The marker appears in the returned HTML source."
            )

    elif procedure in {
        "double_quoted_attribute_review",
        "single_quoted_attribute_review",
        "unquoted_attribute_review",
        "attribute_boundary_review",
    }:

        matching_attributes = []

        for item in document.attribute_details:

            if not _contains_marker(item["value"], marker):
                continue

            matching_attributes.append(
                f"<{item['tag']}> attribute '{item['attribute']}'"
            )

        if matching_attributes:
            findings.extend(matching_attributes)
        else:
            findings.append(
                "No marker occurrence was identified in parsed attributes."
            )

        if procedure == "double_quoted_attribute_review":
            findings.append(
                "HTMLParser normalizes attribute values and does not "
                "preserve the original quote delimiter."
            )

        elif procedure == "single_quoted_attribute_review":
            findings.append(
                "HTMLParser normalizes attribute values and does not "
                "preserve the original quote delimiter."
            )

        elif procedure == "unquoted_attribute_review":
            findings.append(
                "HTMLParser does not reliably preserve whether an "
                "attribute value was originally quoted."
            )

        elif procedure == "attribute_boundary_review":
            findings.append(
                "Attribute boundary behaviour requires inspection of "
                "the original response and browser-parsed DOM."
            )

    elif procedure == "html_element_review":

        if "HTML text content" in locations:
            findings.append(
                "The marker was found in parsed HTML text content."
            )

        if any(
            item.startswith("HTML attribute")
            for item in locations
        ):
            findings.append(
                "The marker was also found in an HTML attribute."
            )

    elif procedure == "html_encoding_review":

        encoded_forms = {
            "HTML escaped representation": escape(marker),
            "HTML quote-escaped representation": escape(
                marker,
                quote=True,
            ),
            "HTML unescaped representation": unescape(marker),
        }

        for label, representation in encoded_forms.items():

            if representation and representation != marker:
                if representation in source:
                    findings.append(
                        f"{label} was found in the returned source."
                    )

        if marker in source:
            findings.append(
                "The original marker representation was found in the source."
            )

    elif procedure == "html_comment_review":

        if any(
            _contains_marker(comment, marker)
            for comment in document.comments
        ):
            findings.append(
                "The marker was found inside an HTML comment."
            )
        else:
            findings.append(
                "The marker was not identified inside parsed HTML comments."
            )

    elif procedure == "html_nesting_review":

        findings.append(
            f"Parsed HTML element count: {len(document.elements)}"
        )

        findings.append(
            "Element nesting requires browser DOM inspection "
            "for reliable interpretation."
        )

    else:

        findings.append(
            "No dedicated HTML inspection rule is available."
        )

    return findings, locations


def _analyse_url_context(procedure, source, document, marker):

    findings = []
    locations = []

    if procedure == "anchor_href_review":
        attributes = _inspect_attributes(document, {"href"})

    elif procedure == "image_src_review":
        attributes = _inspect_attributes(document, {"src"})

    else:
        attributes = _inspect_attributes(
            document,
            {"href", "src", "action", "formaction"},
        )

    for item in attributes:

        value = item["value"]

        if value is None:
            continue

        value = str(value)

        if _contains_marker(value, marker):

            location = (
                f"<{item['tag']}> {item['attribute']}"
            )

            if location not in locations:
                locations.append(location)

        if procedure == "url_scheme_review":

            try:
                parsed = urlsplit(value)

                if parsed.scheme:
                    findings.append(
                        f"URL scheme observed: {parsed.scheme}"
                    )
                else:
                    findings.append(
                        "A URL without an explicit scheme was observed."
                    )

            except ValueError:
                findings.append(
                    "A URL value could not be parsed safely."
                )

        elif procedure == "encoded_url_review":

            decoded = unquote(value)

            if decoded != value:
                findings.append(
                    "Percent-encoded URL content was observed."
                )

    if locations:
        findings.append(
            "The marker was found in a URL-related attribute."
        )
    else:
        findings.append(
            "The marker was not identified in inspected URL attributes."
        )

    if procedure == "url_validation_review":

        findings.append(
            "Static HTML inspection cannot establish whether "
            "server-side URL validation is correct."
        )

    return findings, locations


def _analyse_javascript_context(procedure, source, document, marker):

    findings = []

    script_elements = _inspect_elements(document, {"script"})

    findings.append(
        f"Script elements observed: {len(script_elements)}"
    )

    patterns = {

        "single_quoted_string_review": [
            (
                "Single-quoted string pattern observed",
                r"'(?:\\.|[^'\\])*'",
            ),
        ],

        "double_quoted_string_review": [
            (
                "Double-quoted string pattern observed",
                r'"(?:\\.|[^"\\])*"',
            ),
        ],

        "template_literal_review": [
            (
                "Template literal pattern observed",
                r"`(?:\\.|[^`\\])*`",
            ),
        ],

        "javascript_data_context_review": [
            (
                "JSON parsing indicator observed",
                r"\bJSON\s*\.\s*parse\s*\(",
            ),
            (
                "JSON serialization indicator observed",
                r"\bJSON\s*\.\s*stringify\s*\(",
            ),
        ],
    }

    source_to_inspect = "\n".join(
        document.text_parts
    )

    if not source_to_inspect:
        source_to_inspect = source

    for label in _find_source_indicators(
        source_to_inspect,
        patterns.get(procedure, []),
    ):
        findings.append(label)

    if _contains_marker(source, marker):
        findings.append(
            "The marker appears in the returned source."
        )
    else:
        findings.append(
            "The marker was not identified in the returned source."
        )

    findings.append(
        "Static pattern matching cannot reliably determine "
        "JavaScript string boundaries or execution behaviour."
    )

    return findings, []


def _analyse_dom_context(procedure, source, document, marker):

    findings = []

    patterns = {

        "dom_source_review": [
            ("Location source indicator", r"\blocation\b"),
            ("URL search source indicator", r"\blocation\.search\b"),
            ("URL hash source indicator", r"\blocation\.hash\b"),
        ],

        "dom_sink_review": [
            ("innerHTML sink indicator", r"\.innerHTML\b"),
            ("outerHTML sink indicator", r"\.outerHTML\b"),
            ("document.write sink indicator", r"\bdocument\.write\s*\("),
        ],

        "innerhtml_review": [
            ("innerHTML indicator", r"\.innerHTML\b"),
            ("outerHTML indicator", r"\.outerHTML\b"),
        ],

        "document_write_review": [
            ("document.write indicator", r"\bdocument\.write\s*\("),
            ("document.writeln indicator", r"\bdocument\.writeln\s*\("),
        ],

        "location_source_review": [
            ("Location source indicator", r"\blocation\b"),
            ("Location search indicator", r"\blocation\.search\b"),
            ("Location hash indicator", r"\blocation\.hash\b"),
        ],

        "fragment_source_review": [
            ("Location hash indicator", r"\blocation\.hash\b"),
            ("URL fragment indicator", r"\bhash\b"),
        ],

        "dom_dynamic_content_review": [
            ("createElement indicator", r"\bdocument\.createElement\s*\("),
            ("appendChild indicator", r"\.appendChild\s*\("),
            ("insertAdjacentHTML indicator", r"\.insertAdjacentHTML\s*\("),
            ("innerHTML indicator", r"\.innerHTML\b"),
        ],
    }

    source_to_inspect = "\n".join(
        document.text_parts
    )

    if not source_to_inspect:
        source_to_inspect = source

    for label in _find_source_indicators(
        source_to_inspect,
        patterns.get(procedure, []),
    ):
        findings.append(label)

    if _contains_marker(source, marker):
        findings.append(
            "The marker appears in the returned source."
        )
    else:
        findings.append(
            "The marker was not identified in the returned source."
        )

    findings.append(
        "DOM source-to-sink data flow is not confirmed by "
        "static indicator matching. Manual code review is required."
    )

    return findings, []


def _analyse_css_context(procedure, source, document, marker):

    findings = []
    locations = []

    if procedure == "style_attribute_review":

        attributes = _inspect_attributes(
            document,
            {"style"},
        )

        for item in attributes:

            if _contains_marker(item["value"], marker):

                locations.append(
                    f"<{item['tag']}> style attribute"
                )

    elif procedure == "style_element_review":

        styles = _inspect_elements(
            document,
            {"style"},
        )

        findings.append(
            f"Style elements observed: {len(styles)}"
        )

        for style in styles:

            style_text = ""

            if _contains_marker(style_text, marker):
                findings.append(
                    "The marker was found in style content."
                )

    elif procedure == "css_value_review":

        findings.append(
            "CSS value inspection requires identifying the "
            "specific property and value supplied by the application."
        )

        style_attributes = _inspect_attributes(
            document,
            {"style"},
        )

        findings.append(
            f"Style attributes observed: {len(style_attributes)}"
        )

    if locations:
        findings.append(
            "The marker was found in a style attribute."
        )

    if _contains_marker(source, marker):
        findings.append(
            "The marker appears in the returned HTML source."
        )

    findings.append(
        "CSS context observations do not establish JavaScript execution "
        "or confirmed XSS."
    )

    return findings, locations


def analyse_context(variant_id, marker, html_source):

    if not isinstance(variant_id, str):
        raise TypeError(
            "Variant ID must be a string."
        )

    variant_id = variant_id.strip().upper()

    if variant_id not in VARIANT_POC_CATALOG:
        raise ValueError(
            f"Unknown educational variant: {variant_id}"
        )

    if not isinstance(marker, str) or marker not in ALLOWED_MARKERS:
        raise ValueError(
            "The supplied marker is not an approved harmless marker."
        )

    if not isinstance(html_source, str):
        raise TypeError(
            "HTML source must be a string."
        )

    if not html_source:
        raise ValueError(
            "HTML source cannot be empty."
        )

    source_size = len(html_source.encode("utf-8"))

    if source_size > MAX_HTML_SOURCE_SIZE:
        raise ValueError(
            "HTML source exceeds the maximum permitted size of 2 MB."
        )

    mapping = VARIANT_POC_CATALOG[variant_id]

    assessment_type = mapping.get("assessment_type")
    procedure = mapping.get("procedure")

    if assessment_type not in SUPPORTED_CONTEXT_TYPES:
        raise ValueError(
            f"{variant_id} does not use a context-analysis procedure."
        )

    if not isinstance(procedure, str) or not procedure:
        raise ValueError(
            f"No valid analysis procedure is defined for {variant_id}."
        )

    document = HTMLDocumentInspector()

    try:
        document.feed(html_source)
        document.close()

    except Exception as error:
        raise ValueError(
            f"Unable to parse returned HTML: {error}"
        ) from error

    if assessment_type == "HTML_CONTEXT_ANALYSIS":

        findings, locations = _analyse_html_context(
            procedure,
            html_source,
            document,
            marker,
        )

    elif assessment_type == "URL_CONTEXT_ANALYSIS":

        findings, locations = _analyse_url_context(
            procedure,
            html_source,
            document,
            marker,
        )

    elif assessment_type == "JAVASCRIPT_CONTEXT_ANALYSIS":

        findings, locations = _analyse_javascript_context(
            procedure,
            html_source,
            document,
            marker,
        )

    elif assessment_type == "DOM_CONTEXT_ANALYSIS":

        findings, locations = _analyse_dom_context(
            procedure,
            html_source,
            document,
            marker,
        )

    elif assessment_type == "CSS_CONTEXT_ANALYSIS":

        findings, locations = _analyse_css_context(
            procedure,
            html_source,
            document,
            marker,
        )

    else:

        raise ValueError(
            f"Unsupported assessment type: {assessment_type}"
        )

    marker_found_in_source = _contains_marker(
        html_source,
        marker,
    )

    marker_found_in_parsed_document = bool(
        _find_marker_locations(document, marker)
    )

    marker_observed = (
        marker_found_in_source
        or marker_found_in_parsed_document
    )

    return {
        "variant_id": variant_id,
        "assessment_type": assessment_type,
        "procedure": procedure,
        "marker": marker,
        "marker_observed": marker_observed,
        "observed_locations": locations,
        "findings": findings,
        "result": "OBSERVATION_RECORDED",
        "xss_confirmed": False,
        "javascript_executed": False,
        "limitations": [
            "This module performs static returned-HTML inspection.",
            "It does not execute JavaScript.",
            "It does not prove source-to-sink data flow.",
            "It does not confirm an exploitable XSS vulnerability.",
            "HTMLParser does not preserve original attribute quote delimiters.",
            "Manual verification may be required.",
        ],
    }
