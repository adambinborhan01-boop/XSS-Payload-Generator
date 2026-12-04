"""
manual_guides.py - Manual Context Verification Guide Catalogue

Purpose:
- Provide manual XSS context verification guides for all 45 variants.
- Explain how to inspect application output and browser contexts.
- Provide variant-specific observations and security recommendations.
- Keep manual verification independent from automated PoC definitions.

Important:
- These guides are educational and observational.
- They do not execute JavaScript or submit executable payloads.
- They do not automatically confirm an XSS vulnerability.
- The operator performs the inspection and records the findings.
"""

COMMON_PREPARATION = [
    "Use only an application and environment that you are authorized to assess.",
    "Start the target application and confirm that it is accessible.",
    "Configure the target URL, testing page, and input field in XSS-PG.",
    "Open the configured testing page in a supported browser.",
    "Open Developer Tools by pressing F12.",
    "Use a harmless marker such as XSSPG_MANUAL_TEST_001.",
    "Submit the marker using the application's normal interface when the test requires reflected input.",
    "Do not use external resources, third-party targets, or destructive test input."
]

COMMON_LIMITATIONS = [
    "This guide provides manual inspection instructions only.",
    "XSS-PG does not automatically perform the browser inspection described in this guide.",
    "The operator must inspect the application and record the observations.",
    "A reflected marker does not prove JavaScript execution.",
    "Static inspection alone cannot establish that an XSS vulnerability is exploitable.",
    "Findings should be verified in the appropriate application context before drawing conclusions."
]


def _guide(
    category_id,
    category_name,
    variant_id,
    variant_name,
    objective,
    focus,
    observations,
    recommendations,
    expected_output
):
    """
    Build a consistent six-section manual verification guide.
    """

    procedure = [
        {
            "step": 1,
            "title": "Prepare the testing page",
            "instructions": [
                "Open the configured testing page.",
                "Identify the input or application feature related to this variant.",
                "Prepare the harmless marker XSSPG_MANUAL_TEST_001.",
                "Record the page and input location being inspected."
            ]
        },
        {
            "step": 2,
            "title": "Perform the manual inspection",
            "instructions": focus
        },
        {
            "step": 3,
            "title": "Inspect the returned content",
            "instructions": [
                "Open Developer Tools and inspect the Elements or Sources panel as appropriate.",
                "Search for the harmless marker or relevant application code.",
                "Examine the surrounding HTML, JavaScript, URL, DOM, or CSS context.",
                "Record the actual location and representation of the inspected data."
            ]
        },
        {
            "step": 4,
            "title": "Review output handling",
            "instructions": [
                "Check whether the application encodes or validates the relevant input.",
                "Consider whether the handling is appropriate for the identified context.",
                "Check whether untrusted data is kept separate from executable code or markup.",
                "Do not assume that one type of encoding is suitable for every context."
            ]
        },
        {
            "step": 5,
            "title": "Record the observations",
            "instructions": [
                "Record whether the relevant input or marker was found.",
                "Record the context and surrounding application structure.",
                "Record any encoding, validation, or sanitization observed.",
                "Describe potential security concerns without claiming unverified execution."
            ]
        }
    ]

    return {
        "category_id": category_id,
        "category_name": category_name,
        "variant_id": variant_id,
        "variant_name": variant_name,

        "objective": objective,

        "testing_preparation": list(COMMON_PREPARATION),

        "procedure": procedure,

        "observation_interpretation": observations,

        "security_recommendations": recommendations,

        "expected_output": expected_output,

        "limitations": list(COMMON_LIMITATIONS)
    }


MANUAL_GUIDE_CATALOG = {

    "ST-01": _guide(
        "CAT-01", "Script Element",
        "ST-01", "Basic Script Element",

        "Understand how user-controlled input is reflected in a basic HTML script element. Inspect whether the input appears in a JavaScript-related context and whether the application separates data from executable code.",

        [
            "Search the returned HTML for the harmless marker.",
            "Identify whether it appears inside a script element or normal HTML content.",
            "If it appears inside a script element, inspect the surrounding JavaScript statement.",
            "Determine whether the marker is located inside a string, variable, or expression.",
            "Review how quotation marks and special characters are represented."
        ],

        [
            {
                "observation": "Marker appears as normal HTML text.",
                "interpretation": "The input is reflected in the HTML body. Review HTML output encoding."
            },
            {
                "observation": "Marker appears inside a script element.",
                "interpretation": "The input is present in a JavaScript-related context. Review JavaScript data handling."
            },
            {
                "observation": "Special characters are encoded.",
                "interpretation": "Output encoding may be applied. Confirm that it is suitable for the actual context."
            },
            {
                "observation": "Marker is not found.",
                "interpretation": "The input may not be reflected or may have been transformed."
            }
        ],

        [
            "Avoid inserting untrusted data directly into JavaScript code.",
            "Use context-appropriate JavaScript output encoding.",
            "Keep data separate from executable code.",
            "Prefer safe DOM text handling such as textContent."
        ],

        "Record whether the marker was reflected, its location, the JavaScript context if present, and the output encoding observed."
    ),

    "ST-02": _guide(
        "CAT-01", "Script Element",
        "ST-02", "Script Element with Attributes",

        "Understand how an application handles attributes belonging to a script element. Review script-related attributes and determine whether user-controlled information is inserted into attribute values.",

        [
            "Locate script elements in the returned HTML.",
            "Inspect attributes such as src, type, and other application-defined attributes.",
            "Check whether user-controlled input appears in an attribute value.",
            "Observe whether the value is quoted and whether special characters are encoded.",
            "Do not load or execute an unexpected external script during inspection."
        ],

        [
            {
                "observation": "Input appears in a script attribute.",
                "interpretation": "Review attribute encoding and whether the attribute accepts untrusted values."
            },
            {
                "observation": "Input appears in a script source reference.",
                "interpretation": "Review how the application validates script resource locations."
            },
            {
                "observation": "Attribute value is encoded.",
                "interpretation": "Check whether the encoding is appropriate for the attribute context."
            },
            {
                "observation": "No user-controlled attribute is found.",
                "interpretation": "No relevant reflection was observed in the inspected script attributes."
            }
        ],

        [
            "Avoid building script attributes from untrusted input.",
            "Validate script resource URLs against trusted sources.",
            "Use safe attribute assignment and context-aware encoding.",
            "Apply an appropriate Content Security Policy."
        ],

        "Record the script element attributes inspected, whether input was present, and how attribute values were handled."
    ),

    "ST-03": _guide(
        "CAT-01", "Script Element",
        "ST-03", "Script Context Boundary",

        "Understand how user-controlled data is handled near JavaScript string and statement boundaries. Review whether the application safely separates data from JavaScript syntax.",

        [
            "Inspect the surrounding script element and identify the relevant JavaScript statement.",
            "Determine whether the input is inside a quoted string or another expression.",
            "Review how quotation marks, backslashes, and special characters are represented.",
            "Check whether the application uses structured data handling rather than string concatenation.",
            "Record whether the inspected input remains data or appears to alter the surrounding code structure."
        ],

        [
            {
                "observation": "Input remains inside a correctly handled string.",
                "interpretation": "The application may be maintaining data and code separation."
            },
            {
                "observation": "Input is concatenated into a JavaScript statement.",
                "interpretation": "Review the construction method and JavaScript-specific encoding."
            },
            {
                "observation": "Surrounding script structure changes.",
                "interpretation": "Investigate how the application handles untrusted data near JavaScript syntax."
            },
            {
                "observation": "No relevant script context is found.",
                "interpretation": "The inspected page did not show the expected JavaScript context."
            }
        ],

        [
            "Avoid constructing JavaScript statements through string concatenation.",
            "Use safe serialization when transferring data into JavaScript.",
            "Apply context-specific JavaScript encoding.",
            "Keep untrusted values separate from executable statements."
        ],

        "Record the JavaScript context, the input location, and whether data and code appear to remain separated."
    ),

    "ST-04": _guide(
        "CAT-01", "Script Element",
        "ST-04", "External Script Reference",

        "Understand how an application handles external script references and whether user-controlled values can influence script resource locations.",

        [
            "Inspect script elements in the returned HTML.",
            "Locate the src attribute and review its value.",
            "Identify whether the script reference is fixed or influenced by application input.",
            "Review the domain and path of any referenced resource without opening an untrusted resource.",
            "Check whether the application restricts script sources to trusted locations."
        ],

        [
            {
                "observation": "Script source uses a fixed trusted path.",
                "interpretation": "The reference appears application-controlled. Review its deployment and integrity."
            },
            {
                "observation": "Script source contains user-controlled data.",
                "interpretation": "Review URL validation and restrictions on script resource locations."
            },
            {
                "observation": "Script source is not present.",
                "interpretation": "No external script reference was observed in the inspected element."
            }
        ],

        [
            "Use trusted and predefined script resource locations.",
            "Avoid allowing untrusted input to determine script sources.",
            "Apply a restrictive Content Security Policy.",
            "Consider Subresource Integrity for suitable external resources."
        ],

        "Record the script source attribute, whether it is application-controlled, and any URL validation observed."
    ),


    "EH-01": _guide(
        "CAT-02", "HTML Event Handlers",
        "EH-01", "Image Event",

        "Understand how an application handles image elements and image-related event attributes when user-controlled information is reflected in HTML.",

        [
            "Inspect image elements in the returned HTML.",
            "Review src, alt, and any event-related attributes.",
            "Determine whether the input is reflected in an image attribute.",
            "Check how attribute values are quoted and encoded.",
            "Do not introduce external image resources during manual inspection."
        ],

        [
            {"observation": "Input appears in an image attribute.", "interpretation": "Review attribute encoding and validation."},
            {"observation": "An event-related attribute is present.", "interpretation": "Review whether the application creates event-handler attributes from untrusted data."},
            {"observation": "No relevant image element is found.", "interpretation": "No image-related reflection was observed."}
        ],

        [
            "Avoid creating event-handler attributes from untrusted data.",
            "Validate image resource URLs.",
            "Use safe DOM APIs and context-aware output encoding."
        ],

        "Record the image attributes inspected, any reflected input, and the event-related attributes observed."
    ),

    "EH-02": _guide(
        "CAT-02", "HTML Event Handlers",
        "EH-02", "Body Event",

        "Understand how the application handles event-related attributes on the HTML body element.",

        [
            "Locate the body element in the returned HTML.",
            "Inspect its attributes and identify any event-related attributes.",
            "Check whether user-controlled data appears in those attribute values.",
            "Review how the application handles attribute values and JavaScript-related content.",
            "Record whether event attributes are fixed or generated dynamically."
        ],

        [
            {"observation": "Body contains an event-related attribute.", "interpretation": "Review how the event attribute is created and controlled."},
            {"observation": "Input appears in the attribute value.", "interpretation": "Review context-specific attribute and JavaScript handling."},
            {"observation": "No event attribute is present.", "interpretation": "No body event-handler context was observed."}
        ],

        [
            "Avoid inline event-handler attributes.",
            "Use addEventListener for application event handling.",
            "Do not place untrusted data into JavaScript event code."
        ],

        "Record whether body event attributes exist and whether any values are influenced by user input."
    ),

    "EH-03": _guide(
        "CAT-02", "HTML Event Handlers",
        "EH-03", "Input Focus Event",

        "Understand how input elements handle focus-related event attributes and whether untrusted information is inserted into event-related code.",

        [
            "Locate the relevant input element.",
            "Inspect its type, name, value, and event-related attributes.",
            "Review focus-related attributes and any associated application code.",
            "Check whether user-controlled values are inserted into event-handler content.",
            "Record whether the application uses inline handlers or separate event listeners."
        ],

        [
            {"observation": "Focus-related attribute is present.", "interpretation": "Review whether the handler is fixed and safely implemented."},
            {"observation": "User input appears in event-handler content.", "interpretation": "Review JavaScript context handling."},
            {"observation": "Event handling is implemented separately.", "interpretation": "Review the event listener and its handling of untrusted data."}
        ],

        [
            "Prefer addEventListener instead of inline event attributes.",
            "Keep input values separate from event-handler code.",
            "Validate and encode data according to its output context."
        ],

        "Record the input element inspected, focus-related attributes, and how event handling is implemented."
    ),

    "EH-04": _guide(
        "CAT-02", "HTML Event Handlers",
        "EH-04", "Button Click Event",

        "Understand how button elements handle click-related events and whether user-controlled input influences event-handler content.",

        [
            "Locate the relevant button element.",
            "Inspect its attributes, including type, name, value, and event-related attributes.",
            "Review whether click handling is inline or implemented through JavaScript event listeners.",
            "Check whether user-controlled values are included in the handler or related application code.",
            "Record the observed event-handling method."
        ],

        [
            {"observation": "Inline click handler is present.", "interpretation": "Review how the handler is defined and whether it contains untrusted data."},
            {"observation": "Click handling uses an event listener.", "interpretation": "Review the listener's data handling."},
            {"observation": "Input influences event-related content.", "interpretation": "Review JavaScript data separation and encoding."}
        ],

        [
            "Prefer addEventListener for click handling.",
            "Avoid building event-handler code from user input.",
            "Use safe DOM methods for displaying untrusted values."
        ],

        "Record the button attributes, event-handling method, and whether user-controlled information influences the handler."
    ),

    "EH-05": _guide(
        "CAT-02", "HTML Event Handlers",
        "EH-05", "Media Event",

        "Understand how audio and video elements handle media-related event attributes and whether application input influences those attributes.",

        [
            "Locate audio and video elements in the returned HTML.",
            "Inspect src, controls, preload, and event-related attributes.",
            "Review whether user-controlled data appears in media resource references or event attributes.",
            "Check whether resource locations are validated.",
            "Avoid loading unexpected external media during the inspection."
        ],

        [
            {"observation": "Media event attribute is present.", "interpretation": "Review the event handler and its data sources."},
            {"observation": "Input appears in a media URL.", "interpretation": "Review URL validation and trusted resource restrictions."},
            {"observation": "No media element is found.", "interpretation": "No relevant media context was observed."}
        ],

        [
            "Validate media resource URLs.",
            "Avoid inline event-handler attributes.",
            "Use trusted media sources and safe event listeners."
        ],

        "Record the media elements and attributes inspected, including any user-controlled resource or event values."
    ),


    "SVG-01": _guide(
        "CAT-03", "SVG-Based XSS",
        "SVG-01", "SVG Load Event",

        "Understand how the application processes SVG elements and their load-related attributes.",

        [
            "Locate SVG elements in the returned HTML.",
            "Inspect SVG attributes and identify any load-related event attributes.",
            "Check whether user-controlled data appears in SVG attributes.",
            "Review how the application validates and inserts SVG markup.",
            "Record whether SVG content is fixed or generated from user input."
        ],

        [
            {"observation": "SVG element is present.", "interpretation": "Review how the application creates and inserts SVG content."},
            {"observation": "Load-related attribute is present.", "interpretation": "Review whether event attributes are allowed or generated from untrusted input."},
            {"observation": "SVG content is not found.", "interpretation": "No SVG context was observed in the inspected output."}
        ],

        [
            "Sanitize untrusted SVG content with a trusted sanitizer.",
            "Avoid inserting untrusted SVG markup directly into the DOM.",
            "Restrict unnecessary SVG features and event attributes."
        ],

        "Record the SVG elements and attributes inspected and how the application handles SVG input."
    ),

    "SVG-02": _guide(
        "CAT-03", "SVG-Based XSS",
        "SVG-02", "SVG Element Event",

        "Understand how event-related attributes are handled on SVG elements.",

        [
            "Inspect SVG elements and their attributes.",
            "Identify event-related attributes and their values.",
            "Check whether user-controlled information appears in those values.",
            "Review how SVG content is inserted into the document.",
            "Record whether event attributes are controlled by the application."
        ],

        [
            {"observation": "SVG event attribute is present.", "interpretation": "Review event handling and SVG sanitization."},
            {"observation": "Input appears in an SVG attribute.", "interpretation": "Review attribute encoding and input handling."},
            {"observation": "No SVG event attribute is found.", "interpretation": "No relevant SVG event context was observed."}
        ],

        [
            "Remove unnecessary event attributes from untrusted SVG content.",
            "Use a trusted SVG sanitization process.",
            "Prefer safe DOM insertion methods."
        ],

        "Record SVG event attributes found, their values, and whether untrusted input influences them."
    ),

    "SVG-03": _guide(
        "CAT-03", "SVG-Based XSS",
        "SVG-03", "SVG Animation Event",

        "Understand how SVG animation elements and their related attributes are processed by the application.",

        [
            "Inspect the returned HTML for SVG animation elements.",
            "Review animation-related elements and their attributes.",
            "Check whether input is reflected in timing, target, or event-related attributes.",
            "Review whether the application accepts untrusted SVG animation markup.",
            "Record the observed animation structure without attempting to trigger unexpected behavior."
        ],

        [
            {"observation": "SVG animation element is present.", "interpretation": "Review whether the animation content is trusted and sanitized."},
            {"observation": "Input appears in an animation attribute.", "interpretation": "Review attribute validation and SVG context handling."},
            {"observation": "No animation element is found.", "interpretation": "No SVG animation context was observed."}
        ],

        [
            "Sanitize SVG animation elements from untrusted content where not required.",
            "Allow only necessary SVG elements and attributes.",
            "Avoid direct insertion of untrusted SVG markup."
        ],

        "Record the SVG animation elements and attributes inspected and any user-controlled values found."
    ),

    "SVG-04": _guide(
        "CAT-03", "SVG-Based XSS",
        "SVG-04", "SVG Embedded Content",

        "Understand how embedded content inside SVG documents is handled and whether user-controlled markup is accepted.",

        [
            "Inspect SVG elements for embedded content or nested elements.",
            "Review attributes that reference external resources or embedded data.",
            "Check whether the application accepts user-supplied SVG documents.",
            "Review any sanitization or restrictions applied to embedded content.",
            "Do not load untrusted external resources."
        ],

        [
            {"observation": "Embedded content is present.", "interpretation": "Review the content type and whether it is necessary and trusted."},
            {"observation": "External resource reference is present.", "interpretation": "Review resource validation and origin restrictions."},
            {"observation": "SVG content is sanitized.", "interpretation": "Review whether the sanitization policy covers the allowed SVG features."}
        ],

        [
            "Use a trusted SVG sanitizer.",
            "Restrict embedded content and external resource references.",
            "Serve user-uploaded SVG files using an appropriate security policy."
        ],

        "Record the embedded SVG content, resource references, and sanitization controls observed."
    ),


    "AT-01": _guide(
        "CAT-04", "HTML Attribute Context",
        "AT-01", "Double-Quoted Attribute",

        "Understand how user-controlled input is inserted into double-quoted HTML attribute values.",

        [
            "Locate the HTML element containing the reflected marker.",
            "Identify the attribute containing the marker.",
            "Check whether the attribute value is enclosed in double quotation marks.",
            "Review how special characters such as quotation marks and angle brackets are encoded.",
            "Determine whether the application uses safe attribute assignment."
        ],

        [
            {"observation": "Input appears inside a double-quoted attribute.", "interpretation": "Review attribute-specific output encoding."},
            {"observation": "Quotation marks are encoded.", "interpretation": "Encoding may help preserve the attribute boundary; review the full context."},
            {"observation": "Input is not found in an attribute.", "interpretation": "No relevant attribute reflection was observed."}
        ],

        [
            "Use context-aware HTML attribute encoding.",
            "Quote HTML attribute values consistently.",
            "Avoid constructing HTML strings from untrusted data."
        ],

        "Record the element, attribute name, quotation style, and encoding observed."
    ),

    "AT-02": _guide(
        "CAT-04", "HTML Attribute Context",
        "AT-02", "Single-Quoted Attribute",

        "Understand how user-controlled input is inserted into single-quoted HTML attribute values.",

        [
            "Locate the element containing the reflected marker.",
            "Identify the relevant attribute and its value.",
            "Check whether the attribute uses single quotation marks.",
            "Review how apostrophes and other special characters are represented.",
            "Record whether the application applies context-appropriate encoding."
        ],

        [
            {"observation": "Input appears inside a single-quoted attribute.", "interpretation": "Review single-quoted attribute encoding."},
            {"observation": "Apostrophes are encoded.", "interpretation": "Check whether encoding is appropriate for the full attribute context."},
            {"observation": "Input appears elsewhere.", "interpretation": "Record the actual context instead of assuming an attribute context."}
        ],

        [
            "Apply HTML attribute encoding appropriate to the quotation context.",
            "Use consistent quotation of attribute values.",
            "Prefer safe DOM attribute APIs."
        ],

        "Record the attribute name, quotation style, input location, and output encoding."
    ),

    "AT-03": _guide(
        "CAT-04", "HTML Attribute Context",
        "AT-03", "Unquoted Attribute",

        "Understand how the application handles HTML attribute values that are not surrounded by quotation marks.",

        [
            "Inspect the HTML element containing the relevant attribute.",
            "Determine whether the attribute value is quoted or unquoted.",
            "Review how whitespace and special characters are handled.",
            "Check whether the application consistently generates valid HTML.",
            "Record the attribute structure and any unexpected parsing changes."
        ],

        [
            {"observation": "Attribute value is unquoted.", "interpretation": "Review HTML generation and attribute encoding carefully."},
            {"observation": "Attribute value is quoted.", "interpretation": "The inspected output does not use an unquoted attribute context."},
            {"observation": "Unexpected attribute structure appears.", "interpretation": "Review how the application builds HTML from user-controlled data."}
        ],

        [
            "Always quote HTML attribute values.",
            "Use context-aware attribute encoding.",
            "Avoid generating markup through string concatenation."
        ],

        "Record whether the attribute is quoted, its value, and how the application handles special characters."
    ),

    "AT-04": _guide(
        "CAT-04", "HTML Attribute Context",
        "AT-04", "Attribute Boundary",

        "Understand how user-controlled data is handled near the boundaries of HTML attributes.",

        [
            "Locate the element and attribute containing the marker.",
            "Inspect the characters surrounding the marker.",
            "Identify the beginning and end of the attribute value.",
            "Review whether special characters are encoded and whether the HTML structure remains consistent.",
            "Record any unexpected changes to the element or its attributes."
        ],

        [
            {"observation": "Attribute boundaries remain unchanged.", "interpretation": "The output appears to preserve the inspected attribute structure."},
            {"observation": "Attribute structure changes unexpectedly.", "interpretation": "Review HTML construction and attribute encoding."},
            {"observation": "Input appears outside the attribute.", "interpretation": "Record the actual context and avoid assuming attribute reflection."}
        ],

        [
            "Use safe DOM APIs instead of constructing HTML strings.",
            "Apply context-specific attribute encoding.",
            "Validate data before using it in application markup."
        ],

        "Record the attribute boundaries, surrounding HTML, and any structural changes observed."
    ),

    "AT-05": _guide(
        "CAT-04", "HTML Attribute Context",
        "AT-05", "Event Attribute Context",

        "Understand how the application handles user-controlled information in HTML event-related attributes.",

        [
            "Inspect elements for event-related attributes.",
            "Identify the event attribute and review its value.",
            "Check whether user-controlled data appears inside the value.",
            "Review whether the attribute contains JavaScript-related content.",
            "Determine whether event handling is implemented inline or separately."
        ],

        [
            {"observation": "Event attribute is present.", "interpretation": "Review the event handler and its source."},
            {"observation": "User input appears in the event attribute.", "interpretation": "Review JavaScript context handling and data separation."},
            {"observation": "Event listener is implemented separately.", "interpretation": "Review the listener's handling of untrusted values."}
        ],

        [
            "Avoid inline event-handler attributes.",
            "Use addEventListener for event handling.",
            "Keep user-controlled data separate from JavaScript code."
        ],

        "Record the event attribute, its value, and whether untrusted data influences the handler."
    ),


    "URL-01": _guide(
        "CAT-05", "URL-Based XSS",
        "URL-01", "Anchor HREF Context",

        "Understand how the application handles user-controlled values in anchor href attributes.",

        [
            "Locate anchor elements in the returned HTML.",
            "Inspect the href attribute and its value.",
            "Check whether user-controlled input appears in the URL.",
            "Review the URL scheme, host, path, and query components.",
            "Determine whether the application validates allowed destinations."
        ],

        [
            {"observation": "Input appears in href.", "interpretation": "Review URL validation and attribute encoding."},
            {"observation": "URL uses a trusted application path.", "interpretation": "Review whether the path is fixed or user-controlled."},
            {"observation": "URL destination is not trusted.", "interpretation": "Review destination restrictions and URL validation."}
        ],

        [
            "Allow only expected URL schemes and destinations.",
            "Validate URLs before placing them in href attributes.",
            "Apply HTML attribute encoding."
        ],

        "Record the href value, URL components, and validation controls observed."
    ),

    "URL-02": _guide(
        "CAT-05", "URL-Based XSS",
        "URL-02", "Image SRC Context",

        "Understand how user-controlled URLs are handled in image src attributes.",

        [
            "Locate image elements in the returned HTML.",
            "Inspect the src attribute.",
            "Check whether user-controlled input appears in the resource URL.",
            "Review the URL scheme and destination.",
            "Determine whether the application restricts image resources to expected sources."
        ],

        [
            {"observation": "Input appears in image src.", "interpretation": "Review URL validation and attribute encoding."},
            {"observation": "Image source uses a trusted location.", "interpretation": "Review whether the resource location is fixed or user-controlled."},
            {"observation": "Unexpected URL scheme or destination is present.", "interpretation": "Review allowed resource schemes and hosts."}
        ],

        [
            "Validate image URLs against expected schemes and sources.",
            "Avoid allowing arbitrary resource destinations.",
            "Use safe attribute assignment."
        ],

        "Record the image source URL, its components, and the validation applied by the application."
    ),

    "URL-03": _guide(
        "CAT-05", "URL-Based XSS",
        "URL-03", "URL Scheme Handling",

        "Understand how the application validates URL schemes before using user-controlled URL values.",

        [
            "Locate the URL value in the returned content.",
            "Identify its scheme and destination.",
            "Review how the application handles relative and absolute URLs.",
            "Inspect validation logic if available.",
            "Determine whether the application allows only the schemes required for its function."
        ],

        [
            {"observation": "Only expected schemes are accepted.", "interpretation": "The application appears to restrict URL schemes; review the validation implementation."},
            {"observation": "Scheme validation is absent or unclear.", "interpretation": "Review the application's URL validation policy."},
            {"observation": "URL is treated as a relative path.", "interpretation": "Review how the application resolves the path and destination."}
        ],

        [
            "Use an explicit allowlist of permitted URL schemes.",
            "Reject unexpected or unsupported schemes.",
            "Validate URLs on the server side where appropriate."
        ],

        "Record the URL scheme, destination, and the validation behaviour observed."
    ),

    "URL-04": _guide(
        "CAT-05", "URL-Based XSS",
        "URL-04", "Encoded URL Input",

        "Understand how URL-encoded input is decoded, validated, and displayed by the application.",

        [
            "Inspect the relevant URL parameter or returned URL value.",
            "Review whether the value contains percent-encoded characters.",
            "Compare the encoded representation with the displayed or processed value.",
            "Check whether decoding occurs once or multiple times in the application flow.",
            "Record how the application handles encoded special characters."
        ],

        [
            {"observation": "Encoded characters remain encoded.", "interpretation": "The application may preserve the encoded representation."},
            {"observation": "Encoded characters are decoded.", "interpretation": "Review how the decoded value is validated and used."},
            {"observation": "Input is decoded more than once.", "interpretation": "Review the decoding process for inconsistent validation."}
        ],

        [
            "Use consistent URL decoding rules.",
            "Validate data after the appropriate decoding stage.",
            "Avoid repeated or inconsistent decoding.",
            "Apply output encoding for the final destination context."
        ],

        "Record the original URL representation, decoded representation, and how the application handles the value."
    ),

    "URL-05": _guide(
        "CAT-05", "URL-Based XSS",
        "URL-05", "URL Validation",

        "Understand whether the application validates user-controlled URLs before using or displaying them.",

        [
            "Identify where the application accepts a URL.",
            "Inspect the URL value in the returned page or application code.",
            "Review validation rules for schemes, hosts, paths, and permitted destinations.",
            "Determine whether invalid or unexpected values are rejected or transformed.",
            "Record the validation behaviour."
        ],

        [
            {"observation": "URL is checked against an allowlist.", "interpretation": "Review whether the allowlist is sufficiently restrictive."},
            {"observation": "URL is accepted without clear validation.", "interpretation": "Review the application's URL validation controls."},
            {"observation": "Invalid URL is rejected.", "interpretation": "Record the validation response and whether it is consistent."}
        ],

        [
            "Use strict URL allowlists where possible.",
            "Validate schemes, hosts, and destinations.",
            "Do not rely on string matching alone for URL security.",
            "Encode URL values appropriately for their output context."
        ],

        "Record the URL input location, validation rules, and the application's response to invalid or unexpected values."
    ),


    "JS-01": _guide(
        "CAT-06", "JavaScript Context XSS",
        "JS-01", "Single-Quoted String",

        "Understand how user-controlled input is inserted into a JavaScript string that uses single quotation marks.",

        [
            "Locate the relevant script element or JavaScript source.",
            "Identify the string containing the application data.",
            "Check whether the string uses single quotation marks.",
            "Review how apostrophes, backslashes, and special characters are represented.",
            "Determine whether the application uses safe serialization or string concatenation."
        ],

        [
            {"observation": "Input appears inside a single-quoted string.", "interpretation": "Review JavaScript string encoding and data separation."},
            {"observation": "Special characters are escaped.", "interpretation": "Review whether the escaping is appropriate for JavaScript string context."},
            {"observation": "Input is not found in a JavaScript string.", "interpretation": "No relevant single-quoted string context was observed."}
        ],

        [
            "Use safe JSON serialization when passing data into JavaScript.",
            "Avoid constructing JavaScript through string concatenation.",
            "Apply JavaScript-context encoding."
        ],

        "Record the JavaScript string location, quotation style, and handling of special characters."
    ),

    "JS-02": _guide(
        "CAT-06", "JavaScript Context XSS",
        "JS-02", "Double-Quoted String",

        "Understand how user-controlled input is inserted into a JavaScript string that uses double quotation marks.",

        [
            "Locate the relevant JavaScript statement.",
            "Identify the double-quoted string containing application data.",
            "Review how quotation marks, backslashes, and line breaks are represented.",
            "Check whether values are inserted through safe serialization.",
            "Record the surrounding JavaScript structure."
        ],

        [
            {"observation": "Input appears inside a double-quoted string.", "interpretation": "Review JavaScript string encoding."},
            {"observation": "Special characters are escaped.", "interpretation": "Confirm that the escaping is suitable for JavaScript string context."},
            {"observation": "Input changes the surrounding statement structure.", "interpretation": "Investigate the application's data insertion method."}
        ],

        [
            "Use JSON serialization for data passed into JavaScript.",
            "Avoid direct string concatenation with untrusted input.",
            "Keep data separate from executable statements."
        ],

        "Record the string context, special-character handling, and whether the JavaScript structure remains consistent."
    ),

    "JS-03": _guide(
        "CAT-06", "JavaScript Context XSS",
        "JS-03", "Template Literal",

        "Understand how user-controlled information is inserted into JavaScript template literals.",

        [
            "Inspect the relevant JavaScript source.",
            "Identify template literals that use backtick characters.",
            "Check whether user-controlled data is included in the template.",
            "Review how the application handles interpolation and embedded expressions.",
            "Record whether data is inserted through a safe mechanism."
        ],

        [
            {"observation": "Input appears in a template literal.", "interpretation": "Review interpolation and JavaScript context handling."},
            {"observation": "Input is passed as a separate data value.", "interpretation": "Review how the application uses that value."},
            {"observation": "Template structure is generated from user input.", "interpretation": "Review the application design and avoid untrusted code construction."}
        ],

        [
            "Avoid building executable template code from untrusted data.",
            "Use safe data-binding techniques.",
            "Keep untrusted values separate from JavaScript expressions."
        ],

        "Record the template literal location, interpolation method, and how untrusted data is handled."
    ),

    "JS-04": _guide(
        "CAT-06", "JavaScript Context XSS",
        "JS-04", "JavaScript Data Context",

        "Understand how the application transfers data into JavaScript variables, objects, and structured values.",

        [
            "Inspect the JavaScript source for variables or objects containing application data.",
            "Identify whether user-controlled information is included in a JavaScript data structure.",
            "Review whether values are serialized using a structured format.",
            "Check whether data is later inserted into HTML or used in application logic.",
            "Record how data moves between the server and JavaScript."
        ],

        [
            {"observation": "Input is stored as a structured data value.", "interpretation": "Review serialization and later use of the value."},
            {"observation": "Input is inserted into a JavaScript statement.", "interpretation": "Review JavaScript context encoding and data separation."},
            {"observation": "Data is later inserted into HTML.", "interpretation": "Review the DOM insertion method and output context."}
        ],

        [
            "Use safe JSON serialization.",
            "Validate data structures and expected value types.",
            "Avoid evaluating data as code.",
            "Use safe DOM APIs when displaying values."
        ],

        "Record the data structure, serialization method, and how the application uses the value."
    ),

    "JS-05": _guide(
        "CAT-06", "JavaScript Context XSS",
        "JS-05", "Script Boundary Context",

        "Understand how application input is handled near the boundaries of JavaScript code and surrounding script content.",

        [
            "Locate the relevant script element.",
            "Inspect the beginning and end of the JavaScript statement containing the input.",
            "Review whether the input is placed inside a string, expression, or data structure.",
            "Check whether the application generates script content dynamically.",
            "Record any unexpected changes to the surrounding script structure."
        ],

        [
            {"observation": "Input remains within a data value.", "interpretation": "Review whether the data is safely serialized and encoded."},
            {"observation": "Input is combined with script source.", "interpretation": "Review how the application constructs JavaScript content."},
            {"observation": "Script structure changes unexpectedly.", "interpretation": "Investigate unsafe script generation or data insertion."}
        ],

        [
            "Avoid dynamically generating script source from untrusted input.",
            "Use structured data transfer instead of source-code concatenation.",
            "Apply context-specific encoding."
        ],

        "Record the script location, surrounding statements, and whether user input influences the script structure."
    ),


    "DOM-01": _guide(
        "CAT-07", "DOM-Based XSS",
        "DOM-01", "URL Query Source",

        "Understand how client-side JavaScript reads URL query parameters and uses the resulting values.",

        [
            "Inspect the page URL and identify its query parameters.",
            "Open Developer Tools and inspect the Sources panel.",
            "Search application scripts for URLSearchParams, location.search, or similar query-reading logic.",
            "Trace whether a query value is passed to another function or DOM operation.",
            "Record the source and any identifiable destination without modifying application code."
        ],

        [
            {"observation": "Application reads URL query parameters.", "interpretation": "A query-based data source is present; review how its values are used."},
            {"observation": "Query data reaches a DOM insertion operation.", "interpretation": "Review the insertion method and whether the value is treated as text or HTML."},
            {"observation": "No query-reading code is found.", "interpretation": "No relevant query source was identified in the inspected scripts."}
        ],

        [
            "Treat URL query values as untrusted data.",
            "Use textContent for text insertion.",
            "Avoid unsafe HTML parsing of query values.",
            "Validate data before using it in application logic."
        ],

        "Record the query source, the JavaScript code that reads it, and any identified data destination."
    ),

    "DOM-02": _guide(
        "CAT-07", "DOM-Based XSS",
        "DOM-02", "URL Fragment Source",

        "Understand how client-side JavaScript reads URL fragments and processes values after the hash character.",

        [
            "Inspect the page URL and identify whether a fragment is present.",
            "Search application scripts for location.hash or related fragment-reading logic.",
            "Review how the fragment value is decoded and processed.",
            "Check whether the value is inserted into the DOM or used in another sensitive operation.",
            "Record the source and any identifiable destination."
        ],

        [
            {"observation": "Application reads location.hash.", "interpretation": "A URL fragment source is present."},
            {"observation": "Fragment data is inserted as HTML.", "interpretation": "Review whether the insertion method safely handles untrusted data."},
            {"observation": "Fragment is used only as text or navigation state.", "interpretation": "Review the actual use and data handling."}
        ],

        [
            "Treat URL fragments as untrusted input.",
            "Use textContent for displaying text.",
            "Avoid passing fragment values into unsafe HTML insertion methods."
        ],

        "Record whether the fragment is read, how it is processed, and where its value is used."
    ),

    "DOM-03": _guide(
        "CAT-07", "DOM-Based XSS",
        "DOM-03", "PostMessage Source",

        "Understand how the application receives and processes data through the browser postMessage communication mechanism.",

        [
            "Inspect application scripts for message event listeners.",
            "Locate addEventListener calls that handle message events.",
            "Review how the event data is read and processed.",
            "Check whether event.origin is validated against expected origins.",
            "Record whether message data is inserted into the DOM or used in sensitive operations."
        ],

        [
            {"observation": "Message event listener is present.", "interpretation": "Review the message receiver and its validation."},
            {"observation": "Origin is checked.", "interpretation": "Review whether the origin check is sufficiently restrictive."},
            {"observation": "Message data is inserted into HTML.", "interpretation": "Review the DOM insertion method and input handling."},
            {"observation": "Origin validation is absent or unclear.", "interpretation": "Review the application's cross-origin message policy."}
        ],

        [
            "Validate event.origin against an explicit trusted-origin allowlist.",
            "Validate the structure and type of received message data.",
            "Avoid inserting message data as HTML.",
            "Use textContent for text display."
        ],

        "Record the message listener, origin validation, message data handling, and any DOM destination."
    ),

    "DOM-04": _guide(
        "CAT-07", "DOM-Based XSS",
        "DOM-04", "Web Storage Source",

        "Understand how client-side code reads values from localStorage or sessionStorage and uses them in the page.",

        [
            "Inspect application scripts for localStorage and sessionStorage access.",
            "Identify the storage keys read by the application.",
            "Review how stored values are retrieved and processed.",
            "Check whether stored data is inserted into the DOM.",
            "Record the storage source and any identified destination."
        ],

        [
            {"observation": "Application reads browser storage.", "interpretation": "Stored values are a client-side data source and should be treated as untrusted."},
            {"observation": "Stored data is inserted as HTML.", "interpretation": "Review the insertion method and sanitization."},
            {"observation": "Stored data is displayed as text.", "interpretation": "Review whether safe text insertion is used."}
        ],

        [
            "Treat browser storage values as untrusted.",
            "Use textContent for text display.",
            "Validate stored data before using it.",
            "Avoid unsafe HTML insertion."
        ],

        "Record the storage mechanism, relevant keys, and how retrieved values are used."
    ),

    "DOM-05": _guide(
        "CAT-07", "DOM-Based XSS",
        "DOM-05", "innerHTML Sink",

        "Understand how the application uses the innerHTML property and whether untrusted data reaches that DOM insertion point.",

        [
            "Inspect application scripts for innerHTML assignments.",
            "Identify the element whose content is being modified.",
            "Trace where the assigned value originates.",
            "Review whether the value is trusted, validated, or sanitized.",
            "Check whether textContent or another safer method could be used instead."
        ],

        [
            {"observation": "innerHTML is used with fixed application markup.", "interpretation": "Review whether any untrusted values are included in the markup."},
            {"observation": "User-controlled data reaches innerHTML.", "interpretation": "Review the data source and sanitization controls."},
            {"observation": "textContent is used instead.", "interpretation": "Text insertion is generally safer for displaying plain text."}
        ],

        [
            "Prefer textContent for plain text.",
            "Avoid passing untrusted strings to innerHTML.",
            "Use a trusted HTML sanitizer when HTML insertion is required.",
            "Review all sources that can influence the inserted value."
        ],

        "Record the innerHTML assignment, its data source, and whether sanitization or safer insertion methods are used."
    ),

    "DOM-06": _guide(
        "CAT-07", "DOM-Based XSS",
        "DOM-06", "document.write Sink",

        "Understand how document.write is used by the application and whether user-controlled data is included in the written document content.",

        [
            "Inspect application scripts for document.write or document.writeln.",
            "Identify the content passed to the method.",
            "Trace whether any part of the content comes from user input, a URL, or browser storage.",
            "Review whether the application builds HTML through string concatenation.",
            "Record the data source and the document-writing operation."
        ],

        [
            {"observation": "document.write uses fixed content.", "interpretation": "Review whether other variables are included in the content."},
            {"observation": "User-controlled data reaches document.write.", "interpretation": "Review the risk of writing untrusted content into the document."},
            {"observation": "document.write is not found.", "interpretation": "No document-writing sink was identified in the inspected scripts."}
        ],

        [
            "Avoid document.write for dynamic application content.",
            "Use safe DOM creation and text insertion methods.",
            "Treat all external and user-controlled values as untrusted."
        ],

        "Record the document-writing method, its input data source, and how the written content is constructed."
    ),

    "DOM-07": _guide(
        "CAT-07", "DOM-Based XSS",
        "DOM-07", "insertAdjacentHTML Sink",

        "Understand how insertAdjacentHTML is used and whether untrusted input reaches its HTML insertion operation.",

        [
            "Inspect application scripts for insertAdjacentHTML calls.",
            "Identify the target element and insertion position.",
            "Review the HTML string passed to the method.",
            "Trace whether the string contains user-controlled or externally sourced data.",
            "Review whether a safe DOM construction method could replace the operation."
        ],

        [
            {"observation": "insertAdjacentHTML uses fixed markup.", "interpretation": "Review whether dynamic values are included in the markup."},
            {"observation": "Untrusted data reaches the HTML string.", "interpretation": "Review sanitization and the data source."},
            {"observation": "DOM nodes are created through safe APIs.", "interpretation": "Review how text and attributes are assigned to those nodes."}
        ],

        [
            "Avoid inserting untrusted strings as HTML.",
            "Use createElement and textContent when suitable.",
            "Apply a trusted sanitizer when HTML insertion is necessary."
        ],

        "Record the insertion method, target element, insertion position, and source of the inserted data."
    ),

    "DOM-08": _guide(
        "CAT-07", "DOM-Based XSS",
        "DOM-08", "Script Evaluation Sink",

        "Understand whether the application uses JavaScript evaluation functions and whether data from external sources reaches those operations.",

        [
            "Inspect application scripts for eval and other dynamic code evaluation methods.",
            "Identify the argument passed to the evaluation operation.",
            "Trace whether the value comes from a URL, storage, message, or user input.",
            "Review whether the operation is necessary for the application's function.",
            "Do not execute or modify untrusted code during the inspection."
        ],

        [
            {"observation": "Dynamic evaluation method is present.", "interpretation": "Review why code evaluation is required and where its input originates."},
            {"observation": "User-controlled data reaches an evaluation method.", "interpretation": "This is a significant code-handling concern requiring further review."},
            {"observation": "No evaluation method is found.", "interpretation": "No relevant evaluation sink was identified in the inspected scripts."}
        ],

        [
            "Avoid eval and dynamic code construction.",
            "Use structured data parsing instead of code evaluation.",
            "Validate data types and expected values.",
            "Keep application data separate from executable code."
        ],

        "Record the evaluation method, argument source, and whether untrusted data can influence the operation."
    ),


    "CSS-01": _guide(
        "CAT-08", "CSS-Based XSS Context",
        "CSS-01", "Inline Style Attribute",

        "Understand how user-controlled information is inserted into HTML style attributes and how the application handles CSS values.",

        [
            "Locate elements containing style attributes.",
            "Inspect the CSS declarations inside each relevant attribute.",
            "Check whether user-controlled data appears in a CSS property or value.",
            "Review whether values are restricted to expected CSS formats.",
            "Record the property and value being inspected."
        ],

        [
            {"observation": "Input appears in a style attribute.", "interpretation": "Review CSS value validation and attribute encoding."},
            {"observation": "Only expected CSS values are accepted.", "interpretation": "Review whether the validation covers all supported properties."},
            {"observation": "Style attribute contains unexpected content.", "interpretation": "Review how the application constructs the style value."}
        ],

        [
            "Avoid placing untrusted strings directly into style attributes.",
            "Use predefined CSS classes where possible.",
            "Validate CSS values against expected formats."
        ],

        "Record the style attribute, CSS property, input location, and validation observed."
    ),

    "CSS-02": _guide(
        "CAT-08", "CSS-Based XSS Context",
        "CSS-02", "Style Element Context",

        "Understand how the application handles user-controlled content inside style elements.",

        [
            "Locate style elements in the returned HTML.",
            "Inspect the CSS rules contained inside the style element.",
            "Check whether user-controlled data appears in selectors, properties, or values.",
            "Review whether the application dynamically generates CSS text.",
            "Record the relevant CSS rule and its data source."
        ],

        [
            {"observation": "Input appears in a CSS rule.", "interpretation": "Review how the application validates and constructs CSS content."},
            {"observation": "CSS is fixed and application-controlled.", "interpretation": "Review whether dynamic values are included elsewhere."},
            {"observation": "Style content is generated from input.", "interpretation": "Review CSS parsing and context-specific validation."}
        ],

        [
            "Avoid generating CSS source from untrusted strings.",
            "Use predefined classes and validated style values.",
            "Keep application data separate from CSS syntax."
        ],

        "Record the style element, CSS rule, and whether user-controlled information influences the stylesheet."
    ),

    "CSS-03": _guide(
        "CAT-08", "CSS-Based XSS Context",
        "CSS-03", "CSS URL Handling",

        "Understand how URLs inside CSS properties are handled and whether user-controlled values influence resource references.",

        [
            "Inspect inline and embedded CSS for URL-related values.",
            "Identify CSS properties that reference resources.",
            "Review the URL value and its destination.",
            "Check whether the application validates resource schemes and locations.",
            "Do not load unexpected external resources during inspection."
        ],

        [
            {"observation": "CSS contains a resource URL.", "interpretation": "Review the destination and URL validation."},
            {"observation": "URL is controlled by application configuration.", "interpretation": "Review whether configuration values are trusted and restricted."},
            {"observation": "User input influences the CSS URL.", "interpretation": "Review CSS value validation and resource restrictions."}
        ],

        [
            "Restrict CSS resource URLs to trusted sources.",
            "Validate URL schemes and destinations.",
            "Avoid constructing CSS URL values from untrusted input."
        ],

        "Record the CSS property, resource URL, and validation controls observed."
    ),

    "CSS-04": _guide(
        "CAT-08", "CSS-Based XSS Context",
        "CSS-04", "CSS Parsing Context",

        "Understand how the application processes CSS input and whether user-controlled values affect CSS parsing or stylesheet structure.",

        [
            "Locate the relevant stylesheet or style attribute.",
            "Identify the CSS declaration or rule containing application data.",
            "Review how special characters and delimiters are handled.",
            "Check whether the application validates values according to the expected CSS property.",
            "Record any unexpected changes to the CSS structure."
        ],

        [
            {"observation": "CSS structure remains consistent.", "interpretation": "The inspected output appears to preserve the CSS structure."},
            {"observation": "Input changes a CSS declaration.", "interpretation": "Review CSS value validation and construction."},
            {"observation": "CSS parsing differs from expected output.", "interpretation": "Investigate how the application handles untrusted CSS data."}
        ],

        [
            "Use predefined CSS classes when possible.",
            "Validate values against property-specific rules.",
            "Avoid concatenating untrusted input into CSS source."
        ],

        "Record the CSS rule, property, input location, and any changes to the stylesheet structure."
    ),


    "HTML-01": _guide(
        "CAT-09", "HTML Markup and Parsing Context",
        "HTML-01", "HTML Body Context",

        "Understand how the application reflects user-controlled input as content inside the HTML body.",

        [
            "Locate the body content in the returned HTML.",
            "Search for the harmless marker.",
            "Identify whether it appears as ordinary text or as part of an HTML element.",
            "Review how special HTML characters are represented.",
            "Record whether the surrounding document structure remains consistent."
        ],

        [
            {"observation": "Marker appears as ordinary text.", "interpretation": "Review HTML body output encoding."},
            {"observation": "Marker appears inside an HTML element.", "interpretation": "Review how the application constructs the element and its content."},
            {"observation": "Special characters are encoded.", "interpretation": "Review whether the encoding is appropriate for HTML text context."}
        ],

        [
            "Apply HTML text-context output encoding.",
            "Use textContent for displaying plain text.",
            "Avoid inserting untrusted values as raw HTML."
        ],

        "Record whether the marker appears in the body, its surrounding element, and the encoding observed."
    ),

    "HTML-02": _guide(
        "CAT-09", "HTML Markup and Parsing Context",
        "HTML-02", "HTML Comment Context",

        "Understand how user-controlled information is handled when reflected inside HTML comments.",

        [
            "Inspect the returned HTML for comment sections.",
            "Search for the harmless marker within the comment content.",
            "Review the surrounding comment delimiters.",
            "Check whether user-controlled input is inserted into comments.",
            "Record whether the comment structure remains consistent."
        ],

        [
            {"observation": "Input appears inside an HTML comment.", "interpretation": "Review how comment content is generated from untrusted data."},
            {"observation": "Comment structure changes unexpectedly.", "interpretation": "Investigate how the application handles comment delimiters."},
            {"observation": "No comment reflection is found.", "interpretation": "No relevant comment context was observed."}
        ],

        [
            "Avoid placing untrusted data in HTML comments.",
            "Use appropriate output encoding.",
            "Keep application metadata separate from user-controlled content."
        ],

        "Record the comment location, reflected content, and whether the comment structure remains intact."
    ),

    "HTML-03": _guide(
        "CAT-09", "HTML Markup and Parsing Context",
        "HTML-03", "Nested HTML Elements",

        "Understand how the application handles nested HTML elements when user-controlled information is inserted into markup.",

        [
            "Inspect the returned HTML around the reflected marker.",
            "Identify the parent and child elements.",
            "Review whether the application creates nested markup from user input.",
            "Check whether element boundaries and nesting remain consistent.",
            "Record any unexpected structural changes."
        ],

        [
            {"observation": "Nested structure is consistent.", "interpretation": "The inspected markup appears to preserve its element hierarchy."},
            {"observation": "Unexpected child elements appear.", "interpretation": "Review how the application inserts user-controlled markup."},
            {"observation": "Input is displayed as text.", "interpretation": "Review the text encoding and insertion method."}
        ],

        [
            "Avoid constructing nested HTML from untrusted strings.",
            "Use safe DOM creation methods.",
            "Use a trusted sanitizer when user-supplied HTML is required."
        ],

        "Record the parent and child elements, marker location, and any unexpected changes to the HTML hierarchy."
    ),

    "HTML-04": _guide(
        "CAT-09", "HTML Markup and Parsing Context",
        "HTML-04", "Malformed HTML Context",

        "Understand how the application handles malformed or unexpected HTML input and whether the resulting document structure differs from the intended output.",

        [
            "Inspect the returned HTML around the relevant input.",
            "Review whether the generated markup contains incomplete or inconsistent elements.",
            "Compare the browser's rendered Elements structure with the returned page source where available.",
            "Check whether the browser has adjusted the document structure during parsing.",
            "Record any differences without attempting to disrupt the application."
        ],

        [
            {"observation": "Returned markup is structurally consistent.", "interpretation": "No obvious malformed structure was observed in the inspected area."},
            {"observation": "Browser DOM differs from returned source.", "interpretation": "The browser may have normalised the markup during parsing; investigate the cause."},
            {"observation": "Unexpected elements or nesting appear.", "interpretation": "Review how the application handles user-controlled markup."}
        ],

        [
            "Validate and sanitize user-supplied HTML where HTML input is required.",
            "Prefer plain-text handling for user-generated content.",
            "Use trusted HTML parsing and sanitization libraries."
        ],

        "Record the returned markup, browser DOM structure, and any differences observed during parsing."
    ),

    "HTML-05": _guide(
        "CAT-09", "HTML Markup and Parsing Context",
        "HTML-05", "HTML Entity Handling",

        "Understand how the application encodes, decodes, and displays HTML entities in user-controlled input.",

        [
            "Search the returned HTML for the harmless marker.",
            "Inspect how special characters are represented.",
            "Look for HTML entities such as &lt;, &gt;, &quot;, &#x27;, and &amp;.",
            "Compare the returned source with the browser's displayed text.",
            "Record whether the application performs unexpected or repeated decoding."
        ],

        [
            {"observation": "Special characters appear as HTML entities.", "interpretation": "HTML entity encoding may be applied; review the final output context."},
            {"observation": "Entities are decoded before display.", "interpretation": "Review where decoding occurs and whether the final context is safe."},
            {"observation": "Repeated decoding is observed.", "interpretation": "Review the application's encoding and decoding sequence."},
            {"observation": "Characters are displayed as plain text.", "interpretation": "Review whether the browser is receiving safely encoded text."}
        ],

        [
            "Apply output encoding at the final output context.",
            "Avoid unnecessary repeated encoding or decoding.",
            "Use trusted HTML sanitization when HTML content is required.",
            "Do not assume entity encoding is suitable for JavaScript, URL, or CSS contexts."
        ],

        "Record the original representation, encoded representation, displayed result, and any decoding behaviour observed."
    )
}


def get_manual_guide(variant_id):
    """
    Return the manual guide for a variant.

    Example:
        get_manual_guide("ST-01")
    """

    if not isinstance(variant_id, str):
        return None

    return MANUAL_GUIDE_CATALOG.get(variant_id.strip().upper())


def get_all_manual_guides():
    """
    Return the complete manual guide catalogue.
    """

    return MANUAL_GUIDE_CATALOG


def get_manual_guide_ids():
    """
    Return all variant IDs with manual guides.
    """

    return list(MANUAL_GUIDE_CATALOG.keys())


def has_manual_guide(variant_id):
    """
    Check whether a manual guide exists.
    """

    if not isinstance(variant_id, str):
        return False

    return variant_id.strip().upper() in MANUAL_GUIDE_CATALOG


def get_manual_guides_by_category(category_id):
    """
    Return all manual guides belonging to one category.
    """

    if not isinstance(category_id, str):
        return {}

    category_id = category_id.strip().upper()

    return {
        variant_id: guide
        for variant_id, guide in MANUAL_GUIDE_CATALOG.items()
        if guide["category_id"] == category_id
    }


def get_manual_guide_summary():
    """
    Return summary information about the manual guide catalogue.
    """

    category_ids = sorted({
        guide["category_id"]
        for guide in MANUAL_GUIDE_CATALOG.values()
    })

    return {
        "total_guides": len(MANUAL_GUIDE_CATALOG),
        "total_categories": len(category_ids),
        "category_ids": category_ids,
        "variant_ids": get_manual_guide_ids()
    }


def validate_manual_guide_catalogue(expected_count=45):
    """
    Check catalogue completeness and required guide sections.
    """

    errors = []

    required_fields = [
        "category_id",
        "category_name",
        "variant_id",
        "variant_name",
        "objective",
        "testing_preparation",
        "procedure",
        "observation_interpretation",
        "security_recommendations",
        "expected_output",
        "limitations"
    ]

    for variant_id, guide in MANUAL_GUIDE_CATALOG.items():

        if guide.get("variant_id") != variant_id:
            errors.append(
                f"Variant ID mismatch: {variant_id}"
            )

        for field in required_fields:
            if not guide.get(field):
                errors.append(
                    f"{variant_id} is missing required field: {field}"
                )

        if not guide.get("procedure"):
            errors.append(
                f"{variant_id} has no manual procedure."
            )

    if len(MANUAL_GUIDE_CATALOG) != expected_count:
        errors.append(
            f"Expected {expected_count} guides, "
            f"found {len(MANUAL_GUIDE_CATALOG)}."
        )

    return {
        "valid": not errors,
        "total_guides": len(MANUAL_GUIDE_CATALOG),
        "errors": errors
    }
