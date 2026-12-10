"""
payloads.py - XSS-PG Payload Catalogue Manager

Manages the nine XSS-PG educational categories.

Responsibilities:
- Load all nine category modules.
- Display available categories.
- Retrieve variants by category.
- Retrieve information about a selected variant.
- Provide catalogue statistics.

Security:
- Contains no executable JavaScript payloads.
- Does not submit input to websites.
- Does not execute generated code.
- Educational references are separated from safe assessment.
"""

from .payload import (
    script_element,
    html_event_handlers,
    svg_based,
    html_attribute,
    url_based,
    javascript_context,
    dom_based,
    css_context,
    html_markup,
)

CATEGORY_CATALOG = {
    "CAT-01": script_element,
    "CAT-02": html_event_handlers,
    "CAT-03": svg_based,
    "CAT-04": html_attribute,
    "CAT-05": url_based,
    "CAT-06": javascript_context,
    "CAT-07": dom_based,
    "CAT-08": css_context,
    "CAT-09": html_markup,
}

def _get_module_category_info(category_id, module):
    """
    Retrieve category information and normalize its format.

    Supports:
    - get_category_information()
    - get_category_info()
    - CATEGORY_INFO dictionary
    """

    info = {}

    if hasattr(module, "get_category_information"):
        result = module.get_category_information()

        if isinstance(result, dict):
            info = result

    elif hasattr(module, "get_category_info"):
        result = module.get_category_info()

        if isinstance(result, dict):
            info = result

    elif hasattr(module, "CATEGORY_INFO"):
        result = module.CATEGORY_INFO

        if isinstance(result, dict):
            info = result

    # Use the module name if no category name is provided
    module_name = module.__name__.split(".")[-1]

    category_name = (
        info.get("category_name")
        or info.get("category")
        or info.get("name")
        or module_name.replace("_", " ").title()
    )

    # Retrieve variants to calculate the actual count
    variants = module.get_variants()

    return {
        "category_id": info.get("category_id", category_id),
        "category_name": category_name,
        "name": category_name,
        "technique": info.get("technique", "N/A"),
        "context": info.get("context", ""),
        "description": info.get("description", ""),
        "variant_count": info.get(
            "variant_count",
            len(variants)
        ),
    }


def get_categories():
    """
    Return information about all nine categories.
    """

    categories = []

    for category_id, module in CATEGORY_CATALOG.items():

        category_info = _get_module_category_info(
            category_id,
            module
        )

        categories.append(category_info)

    return categories


def get_category(category_id):
    """
    Return information about one category.
    """

    module = CATEGORY_CATALOG.get(category_id)

    if module is None:
        raise ValueError(f"Unknown category: {category_id}")

    return _get_module_category_info(category_id, module)


def list_categories():
    """
    Display all available XSS-PG categories.
    """

    print("\n========== XSS-PG CATEGORY CATALOGUE ==========")

    for category in get_categories():

        print(
            f"[{category['category_id']}] "
            f"{category['category_name']} "
            f"({category['variant_count']} variants)"
        )

    print("================================================")


def get_variants(category_id):
    """
    Return all variants belonging to a category.
    """

    module = CATEGORY_CATALOG.get(category_id)

    if module is None:
        raise ValueError(f"Unknown category: {category_id}")

    return module.get_variants()


def list_variants(category_id):
    """
    Display all variants belonging to a category.
    """

    variants = get_variants(category_id)

    print(f"\n========== {category_id} VARIANTS ==========")

    for variant in variants:

        print(
            f"[{variant.get('variant_id', 'N/A')}] "
            f"{variant.get('name', 'Unnamed Variant')}"
        )

    print("============================================")


def get_variant(category_id, variant_id):
    """
    Return one variant from a selected category.
    """

    module = CATEGORY_CATALOG.get(category_id)

    if module is None:
        raise ValueError(f"Unknown category: {category_id}")

    variant = module.get_variant(variant_id)

    if variant is None:
        raise ValueError(
            f"Variant '{variant_id}' was not found "
            f"in category '{category_id}'."
        )

    return variant


def get_payload_metadata(category_id, variant_id):
    """
    Return descriptive metadata for a selected variant.

    Educational information only.
    No executable payload is generated or submitted.
    """

    return get_variant(category_id, variant_id)


def get_generator_information():
    """
    Return general information about the XSS-PG catalogue.
    """

    categories = get_categories()

    total_variants = sum(
        category["variant_count"]
        for category in categories
    )

    return {
        "name": "XSS-PG Payload Generator",
        "total_categories": len(categories),
        "total_variants": total_variants,
        "generation_only": True,
        "automatic_submission": False,
        "executable_payloads_stored": False,
        "category_ids": list(CATEGORY_CATALOG.keys()),
    }
