"""
results_log.py - XSS-PG Local Assessment Logger

Stores local assessment history in JSON Lines format.

The logger records non-sensitive assessment metadata only.
It does not store cookies, credentials, response bodies,
or raw submitted test values.

New records support category, variant, observation and
session metadata while remaining compatible with older calls.
"""

import json
import re
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = BASE_DIR / "output"
LOG_FILE = OUTPUT_DIR / "xss_pg_results.jsonl"

def extract_test_metadata(test_case):
    """
    Extract category and variant IDs from a test-case name.

    Example:
        [CAT-06][JS-02] Double-Quoted String

    Returns:
        Dictionary containing category_id and variant_id.
    """

    text = str(test_case or "")

    category_match = re.search(
        r"\b(CAT-\d{2})\b",
        text,
        re.IGNORECASE,
    )

    variant_match = re.search(
        r"\b((?:ST|EH|SVG|AT|URL|JS|DOM|CSS|HTML)-\d{2})\b",
        text,
        re.IGNORECASE,
    )

    return {
        "category_id": (
            category_match.group(1).upper()
            if category_match else None
        ),
        "variant_id": (
            variant_match.group(1).upper()
            if variant_match else None
        ),
    }

def save_result(
    target: str,
    test_case: str,
    status: str,
    details: str = "",
    security_level: str | None = None,
    assessment_mode: str | None = None,
    testing_page: str | None = None,
    input_selector: str | None = None,
    category_id: str | None = None,
    category_name: str | None = None,
    variant_id: str | None = None,
    variant_name: str | None = None,
    observation_status: str | None = None,
    session_id: str | None = None,
) -> str | None:
    """
    Save one assessment record locally.

    The original parameters are retained for compatibility.

    New optional metadata:
        category_id: Category identifier, e.g. CAT-06.
        category_name: Category name.
        variant_id: Variant identifier, e.g. JS-02.
        variant_name: Variant name.
        observation_status: Marker observation outcome.
        session_id: Identifier shared by records in one session.

    Returns:
        Log file path if successful, otherwise None.
    """

    extracted = extract_test_metadata(test_case)

    # Use explicitly provided IDs first
    # Otherwise, try extracting them from the test-case name
    category_id = category_id or extracted["category_id"]
    variant_id = variant_id or extracted["variant_id"]

    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "target": str(target),
        "testing_page": testing_page,
        "input_selector": input_selector,

        "test_case": str(test_case),

        "category_id": category_id,
        "category_name": category_name,
        "variant_id": variant_id,
        "variant_name": variant_name,

        "assessment_mode": assessment_mode,
        "status": str(status),
        "observation_status": observation_status,
        "details": str(details),

        "security_level": security_level,
        "session_id": session_id,

        "record_type": "assessment_history",
        "storage": "local",
    }

    # Create output directory
    try:
        OUTPUT_DIR.mkdir(
            parents=True,
            exist_ok=True,
        )

    except OSError as exc:
        print(f"[!] Could not create output directory: {exc}")
        print("[!] Assessment result was not saved.")
        return None

    # Append one JSON record
    try:
        with LOG_FILE.open(
            "a",
            encoding="utf-8",
        ) as file:

            file.write(
                json.dumps(
                    entry,
                    ensure_ascii=False,
                ) + "\n"
            )

        return str(LOG_FILE)

    except OSError as exc:
        print(f"[!] Could not save assessment record: {exc}")
        print("[!] Assessment result was not saved.")
        return None

def load_results() -> list[dict]:
    """
    Load saved assessment history.

    Supports:
    - New assessment_history records.
    - Older dictionary records without record_type.
    - Valid records even if another line is damaged.
    """

    if not LOG_FILE.exists():
        return []

    results = []

    try:
        with LOG_FILE.open(
            "r",
            encoding="utf-8",
        ) as file:

            for line_number, line in enumerate(file, start=1):

                if not line.strip():
                    continue

                try:
                    entry = json.loads(line)

                    if not isinstance(entry, dict):
                        continue

                    record_type = entry.get("record_type")

                    # Accept legacy records without record_type
                    if record_type not in (
                        None,
                        "assessment_history",
                    ):
                        continue

                    results.append(entry)

                except json.JSONDecodeError:
                    print(
                        f"[!] Skipping invalid log entry "
                        f"at line {line_number}."
                    )

    except OSError as exc:
        print(f"[!] Could not read assessment history: {exc}")
        return []

    return results


def display_results():
    """Display saved assessment records in the terminal."""

    results = load_results()

    print("\n" + "=" * 65)
    print(" XSS-PG ASSESSMENT HISTORY")
    print("=" * 65)

    if not results:
        print("[!] No assessment records found.")
        return

    for index, entry in enumerate(results, start=1):

        print(f"\nRecord #{index}")
        print("-" * 45)

        print(
            f"Timestamp         : "
            f"{entry.get('timestamp') or 'Not recorded'}"
        )

        target = entry.get("target", "Not recorded")

        # Handle legacy dictionary-valued targets.
        if isinstance(target, dict):
            target = (
                target.get("url")
                or target.get("target")
                or target.get("name")
                or "Legacy target"
            )

        print(f"Target            : {target}")

        print(
            f"Testing Page      : "
            f"{entry.get('testing_page') or 'Not recorded'}"
        )

        print(
            f"Input Selector    : "
            f"{entry.get('input_selector') or 'Not recorded'}"
        )

        print(
            f"Category          : "
            f"{entry.get('category_id') or 'Not recorded'}"
        )

        print(
            f"Variant           : "
            f"{entry.get('variant_id') or 'Not recorded'}"
        )

        print(
            f"Test Case         : "
            f"{entry.get('test_case') or 'Not recorded'}"
        )

        print(
            f"Assessment Mode   : "
            f"{entry.get('assessment_mode') or 'Not recorded'}"
        )

        print(
            f"Execution Status  : "
            f"{entry.get('status') or 'Not recorded'}"
        )

        print(
            f"Observation       : "
            f"{entry.get('observation_status') or 'Not recorded'}"
        )

        print(
            f"Details           : "
            f"{entry.get('details') or 'Not recorded'}"
        )

        if entry.get("session_id"):
            print(f"Session ID        : {entry['session_id']}")

        if entry.get("security_level"):
            print(
                f"Security Level    : "
                f"{entry['security_level']}"
            )

    print("\n" + "=" * 65)
    print(f"Total records : {len(results)}")
    print(f"Local file    : {LOG_FILE}")
    print("=" * 65)
