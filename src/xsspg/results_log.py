
"""
results_log.py - XSS-PG Local Assessment Logger

Stores local assessment history in JSON Lines format.

The logger records non-sensitive assessment metadata only.
It does not store cookies, credentials, response bodies,
or raw submitted test values.
"""

import json
from pathlib import Path
from datetime import datetime, timezone


# --------------------------------------------------
# FILE CONFIGURATION
# --------------------------------------------------

# Store output beside the project rather than depending
# on the terminal's current working directory.

BASE_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = BASE_DIR / "output"
LOG_FILE = OUTPUT_DIR / "xss_pg_results.jsonl"


# --------------------------------------------------
# SAVE ASSESSMENT RESULT
# --------------------------------------------------

def save_result(
    target: str,
    test_case: str,
    status: str,
    details: str = "",
    security_level: str | None = None,
    assessment_mode: str | None = None,
    testing_page: str | None = None,
    input_selector: str | None = None,
) -> str | None:
    """
    Save one assessment record locally.

    Args:
        target: Authorized assessment target.
        test_case: Name of the test case used.
        status: Assessment execution status.
        details: Non-sensitive summary of the result.
        security_level: Optional security configuration.
        assessment_mode: Input Observation or Reflection Analysis.
        testing_page: Configured testing page path.
        input_selector: CSS selector of the configured input field.

    Returns:
        The log file path if successful, otherwise None.
    """

    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "target": str(target),
        "testing_page": testing_page,
        "input_selector": input_selector,
        "test_case": str(test_case),
        "assessment_mode": assessment_mode,
        "status": str(status),
        "details": str(details),
        "security_level": security_level,
        "record_type": "assessment_history",
        "storage": "local",
    }

    # Create output directory if it does not exist.
    try:
        OUTPUT_DIR.mkdir(
            parents=True,
            exist_ok=True,
        )

    except OSError as exc:
        print(f"[!] Could not create output directory: {exc}")
        print("[!] Assessment result was not saved.")
        return None

    # Append the new record as one JSON line.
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


# --------------------------------------------------
# LOAD ASSESSMENT HISTORY
# --------------------------------------------------

def load_results() -> list[dict]:
    """
    Load saved assessment history.

    Invalid or unreadable records are skipped so that
    one damaged line does not prevent history loading.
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

                    if isinstance(entry, dict):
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


# --------------------------------------------------
# DISPLAY ASSESSMENT HISTORY
# --------------------------------------------------

def display_results():
    """
    Display saved assessment records in the terminal.
    """

    results = load_results()

    print("\n" + "=" * 55)
    print(" XSS-PG ASSESSMENT HISTORY")
    print("=" * 55)

    if not results:
        print("[!] No assessment records found.")
        return

    for index, entry in enumerate(results, start=1):

        print(f"\nRecord #{index}")

        print(
            f"Timestamp : "
            f"{entry.get('timestamp', 'N/A')}"
        )

        target = entry.get("target", "N/A")

        # Handle older records where the target was
        # accidentally saved as a test-case dictionary.
        if isinstance(target, dict):
            target = target.get("name", "Legacy record")

        print(f"Target    : {target}")

        # Display testing configuration.
        print(
            f"Testing Page : "
            f"{entry.get('testing_page') or 'Not recorded'}"
        )

        print(
            f"Input Selector : "
            f"{entry.get('input_selector') or 'Not recorded'}"
        )

        print(
            f"Test      : "
            f"{entry.get('test_case', 'N/A')}"
        )

        assessment_mode = entry.get("assessment_mode")

        if assessment_mode:
            print(f"Mode      : {assessment_mode}")
        else:
            print("Mode      : Not recorded")

        print(
            f"Status    : "
            f"{entry.get('status', 'N/A')}"
        )

        print(
            f"Details   : "
            f"{entry.get('details', 'N/A')}"
        )

        security_level = entry.get("security_level")

        if security_level:
            print(
                f"Security Level : {security_level}"
            )

    print("\n" + "-" * 55)
    print(f"Total records : {len(results)}")
    print(f"Local file    : {LOG_FILE}")
    print("-" * 55)
