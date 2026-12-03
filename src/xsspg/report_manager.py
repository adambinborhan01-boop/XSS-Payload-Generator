"""
report_manager.py - XSS-PG Security Report Generator

Generates a structured security report from locally saved
assessment history.

Features:
- Target-specific assessment history.
- Latest session and historical session separation.
- Execution status statistics.
- Marker observation statistics.
- Category-level summaries.
- Legacy record compatibility.
- Safe interpretation of marker observations.

Marker reflection alone does not prove an XSS vulnerability.
"""

import json
import re

from datetime import datetime, timezone
from pathlib import Path
from collections import Counter

PACKAGE_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = PACKAGE_DIR / "output"
HISTORY_FILE = OUTPUT_DIR / "xss_pg_results.jsonl"
REPORT_DIR = OUTPUT_DIR / "reports"

SESSION_GAP_MINUTES = 10

CATEGORY_NAMES = {
    "CAT-01": "Script Element",
    "CAT-02": "HTML Event Handlers",
    "CAT-03": "SVG-Based XSS",
    "CAT-04": "HTML Attribute Context",
    "CAT-05": "URL-Based XSS",
    "CAT-06": "JavaScript Context XSS",
    "CAT-07": "DOM-Based XSS",
    "CAT-08": "CSS-Based XSS Context",
    "CAT-09": "HTML Markup and Parsing Context",
}

VARIANT_PREFIXES = (
    "ST",
    "EH",
    "SVG",
    "AT",
    "URL",
    "JS",
    "DOM",
    "CSS",
    "HTML",
)


def load_assessment_history():
    """
    Load valid assessment records.

    Accepts new records and legacy dictionary records
    without a record_type field.
    """

    if not HISTORY_FILE.exists():
        return []

    records = []

    try:
        with HISTORY_FILE.open(
            "r",
            encoding="utf-8",
        ) as file:

            for line_number, line in enumerate(file, start=1):

                if not line.strip():
                    continue

                try:
                    record = json.loads(line)

                    if not isinstance(record, dict):
                        continue

                    record_type = record.get("record_type")

                    if record_type not in (
                        None,
                        "assessment_history",
                    ):
                        continue

                    records.append(record)

                except json.JSONDecodeError:
                    print(
                        f"[!] Skipping invalid history record "
                        f"on line {line_number}."
                    )

    except OSError as error:
        raise RuntimeError(
            f"Unable to read assessment history: {error}"
        ) from error

    return records


def normalize_record_target(record):
    """
    Return a comparable target value.

    Supports older records where target was accidentally
    stored as a dictionary.
    """

    target = record.get("target")

    if isinstance(target, dict):
        target = (
            target.get("url")
            or target.get("target")
            or target.get("name")
        )

    if target is None:
        return None

    return str(target).strip()


def filter_target_results(records, target):
    """Return records belonging to the selected target."""

    selected_target = str(target).strip()

    return [
        record
        for record in records
        if normalize_record_target(record) == selected_target
    ]


def extract_test_metadata(record):
    """
    Retrieve category and variant information.

    First uses stored metadata.
    If unavailable, attempts to extract IDs from test_case.

    Example:
        [CAT-06][JS-02] Double-Quoted String
    """

    test_case = str(record.get("test_case") or "")

    category_match = re.search(
        r"\b(CAT-\d{2})\b",
        test_case,
        re.IGNORECASE,
    )

    variant_pattern = (
        r"\b("
        + "|".join(VARIANT_PREFIXES)
        + r")-\d{2}\b"
    )

    variant_match = re.search(
        variant_pattern,
        test_case,
        re.IGNORECASE,
    )

    category_id = (
        record.get("category_id")
        or (
            category_match.group(1).upper()
            if category_match else None
        )
    )

    variant_id = (
        record.get("variant_id")
        or (
            variant_match.group(0).upper()
            if variant_match else None
        )
    )

    category_name = (
        record.get("category_name")
        or CATEGORY_NAMES.get(category_id)
        or "Unknown Category"
    )

    variant_name = (
        record.get("variant_name")
        or test_case
        or "Unknown Variant"
    )

    return {
        "category_id": category_id,
        "category_name": category_name,
        "variant_id": variant_id,
        "variant_name": variant_name,
    }


def parse_timestamp(record):
    """Convert a record timestamp into a datetime object."""

    timestamp = record.get("timestamp")

    if not timestamp or not isinstance(timestamp, str):
        return None

    try:
        parsed = datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed

    except (ValueError, TypeError, AttributeError):
        return None


def sort_records(records):
    """Sort records chronologically, with invalid timestamps last."""

    return sorted(
        records,
        key=lambda record: (
            parse_timestamp(record) is None,
            parse_timestamp(record)
            or datetime.min.replace(tzinfo=timezone.utc),
        ),
    )


def group_assessment_sessions(records):
    """
    Group records into sessions.

    New records with matching session_id are grouped together.
    Older records without session_id use the time-gap method.

    A gap greater than SESSION_GAP_MINUTES starts a new session.

    Records without valid timestamps are returned separately.
    """

    valid_records = []
    invalid_records = []

    for record in records:
        if parse_timestamp(record) is None:
            invalid_records.append(record)
        else:
            valid_records.append(record)

    ordered_records = sort_records(valid_records)

    sessions = []
    current_session = []
    previous_timestamp = None
    previous_session_id = None

    for record in ordered_records:

        current_timestamp = parse_timestamp(record)
        current_session_id = record.get("session_id")

        should_start_new_session = False

        if current_session:

            # When both records have session IDs, use those IDs
            if current_session_id and previous_session_id:
                if current_session_id != previous_session_id:
                    should_start_new_session = True

            # Otherwise, fall back to the time-gap heuristic
            else:
                gap = (
                    current_timestamp - previous_timestamp
                ).total_seconds() / 60

                if gap > SESSION_GAP_MINUTES:
                    should_start_new_session = True

        if should_start_new_session:
            sessions.append(current_session)
            current_session = []

        current_session.append(record)

        previous_timestamp = current_timestamp
        previous_session_id = current_session_id

    if current_session:
        sessions.append(current_session)

    # Invalid timestamps are kept separately.
    # They are not considered the latest valid session.
    for record in invalid_records:
        sessions.append([record])

    return sessions


def classify_observation(record):
    """
    Classify the observation outcome separately from
    the assessment execution status.

    The classification is based on explicitly recorded
    observation_status or recognizable details text.

    This does not independently verify browser behavior.
    """

    explicit_status = record.get("observation_status")

    if explicit_status:
        normalized = str(explicit_status).strip().lower()

        if normalized in {
            "marker observed",
            "observed",
            "marker reflected",
        }:
            return "Marker Observed"

        if normalized in {
            "marker not observed",
            "not observed",
            "not reflected",
        }:
            return "Marker Not Observed"

        if normalized in {
            "inconclusive",
            "manual review required",
            "unknown",
        }:
            return "Inconclusive"

    details = str(record.get("details") or "").lower()

    # Check negative outcomes before positive phrases
    if (
        "marker not observed" in details
        or "not observed" in details
        or "marker was not found" in details
        or "not reflected" in details
    ):
        return "Marker Not Observed"

    if (
        "marker observed" in details
        or "marker reflected" in details
        or "marker appeared" in details
    ):
        return "Marker Observed"

    if (
        "manual review required" in details
        or "inconclusive" in details
        or "no valid observation" in details
        or "could not determine" in details
    ):
        return "Inconclusive"

    status = str(record.get("status") or "").strip().lower()

    if status in {
        "failed",
        "cancelled",
        "error",
    }:
        return "Assessment Not Completed"

    return "Not Recorded"


def build_result_summary(records):
    """Calculate execution and observation statistics."""

    statuses = Counter(
        str(record.get("status") or "Unknown").strip().title()
        for record in records
    )

    modes = Counter(
        str(
            record.get("assessment_mode")
            or "Not recorded"
        ).strip()
        for record in records
    )

    observations = Counter(
        classify_observation(record)
        for record in records
    )

    return {
        "total": len(records),

        "completed": statuses.get("Completed", 0),
        "failed": statuses.get("Failed", 0),
        "cancelled": statuses.get("Cancelled", 0),

        "other": sum(
            count
            for status, count in statuses.items()
            if status not in {
                "Completed",
                "Failed",
                "Cancelled",
            }
        ),

        "input_observation": modes.get("Input Observation", 0),
        "reflection_analysis": modes.get("Reflection Analysis", 0),
        "not_recorded": modes.get("Not recorded", 0),

        "observations": observations,
        "modes": modes,
        "statuses": statuses,
    }


def add_summary_section(lines, records):
    """Append overall statistics to the report."""

    summary = build_result_summary(records)

    lines.extend([
        "2. OVERALL ASSESSMENT SUMMARY",
        "-" * 65,
        f"Total results       : {summary['total']}",
        f"Completed           : {summary['completed']}",
        f"Failed              : {summary['failed']}",
        f"Cancelled           : {summary['cancelled']}",
        f"Other statuses      : {summary['other']}",
        "",
        "Results by assessment mode:",
        f"- Input Observation   : {summary['input_observation']}",
        f"- Reflection Analysis : {summary['reflection_analysis']}",
        f"- Not recorded        : {summary['not_recorded']}",
        "",
        "Results by marker observation:",
    ])

    for label in (
        "Marker Observed",
        "Marker Not Observed",
        "Inconclusive",
        "Assessment Not Completed",
        "Not Recorded",
    ):
        lines.append(
            f"- {label:<29}: "
            f"{summary['observations'].get(label, 0)}"
        )

    lines.append("")

    return summary


def build_category_summary(records):
    """Calculate record totals for each category."""

    category_records = {}

    for record in records:

        metadata = extract_test_metadata(record)
        category_id = metadata["category_id"]

        if not category_id:
            continue

        if category_id not in category_records:
            category_records[category_id] = {
                "category_name": metadata["category_name"],
                "total": 0,
                "completed": 0,
                "failed": 0,
                "observed": 0,
                "not_observed": 0,
                "inconclusive": 0,
            }

        summary = category_records[category_id]
        summary["total"] += 1

        status = str(
            record.get("status") or ""
        ).strip().lower()

        if status == "completed":
            summary["completed"] += 1

        elif status == "failed":
            summary["failed"] += 1

        observation = classify_observation(record)

        if observation == "Marker Observed":
            summary["observed"] += 1

        elif observation == "Marker Not Observed":
            summary["not_observed"] += 1

        elif observation == "Inconclusive":
            summary["inconclusive"] += 1

    return category_records


def add_category_summary(lines, records, section_title):
    """Append category-level statistics."""

    category_summary = build_category_summary(records)

    lines.extend([
        section_title,
        "-" * 65,
    ])

    if not category_summary:
        lines.extend([
            "No category information was available in these records.",
            "",
        ])
        return

    for category_id in sorted(category_summary):

        item = category_summary[category_id]

        lines.extend([
            f"{category_id} - {item['category_name']}",
            f"  Total records       : {item['total']}",
            f"  Completed           : {item['completed']}",
            f"  Failed              : {item['failed']}",
            f"  Marker observed     : {item['observed']}",
            f"  Marker not observed : {item['not_observed']}",
            f"  Inconclusive        : {item['inconclusive']}",
            "",
        ])


def add_result_section(lines, records, section_title):
    """Append individual assessment records."""

    lines.extend([
        section_title,
        "-" * 65,
        f"Total results: {len(records)}",
        "",
    ])

    for index, record in enumerate(records, start=1):

        metadata = extract_test_metadata(record)

        target = normalize_record_target(record) or "Not recorded"

        lines.extend([
            f"Result {index}",
            "-" * 40,
            f"Target          : {target}",
            f"Category        : {metadata['category_id'] or 'Not recorded'}",
            f"Category Name   : {metadata['category_name']}",
            f"Variant         : {metadata['variant_id'] or 'Not recorded'}",
            f"Variant Name    : {metadata['variant_name']}",
            f"Test case       : {record.get('test_case', 'Unknown')}",
            f"Assessment mode : {record.get('assessment_mode') or 'Not recorded'}",
            f"Execution status: {record.get('status', 'Unknown')}",
            f"Observation     : {classify_observation(record)}",
            f"Timestamp       : {record.get('timestamp', 'Unknown')}",
            f"Details         : {record.get('details', 'No details recorded')}",
            "",
        ])


def build_report(target, records):
    """Build the complete security report."""

    generated_at = datetime.now(timezone.utc).astimezone()

    # Separate records with valid and invalid timestamps.
    valid_records = [
        record
        for record in records
        if parse_timestamp(record) is not None
    ]

    invalid_timestamp_records = [
        record
        for record in records
        if parse_timestamp(record) is None
    ]

    ordered_records = sort_records(valid_records)

    # Group only valid timestamp records into sessions
    sessions = group_assessment_sessions(ordered_records)

    # Select the latest session using valid timestamps
    latest_session = sessions[-1] if sessions else []

    # Invalid timestamp records remain historical
    historical_records = [
        record
        for session in sessions[:-1]
        for record in session
    ]

    historical_records.extend(invalid_timestamp_records)

    # Retrieve configuration from the latest session
    latest_config_record = next(
        (
            record
            for record in reversed(latest_session)
            if record.get("testing_page")
            or record.get("input_selector")
        ),
        {},
    )

    testing_page = (
        latest_config_record.get("testing_page")
        or "Not recorded"
    )

    input_selector = (
        latest_config_record.get("input_selector")
        or "Not recorded"
    )

    latest_summary = build_result_summary(latest_session)

    overall_summary = build_result_summary(ordered_records)

    lines = [
        "=" * 65,
        "XSS-PG SECURITY ASSESSMENT REPORT",
        "=" * 65,
        "",
        "1. ASSESSMENT INFORMATION",
        "-" * 65,
        f"Target              : {target}",
        f"Report generated    : {generated_at.isoformat()}",
        "Assessment type     : XSS input observation and reflection analysis",
        "Assessment scope    : Configured local application",
        f"Testing page        : {testing_page}",
        f"Input selector      : {input_selector}",
        "Testing approach    : Harmless marker observation",
        "Data extraction     : Not performed",
        "Destructive testing : Not performed",
        "",
    ]

    # Overall summary
    add_summary_section(lines, ordered_records)

    # Category summary across all valid timestamp records
    add_category_summary(
        lines,
        ordered_records,
        "3. OVERALL RESULTS BY CATEGORY",
    )

    # Latest session information
    lines.extend([
        "4. LATEST ASSESSMENT SESSION",
        "-" * 65,
        (
            f"Session grouping    : Records separated by more than "
            f"{SESSION_GAP_MINUTES} minutes are treated as separate sessions "
            f"when no matching session ID is available."
        ),
        f"Latest session size : {len(latest_session)}",
        "",
        "Latest session execution summary:",
        f"Total test cases    : {latest_summary['total']}",
        f"Completed           : {latest_summary['completed']}",
        f"Failed              : {latest_summary['failed']}",
        f"Cancelled           : {latest_summary['cancelled']}",
        f"Other statuses      : {latest_summary['other']}",
        "",
        "Latest session observation summary:",
    ])

    for label in (
        "Marker Observed",
        "Marker Not Observed",
        "Inconclusive",
        "Assessment Not Completed",
        "Not Recorded",
    ):
        lines.append(
            f"- {label:<29}: "
            f"{latest_summary['observations'].get(label, 0)}"
        )

    lines.append("")

    if latest_session:

        first_timestamp = parse_timestamp(latest_session[0])
        last_timestamp = parse_timestamp(latest_session[-1])

        lines.append(
            f"Session started     : {first_timestamp.isoformat()}"
        )

        lines.append(
            f"Session ended       : {last_timestamp.isoformat()}"
        )

        session_ids = {
            record.get("session_id")
            for record in latest_session
            if record.get("session_id")
        }

        if session_ids:
            lines.append(
                f"Session ID          : {', '.join(sorted(session_ids))}"
            )

        lines.append("")

        add_category_summary(
            lines,
            latest_session,
            "LATEST SESSION RESULTS BY CATEGORY",
        )

        add_result_section(
            lines,
            latest_session,
            "LATEST SESSION INDIVIDUAL RESULTS",
        )

    else:
        lines.extend([
            "No latest assessment session with valid timestamps available.",
            "",
        ])

    # Historical results
    lines.extend([
        "5. HISTORICAL ASSESSMENT RESULTS",
        "-" * 65,
        f"Historical records: {len(historical_records)}",
        "",
    ])

    if historical_records:
        add_result_section(
            lines,
            historical_records,
            "PREVIOUS ASSESSMENT ATTEMPTS",
        )

    else:
        lines.extend([
            "No previous assessment records.",
            "",
        ])

    # Records with invalid timestamps
    if invalid_timestamp_records:
        lines.extend([
            "NOTE: Some historical records have missing or invalid timestamps.",
            (
                f"These records were kept as historical records: "
                f"{len(invalid_timestamp_records)}"
            ),
            "",
        ])

    # Interpretation
    lines.extend([
        "6. SECURITY INTERPRETATION",
        "-" * 65,
        (
            "Input Observation records the placement of a harmless marker "
            "in the configured input field without form submission."
        ),
        (
            "Reflection Analysis records the operator's reported observation "
            "of whether the harmless marker appeared in the application."
        ),
        "",
        (
            "A completed assessment only means the assessment process "
            "completed. It does not mean an XSS vulnerability was found."
        ),
        (
            "A marker observation is not independent proof of reflection "
            "unless the returned application content has been verified."
        ),
        (
            "Marker reflection alone does not confirm an XSS vulnerability."
        ),
        (
            "This assessment does not confirm JavaScript execution, "
            "exploitability or the effectiveness of browser security controls."
        ),
        "",
    ])

    # Limitations.
    lines.extend([
        "7. LIMITATIONS",
        "-" * 65,
        "- Only the configured local target and input field were assessed.",
        "- Testing used harmless text markers.",
        "- No executable JavaScript payloads were submitted.",
        "- No data extraction or destructive testing was performed.",
        "- Results depend on the configured test case and selectors.",
        "- Older records may not contain category or variant metadata.",
        "- Older records may not contain assessment mode information.",
        "- Older sessions are grouped using a timestamp-gap heuristic.",
        "- Marker observation may depend on operator input.",
        "",
    ])

    # Recommendations
    lines.extend([
        "8. RECOMMENDATIONS",
        "-" * 65,
        "- Review how user-controlled input is handled by the application.",
        "- Apply context-appropriate output encoding.",
        "- Validate input on the server where appropriate.",
        "- Store session IDs to improve future session grouping.",
        "- Record category and variant metadata for every new assessment.",
        "- Record observation outcomes separately from execution status.",
        "- Conduct further authorized security testing when required.",
        "",
        "=" * 65,
        "END OF REPORT",
        "=" * 65,
    ])

    return "\n".join(lines)


def generate_security_report(target):
    """
    Generate and save a report for the configured target.

    Returns:
        Path to the generated report.
    """

    if not target:
        raise ValueError("No target was provided.")

    # Load all supported assessment history
    records = load_assessment_history()

    # Filter records for the selected target
    target_records = filter_target_results(records, target)

    if not target_records:
        raise ValueError(
            "No saved assessment results were found for this target."
        )

    # Build report content
    report_content = build_report(target, target_records)

    # Create report directory
    try:
        REPORT_DIR.mkdir(
            parents=True,
            exist_ok=True,
        )

    except OSError as error:
        raise RuntimeError(
            f"Unable to create report directory: {error}"
        ) from error

    # Use microseconds to reduce filename collisions
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

    report_file = REPORT_DIR / (
        f"xss_pg_report_{timestamp}.txt"
    )

    # Save report
    try:
        report_file.write_text(
            report_content,
            encoding="utf-8",
        )

    except OSError as error:
        raise RuntimeError(
            f"Unable to save security report: {error}"
        ) from error

    return report_file
