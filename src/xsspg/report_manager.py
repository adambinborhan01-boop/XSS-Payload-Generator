
"""
report_manager.py - XSS-PG Security Report Generator

Generates a structured security report from locally saved
assessment history.

The report separates the latest assessment session from
historical attempts.

Marker reflection alone does not prove an XSS vulnerability.
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from collections import Counter


# ==========================================
# PATH CONFIGURATION
# ==========================================

# Resolve paths relative to this module.
PACKAGE_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = PACKAGE_DIR / "output"
HISTORY_FILE = OUTPUT_DIR / "xss_pg_results.jsonl"
REPORT_DIR = OUTPUT_DIR / "reports"

# Records separated by more than this duration are treated
# as belonging to different assessment sessions.
SESSION_GAP_MINUTES = 10


# ==========================================
# HISTORY LOADING
# ==========================================

def load_assessment_history():
    """Load valid assessment records from the JSONL history file."""

    if not HISTORY_FILE.exists():
        return []

    records = []

    try:
        with HISTORY_FILE.open("r", encoding="utf-8") as file:

            for line_number, line in enumerate(file, start=1):

                if not line.strip():
                    continue

                try:
                    record = json.loads(line)

                    if (
                        isinstance(record, dict)
                        and record.get("record_type")
                        == "assessment_history"
                    ):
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


def filter_target_results(records, target):
    """Return records belonging to the selected target."""

    return [
        record
        for record in records
        if record.get("target") == target
    ]


# ==========================================
# TIMESTAMP HANDLING
# ==========================================

def parse_timestamp(record):
    """Convert a record timestamp into a datetime object."""

    timestamp = record.get("timestamp")

    if not timestamp:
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
    """Sort records chronologically."""

    return sorted(
        records,
        key=lambda record: (
            parse_timestamp(record) is None,
            parse_timestamp(record)
            or datetime.min.replace(tzinfo=timezone.utc),
        ),
    )


# ==========================================
# ASSESSMENT SESSION GROUPING
# ==========================================

def group_assessment_sessions(records):
    """
    Group records into sessions using a time-gap heuristic.

    A gap greater than SESSION_GAP_MINUTES starts a new session.

    Records without valid timestamps are kept in separate groups
    so they are not silently discarded.
    """

    ordered_records = sort_records(records)

    sessions = []
    current_session = []
    previous_timestamp = None

    for record in ordered_records:

        current_timestamp = parse_timestamp(record)

        if current_timestamp is None:

            if current_session:
                sessions.append(current_session)
                current_session = []

            sessions.append([record])
            previous_timestamp = None
            continue

        if previous_timestamp is not None:

            gap = (
                current_timestamp - previous_timestamp
            ).total_seconds() / 60

            if gap > SESSION_GAP_MINUTES:

                if current_session:
                    sessions.append(current_session)

                current_session = []

        current_session.append(record)
        previous_timestamp = current_timestamp

    if current_session:
        sessions.append(current_session)

    return sessions


# ==========================================
# RESULT SUMMARY
# ==========================================

def build_result_summary(records):
    """Calculate assessment result and mode statistics."""

    statuses = Counter(
        str(record.get("status", "Unknown")).strip().title()
        for record in records
    )

    modes = Counter(
        str(record.get("assessment_mode") or "Not recorded").strip()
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

        "modes": modes,
    }


def add_summary_section(lines, records):
    """Append assessment statistics to the report."""

    summary = build_result_summary(records)

    lines.extend([
        "2. ASSESSMENT SUMMARY",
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
    ])

    return summary


# ==========================================
# RESULT FORMATTING
# ==========================================

def add_result_section(lines, records, section_title):
    """Append individual assessment records."""

    lines.extend([
        section_title,
        "-" * 65,
        f"Total results: {len(records)}",
        "",
    ])

    for index, record in enumerate(records, start=1):

        lines.extend([
            f"Result {index}",
            "-" * 40,
            f"Test case       : {record.get('test_case', 'Unknown')}",
            f"Assessment mode : {record.get('assessment_mode') or 'Not recorded'}",
            f"Timestamp       : {record.get('timestamp', 'Unknown')}",
            f"Status          : {record.get('status', 'Unknown')}",
            f"Details         : {record.get('details', 'No details recorded')}",
            "",
        ])


# ==========================================
# REPORT GENERATION
# ==========================================

def build_report(target, records):
    """Build the complete security report."""

    generated_at = datetime.now(timezone.utc).astimezone()

    # Sort all records chronologically.
    ordered_records = sort_records(records)

    # Group records into assessment sessions.
    sessions = group_assessment_sessions(ordered_records)

    # Identify the latest assessment session.
    latest_session = sessions[-1] if sessions else []

    # Retrieve testing configuration saved with the latest session.
    latest_config_record = next(
        (
            record
            for record in reversed(latest_session)
            if record.get("testing_page")
            or record.get("input_selector")
        ),
        {},
    )

    testing_page = latest_config_record.get(
        "testing_page"
    ) or "Not recorded"

    input_selector = latest_config_record.get(
        "input_selector"
    ) or "Not recorded"

    # Calculate statistics for the latest session.
    latest_summary = build_result_summary(latest_session)

    # Separate earlier sessions as historical records.
    historical_records = (
        [
            record
            for session in sessions[:-1]
            for record in session
        ]
        if sessions
        else []
    )

    # ==========================================
    # SECTION 1: ASSESSMENT INFORMATION
    # ==========================================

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

    # ==========================================
    # SECTION 2: OVERALL ASSESSMENT SUMMARY
    # ==========================================

    add_summary_section(lines, ordered_records)

    # ==========================================
    # SECTION 3: LATEST ASSESSMENT SESSION
    # ==========================================

    lines.extend([
        "3. LATEST ASSESSMENT SESSION",
        "-" * 65,
        (
            f"Session grouping    : Records separated by more than "
            f"{SESSION_GAP_MINUTES} minutes are treated as separate sessions."
        ),
        f"Latest session size : {len(latest_session)}",
        "",
        "Latest session summary:",
        f"Total test cases    : {latest_summary['total']}",
        f"Completed           : {latest_summary['completed']}",
        f"Failed              : {latest_summary['failed']}",
        f"Cancelled           : {latest_summary['cancelled']}",
        f"Other statuses      : {latest_summary['other']}",
        "",
    ])

    if latest_session:

        first_timestamp = parse_timestamp(latest_session[0])
        last_timestamp = parse_timestamp(latest_session[-1])

        lines.append(
            f"Session started     : "
            f"{first_timestamp.isoformat() if first_timestamp else 'Unknown'}"
        )

        lines.append(
            f"Session ended       : "
            f"{last_timestamp.isoformat() if last_timestamp else 'Unknown'}"
        )

        lines.append("")

        add_result_section(
            lines,
            latest_session,
            "LATEST SESSION RESULTS",
        )

    else:

        lines.append("No latest assessment session available.")
        lines.append("")

    # ==========================================
    # SECTION 4: HISTORICAL ASSESSMENT RESULTS
    # ==========================================

    lines.extend([
        "4. HISTORICAL ASSESSMENT RESULTS",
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

        lines.append("No previous assessment records.")
        lines.append("")

    # ==========================================
    # SECTION 5: SECURITY INTERPRETATION
    # ==========================================

    lines.extend([
        "5. SECURITY INTERPRETATION",
        "-" * 65,
        (
            "Input Observation records how the configured input field "
            "handles the harmless test marker without form submission."
        ),
        (
            "Reflection Analysis records the operator's observation "
            "of whether the harmless marker is reflected by the application."
        ),
        "",
        (
            "Marker reflection alone does not confirm an XSS vulnerability."
        ),
        (
            "This assessment does not confirm JavaScript execution, "
            "exploitability or the effectiveness of browser security controls."
        ),
        "",
    ])

    # ==========================================
    # SECTION 6: LIMITATIONS
    # ==========================================

    lines.extend([
        "6. LIMITATIONS",
        "-" * 65,
        "- Only the configured local target and input field were assessed.",
        "- Testing used harmless text markers.",
        "- No executable JavaScript payloads were submitted.",
        "- No data extraction or destructive testing was performed.",
        "- Results depend on the configured test case and selectors.",
        "- Historical session grouping uses a timestamp-gap heuristic.",
        "- Older records may not contain assessment mode information.",
        "",
    ])

    # ==========================================
    # SECTION 7: RECOMMENDATIONS
    # ==========================================

    lines.extend([
        "7. RECOMMENDATIONS",
        "-" * 65,
        "- Review how user-controlled input is handled by the application.",
        "- Apply context-appropriate output encoding.",
        "- Validate input on the server where appropriate.",
        "- Record assessment session identifiers in future versions.",
        "- Conduct further authorized security testing when required.",
        "",
        "=" * 65,
        "END OF REPORT",
        "=" * 65,
    ])

    return "\n".join(lines)


# ==========================================
# SAVE REPORT
# ==========================================

def generate_security_report(target):
    """
    Generate and save a report for the configured target.

    Returns:
        Path to the generated report.
    """

    if not target:
        raise ValueError("No target was provided.")

    # Load saved assessment history.
    records = load_assessment_history()

    # Select records belonging to the configured target.
    target_records = filter_target_results(records, target)

    if not target_records:
        raise ValueError(
            "No saved assessment results were found for this target."
        )

    # Build report content.
    report_content = build_report(target, target_records)

    # Create report directory.
    try:
        REPORT_DIR.mkdir(
            parents=True,
            exist_ok=True,
        )

    except OSError as error:
        raise RuntimeError(
            f"Unable to create report directory: {error}"
        ) from error

    # Generate a unique report filename.
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    report_file = REPORT_DIR / f"xss_pg_report_{timestamp}.txt"

    # Save report.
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
