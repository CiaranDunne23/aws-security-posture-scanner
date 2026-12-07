
import json
from datetime import datetime, timezone
from pathlib import Path

from scanner.engine import generate_summary


def generate_json_report(findings):
    """
    Convert scanner findings into a structured JSON report.
    """

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": generate_summary(findings),
        "findings": [
            finding.to_dict()
            for finding in findings
        ],
    }

    return json.dumps(report, indent=4)


def write_json_report(findings, output_path):
    """
    Generate and save a JSON security report.
    """

    report = generate_json_report(findings)

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report, encoding="utf-8")

    return path
