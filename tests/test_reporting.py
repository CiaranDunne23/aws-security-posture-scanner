
import json

from scanner.main import create_finding
from scanner.reporting import generate_json_report, write_json_report


def create_test_findings():
    return [
        create_finding(
            service="S3",
            resource="example-bucket",
            check="public_access_block",
            severity="HIGH",
            title="S3 public access protections incomplete",
            description="One or more protections are disabled.",
            recommendation="Enable all four public access block settings."
        )
    ]


def test_generate_json_report():
    findings = create_test_findings()

    report = generate_json_report(findings)
    parsed = json.loads(report)

    assert "generated_at" in parsed
    assert "summary" in parsed
    assert "findings" in parsed
    assert len(parsed["findings"]) == 1
    assert parsed["findings"][0]["severity"] == "HIGH"


def test_write_json_report(tmp_path):
    findings = create_test_findings()
    output_file = tmp_path / "reports" / "test-report.json"

    result = write_json_report(findings, output_file)

    assert result.exists()

    parsed = json.loads(result.read_text(encoding="utf-8"))

    assert len(parsed["findings"]) == 1
    assert parsed["findings"][0]["resource"] == "example-bucket"
