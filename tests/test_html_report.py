
from scanner.main import create_finding
from scanner.html_report import generate_html_report, write_html_report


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


def create_test_summary():
    return {
        "total": 1,
        "critical": 0,
        "high": 1,
        "medium": 0,
        "low": 0,
        "informational": 0,
        "errors": 0,
    }


def test_generate_html_report():
    findings = create_test_findings()
    summary = create_test_summary()

    report = generate_html_report(findings, summary)

    assert "AWS Security Posture Report" in report
    assert "S3 public access protections incomplete" in report
    assert "example-bucket" in report
    assert "Enable all four public access block settings." in report
    assert "Total findings" in report
    assert ">1</div>" in report


def test_html_report_escapes_unsafe_content():
    findings = [
        create_finding(
            service="S3",
            resource="<script>alert(1)</script>",
            check="test",
            severity="HIGH",
            title="Unsafe <script> content",
            description="Test description",
            recommendation="Test recommendation",
        )
    ]

    report = generate_html_report(findings, create_test_summary())

    assert "<script>alert(1)</script>" not in report
    assert "&lt;script&gt;" in report


def test_write_html_report(tmp_path):
    findings = create_test_findings()
    summary = create_test_summary()

    output_file = tmp_path / "reports" / "test-report.html"

    result = write_html_report(findings, summary, output_file)

    assert result.exists()

    content = result.read_text(encoding="utf-8")

    assert "AWS Security Posture Report" in content
    assert "example-bucket" in content


def test_html_report_with_no_findings():
    report = generate_html_report([], {
        "total": 0,
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "informational": 0,
        "errors": 0,
    })

    assert "No security findings detected." in report
