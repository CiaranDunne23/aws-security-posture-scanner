
from scanner.engine import run_scan, generate_summary
from tests.fixtures.mock_aws import create_mock_aws_clients


def test_combined_scanner_detects_findings():
    clients = create_mock_aws_clients()

    findings = run_scan(clients)

    services = {finding.service for finding in findings}

    assert "S3" in services
    assert "IAM" in services
    assert "EC2" in services
    assert "CloudTrail" in services

    assert len(findings) > 0


def test_summary_counts_findings():
    clients = create_mock_aws_clients()

    findings = run_scan(clients)
    summary = generate_summary(findings)

    assert summary["total_findings"] == len(findings)
    assert summary["high"] >= 1
    assert summary["medium"] >= 1
    assert summary["errors"] == 0
