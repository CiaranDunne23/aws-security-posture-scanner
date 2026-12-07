
from botocore.exceptions import ClientError

from scanner.main import create_finding
from scanner.checks.s3 import scan_bucket, check_bucket_policy
from scanner.checks.iam import scan_iam
from scanner.checks.ec2 import scan_ec2
from scanner.checks.cloudtrail import scan_cloudtrail


def scan_s3(s3_client):
    """Discover S3 buckets and run their security checks."""

    findings = []

    try:
        response = s3_client.list_buckets()

        for bucket in response.get("Buckets", []):
            bucket_name = bucket["Name"]

            findings.extend(
                scan_bucket(s3_client, bucket_name)
            )

            findings.extend(
                check_bucket_policy(s3_client, bucket_name)
            )

    except ClientError as error:
        code = error.response["Error"]["Code"]

        findings.append(create_finding(
            service="S3",
            resource="AWS account",
            check="bucket_discovery",
            severity="INFORMATIONAL",
            title="Unable to discover S3 buckets",
            description=f"AWS returned {code}.",
            recommendation="Verify s3:ListAllMyBuckets permission.",
            status="ERROR",
        ))

    return findings


def run_scan(clients):
    """
    Run all security scanners against supplied service clients.

    Clients can be real boto3 clients or mocked clients.
    """

    findings = []

    scanners = {
        "S3": lambda: scan_s3(clients["s3"]),
        "IAM": lambda: scan_iam(clients["iam"]),
        "EC2": lambda: scan_ec2(clients["ec2"]),
        "CloudTrail": lambda: scan_cloudtrail(
            clients["cloudtrail"]
        ),
    }

    for service, scanner in scanners.items():
        try:
            findings.extend(scanner())

        except Exception as error:
            findings.append(create_finding(
                service=service,
                resource="AWS account",
                check="scanner_execution",
                severity="INFORMATIONAL",
                title=f"{service} scanner failed",
                description=str(error),
                recommendation=(
                    "Review the scanner error and check the "
                    "simulated service responses."
                ),
                status="ERROR",
            ))

    return findings


def generate_summary(findings):
    """Calculate a summary of security findings."""

    summary = {
    "total": len(findings),
    "total_findings": len(findings),
    "critical": 0,
    "high": 0,
    "medium": 0,
    "low": 0,
    "informational": 0,
    "errors": 0,
}

    for finding in findings:
        severity = finding.severity.lower()

        if severity in summary:
            summary[severity] += 1

        if finding.status == "ERROR":
            summary["errors"] += 1

    return summary
