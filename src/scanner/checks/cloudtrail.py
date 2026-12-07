
from botocore.exceptions import ClientError

from scanner.main import Finding, create_finding


def scan_cloudtrail(cloudtrail_client) -> list[Finding]:
    """
    Perform read-only CloudTrail security checks.

    Checks:
    - Whether any CloudTrail trails exist.
    - Whether trails are actively logging.
    - Whether trails cover multiple AWS regions.

    This scanner does not modify CloudTrail configuration.
    """

    findings = []

    try:
        response = cloudtrail_client.describe_trails(
            includeShadowTrails=False
        )

        trails = response.get("trailList", [])

    except ClientError as error:
        code = error.response["Error"]["Code"]

        findings.append(create_finding(
            service="CloudTrail",
            resource="AWS account",
            check="trail_inspection",
            severity="INFORMATIONAL",
            title="Unable to inspect CloudTrail configuration",
            description=f"AWS returned {code}.",
            recommendation=(
                "Verify cloudtrail:DescribeTrails permission "
                "and retry the inspection."
            ),
            status="ERROR",
        ))

        return findings

    # 1. Check whether any trails exist.
    if not trails:
        findings.append(create_finding(
            service="CloudTrail",
            resource="AWS account",
            check="trail_exists",
            severity="HIGH",
            title="No CloudTrail trails configured",
            description=(
                "No CloudTrail trails were returned for this account."
            ),
            recommendation=(
                "Configure an appropriately protected CloudTrail trail "
                "to record account activity."
            ),
        ))

        return findings

    for trail in trails:
        trail_name = trail.get(
            "Name",
            trail.get("TrailARN", "unknown-trail")
        )

        # 2. Check multi-region coverage.
        if not trail.get("IsMultiRegionTrail", False):
            findings.append(create_finding(
                service="CloudTrail",
                resource=trail_name,
                check="multi_region_trail",
                severity="MEDIUM",
                title="CloudTrail is not configured for multiple regions",
                description=(
                    "The trail does not record events across all "
                    "AWS regions."
                ),
                recommendation=(
                    "Consider enabling multi-region trail coverage "
                    "to improve account-wide visibility."
                ),
            ))

        # 3. Check whether logging is running.
        trail_identifier = trail.get("TrailARN", trail_name)

        try:
            status = cloudtrail_client.get_trail_status(
                Name=trail_identifier
            )

            if not status.get("IsLogging", False):
                findings.append(create_finding(
                    service="CloudTrail",
                    resource=trail_name,
                    check="logging_enabled",
                    severity="HIGH",
                    title="CloudTrail logging is stopped",
                    description=(
                        "The trail exists but is not currently "
                        "recording events."
                    ),
                    recommendation=(
                        "Investigate the logging configuration and "
                        "restart logging if appropriate."
                    ),
                ))

        except ClientError as error:
            code = error.response["Error"]["Code"]

            findings.append(create_finding(
                service="CloudTrail",
                resource=trail_name,
                check="logging_inspection",
                severity="INFORMATIONAL",
                title="Unable to inspect CloudTrail logging status",
                description=f"AWS returned {code}.",
                recommendation=(
                    "Verify cloudtrail:GetTrailStatus permission."
                ),
                status="ERROR",
            ))

    return findings
