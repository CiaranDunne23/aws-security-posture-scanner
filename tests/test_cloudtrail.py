
from unittest.mock import Mock

from botocore.exceptions import ClientError

from scanner.checks.cloudtrail import scan_cloudtrail


def make_trail(
    name="test-trail",
    multi_region=True
):
    return {
        "Name": name,
        "TrailARN": f"arn:aws:cloudtrail:eu-west-1:123456789012:trail/{name}",
        "IsMultiRegionTrail": multi_region,
    }


def test_detects_no_cloudtrail_trails():
    cloudtrail = Mock()

    cloudtrail.describe_trails.return_value = {
        "trailList": []
    }

    findings = scan_cloudtrail(cloudtrail)

    assert len(findings) == 1
    assert findings[0].check == "trail_exists"
    assert findings[0].severity == "HIGH"


def test_detects_cloudtrail_logging_stopped():
    cloudtrail = Mock()

    cloudtrail.describe_trails.return_value = {
        "trailList": [make_trail()]
    }

    cloudtrail.get_trail_status.return_value = {
        "IsLogging": False
    }

    findings = scan_cloudtrail(cloudtrail)

    assert any(
        finding.check == "logging_enabled"
        and finding.severity == "HIGH"
        for finding in findings
    )


def test_detects_single_region_trail():
    cloudtrail = Mock()

    cloudtrail.describe_trails.return_value = {
        "trailList": [
            make_trail(multi_region=False)
        ]
    }

    cloudtrail.get_trail_status.return_value = {
        "IsLogging": True
    }

    findings = scan_cloudtrail(cloudtrail)

    assert any(
        finding.check == "multi_region_trail"
        for finding in findings
    )


def test_secure_multi_region_trail_has_no_findings():
    cloudtrail = Mock()

    cloudtrail.describe_trails.return_value = {
        "trailList": [make_trail()]
    }

    cloudtrail.get_trail_status.return_value = {
        "IsLogging": True
    }

    findings = scan_cloudtrail(cloudtrail)

    assert findings == []


def test_cloudtrail_permission_error_is_reported():
    cloudtrail = Mock()

    cloudtrail.describe_trails.side_effect = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "Access denied"
            }
        },
        "DescribeTrails"
    )

    findings = scan_cloudtrail(cloudtrail)

    assert len(findings) == 1
    assert findings[0].status == "ERROR"
    assert findings[0].check == "trail_inspection"
