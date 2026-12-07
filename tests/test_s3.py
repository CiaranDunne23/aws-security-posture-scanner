
import json
from unittest.mock import Mock

from botocore.exceptions import ClientError

from scanner.checks.s3 import scan_bucket, check_bucket_policy


def test_secure_bucket_has_no_findings():
    s3 = Mock()

    s3.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
    }

    s3.get_bucket_encryption.return_value = {
        "ServerSideEncryptionConfiguration": {
            "Rules": [{"ApplyServerSideEncryptionByDefault": {
                "SSEAlgorithm": "AES256"
            }}]
        }
    }

    s3.get_bucket_versioning.return_value = {"Status": "Enabled"}
    s3.get_bucket_logging.return_value = {
        "LoggingEnabled": {"TargetBucket": "logging-bucket"}
    }

    findings = scan_bucket(s3, "secure-bucket")

    assert findings == []


def test_insecure_bucket_generates_findings():
    s3 = Mock()

    s3.get_public_access_block.side_effect = ClientError(
        {
            "Error": {
                "Code": "NoSuchPublicAccessBlockConfiguration",
                "Message": "No public access block configuration"
            }
        },
        "GetPublicAccessBlock"
    )

    s3.get_bucket_encryption.side_effect = ClientError(
        {
            "Error": {
                "Code": "ServerSideEncryptionConfigurationNotFoundError",
                "Message": "No encryption configuration"
            }
        },
        "GetBucketEncryption"
    )

    s3.get_bucket_versioning.return_value = {}
    s3.get_bucket_logging.return_value = {}

    findings = scan_bucket(s3, "insecure-bucket")

    checks = {finding.check for finding in findings}

    assert "public_access_block" in checks
    assert "default_encryption" in checks
    assert "versioning" in checks
    assert "server_access_logging" in checks


def test_detects_public_bucket_policy():
    s3 = Mock()

    s3.get_bucket_policy.return_value = {
        "Policy": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::test-bucket/*"
            }]
        })
    }

    findings = check_bucket_policy(s3, "test-bucket")

    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert findings[0].status == "FAIL"


def test_no_bucket_policy_is_not_a_finding():
    s3 = Mock()

    s3.get_bucket_policy.side_effect = ClientError(
        {
            "Error": {
                "Code": "NoSuchBucketPolicy",
                "Message": "The bucket policy does not exist"
            }
        },
        "GetBucketPolicy"
    )

    findings = check_bucket_policy(s3, "test-bucket")

    assert findings == []


def test_policy_permission_error_is_not_passed_as_secure():
    s3 = Mock()

    s3.get_bucket_policy.side_effect = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "Access denied"
            }
        },
        "GetBucketPolicy"
    )

    findings = check_bucket_policy(s3, "test-bucket")

    assert len(findings) == 1
    assert findings[0].status == "ERROR"
