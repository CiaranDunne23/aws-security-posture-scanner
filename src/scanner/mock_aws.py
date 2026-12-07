
from unittest.mock import Mock


def create_mock_aws_clients():
    """Create simulated AWS service clients for local testing."""

    # S3: one bucket with incomplete public access protections.
    s3 = Mock()

    s3.list_buckets.return_value = {
        "Buckets": [{"Name": "demo-public-bucket"}]
    }

    s3.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": False,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": True,
        }
    }

    s3.get_bucket_encryption.return_value = {
        "ServerSideEncryptionConfiguration": []
    }

    s3.get_bucket_versioning.return_value = {}

    s3.get_bucket_logging.return_value = {}

    s3.get_bucket_policy.return_value = {
        "Policy": """
        {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::demo-public-bucket/*"
            }]
        }
        """
    }

    # IAM: one console-enabled user without MFA.
    iam = Mock()

    iam.list_users.return_value = {
        "Users": [{"UserName": "demo-user"}]
    }

    iam.get_login_profile.return_value = {}

    iam.list_mfa_devices.return_value = {
        "MFADevices": []
    }

    iam.list_access_keys.return_value = {
        "AccessKeyMetadata": []
    }

    # EC2: one security group exposing SSH.
    ec2 = Mock()

    paginator = Mock()

    ec2.get_paginator.return_value = paginator

    paginator.paginate.return_value = [{
        "SecurityGroups": [{
            "GroupId": "sg-demo123",
            "GroupName": "demo-web-server",
            "IpPermissions": [{
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
            }]
        }]
    }]

    # CloudTrail: trail exists but logging is stopped.
    cloudtrail = Mock()

    cloudtrail.describe_trails.return_value = {
        "trailList": [{
            "Name": "demo-trail",
            "TrailARN": "arn:aws:cloudtrail:eu-west-1:123456789012:trail/demo-trail",
            "IsMultiRegionTrail": False
        }]
    }

    cloudtrail.get_trail_status.return_value = {
        "IsLogging": False
    }

    return {
        "s3": s3,
        "iam": iam,
        "ec2": ec2,
        "cloudtrail": cloudtrail,
    }
