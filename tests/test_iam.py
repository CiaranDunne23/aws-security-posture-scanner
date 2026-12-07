
from datetime import datetime, timezone
from unittest.mock import Mock

from botocore.exceptions import ClientError

from scanner.checks.iam import scan_iam


def test_detects_console_user_without_mfa():
    iam = Mock()

    iam.list_users.return_value = {
        "Users": [{"UserName": "alice"}]
    }
    iam.get_login_profile.return_value = {}
    iam.list_mfa_devices.return_value = {"MFADevices": []}
    iam.list_access_keys.return_value = {"AccessKeyMetadata": []}

    findings = scan_iam(iam)

    assert any(
        finding.check == "console_mfa"
        and finding.severity == "HIGH"
        for finding in findings
    )


def test_console_user_with_mfa_has_no_mfa_finding():
    iam = Mock()

    iam.list_users.return_value = {
        "Users": [{"UserName": "bob"}]
    }
    iam.get_login_profile.return_value = {}
    iam.list_mfa_devices.return_value = {
        "MFADevices": [{"SerialNumber": "mock-mfa-device"}]
    }
    iam.list_access_keys.return_value = {"AccessKeyMetadata": []}

    findings = scan_iam(iam)

    assert not any(
        finding.check == "console_mfa"
        for finding in findings
    )


def test_user_without_console_access_is_not_flagged_for_mfa():
    iam = Mock()

    iam.list_users.return_value = {
        "Users": [{"UserName": "service-user"}]
    }
    iam.get_login_profile.side_effect = ClientError(
        {
            "Error": {
                "Code": "NoSuchEntity",
                "Message": "Login profile does not exist"
            }
        },
        "GetLoginProfile"
    )
    iam.list_mfa_devices.return_value = {"MFADevices": []}
    iam.list_access_keys.return_value = {"AccessKeyMetadata": []}

    findings = scan_iam(iam)

    assert not any(
        finding.check == "console_mfa"
        for finding in findings
    )


def test_detects_multiple_active_access_keys():
    iam = Mock()

    iam.list_users.return_value = {
        "Users": [{"UserName": "charlie"}]
    }
    iam.get_login_profile.side_effect = ClientError(
        {
            "Error": {
                "Code": "NoSuchEntity",
                "Message": "Login profile does not exist"
            }
        },
        "GetLoginProfile"
    )
    iam.list_mfa_devices.return_value = {"MFADevices": []}
    iam.list_access_keys.return_value = {
        "AccessKeyMetadata": [
            {
                "AccessKeyId": "MOCKKEY000000000001",
                "Status": "Active"
            },
            {
                "AccessKeyId": "MOCKKEY000000000002",
                "Status": "Active"
            }
        ]
    }
    iam.get_access_key_last_used.return_value = {
        "AccessKeyLastUsed": {
            "LastUsedDate": datetime.now(timezone.utc)
        }
    }

    findings = scan_iam(iam)

    assert any(
        finding.check == "multiple_active_access_keys"
        for finding in findings
    )
