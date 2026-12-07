
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from scanner.main import Finding, create_finding


def scan_iam(iam_client, unused_days: int = 90) -> list[Finding]:
    """
    Perform read-only IAM security checks.

    Checks:
    - Console-enabled users without MFA.
    - Active access keys unused for a configured period.
    - Users with multiple active access keys.
    """

    findings = []

    try:
        response = iam_client.list_users()
        users = response.get("Users", [])

    except ClientError as error:
        code = error.response["Error"]["Code"]

        findings.append(create_finding(
            service="IAM",
            resource="AWS account",
            check="list_users",
            severity="INFORMATIONAL",
            title="Unable to inspect IAM users",
            description=f"AWS returned {code} while listing IAM users.",
            recommendation=(
                "Verify that the scanner has iam:ListUsers permission."
            ),
            status="ERROR",
        ))

        return findings

    now = datetime.now(timezone.utc)
    unused_threshold = now - timedelta(days=unused_days)

    for user in users:
        username = user["UserName"]

        # 1. Check whether the user has console access.
        try:
            iam_client.get_login_profile(UserName=username)
            has_console_access = True

        except ClientError as error:
            code = error.response["Error"]["Code"]

            if code == "NoSuchEntity":
                has_console_access = False
            else:
                findings.append(create_finding(
                    service="IAM",
                    resource=username,
                    check="console_access",
                    severity="INFORMATIONAL",
                    title="Unable to determine console access",
                    description=f"AWS returned {code}.",
                    recommendation=(
                        "Verify iam:GetLoginProfile permission."
                    ),
                    status="ERROR",
                ))
                continue

        # 2. Check MFA devices.
        try:
            mfa_response = iam_client.list_mfa_devices(
                UserName=username
            )

            mfa_devices = mfa_response.get("MFADevices", [])

            if has_console_access and not mfa_devices:
                findings.append(create_finding(
                    service="IAM",
                    resource=username,
                    check="console_mfa",
                    severity="HIGH",
                    title="IAM console user without MFA",
                    description=(
                        "The IAM user has console access but no "
                        "MFA device is registered."
                    ),
                    recommendation=(
                        "Enable MFA for the IAM user or migrate "
                        "to centrally managed federated access."
                    ),
                ))

        except ClientError as error:
            code = error.response["Error"]["Code"]

            findings.append(create_finding(
                service="IAM",
                resource=username,
                check="mfa_inspection",
                severity="INFORMATIONAL",
                title="Unable to inspect MFA configuration",
                description=f"AWS returned {code}.",
                recommendation=(
                    "Verify iam:ListMFADevices permission."
                ),
                status="ERROR",
            ))

        # 3. Check access keys.
        try:
            key_response = iam_client.list_access_keys(
                UserName=username
            )

            active_keys = [
                key for key in key_response.get("AccessKeyMetadata", [])
                if key.get("Status") == "Active"
            ]

            if len(active_keys) > 1:
                findings.append(create_finding(
                    service="IAM",
                    resource=username,
                    check="multiple_active_access_keys",
                    severity="MEDIUM",
                    title="IAM user has multiple active access keys",
                    description=(
                        f"The user has {len(active_keys)} active "
                        "access keys."
                    ),
                    recommendation=(
                        "Review whether both keys are required and "
                        "remove unnecessary credentials."
                    ),
                ))

            for key in active_keys:
                access_key_id = key["AccessKeyId"]

                last_used_response = (
                    iam_client.get_access_key_last_used(
                        AccessKeyId=access_key_id
                    )
                )

                last_used = (
                    last_used_response
                    .get("AccessKeyLastUsed", {})
                    .get("LastUsedDate")
                )

                if last_used is None or last_used < unused_threshold:
                    findings.append(create_finding(
                        service="IAM",
                        resource=username,
                        check="stale_access_key",
                        severity="MEDIUM",
                        title="Potentially unused active access key",
                        description=(
                            f"Access key {access_key_id} has no "
                            f"recorded use in the last {unused_days} days."
                        ),
                        recommendation=(
                            "Investigate the key's owner and usage "
                            "before rotating or deactivating it."
                        ),
                    ))

        except ClientError as error:
            code = error.response["Error"]["Code"]

            findings.append(create_finding(
                service="IAM",
                resource=username,
                check="access_key_inspection",
                severity="INFORMATIONAL",
                title="Unable to inspect access keys",
                description=f"AWS returned {code}.",
                recommendation=(
                    "Verify IAM access-key inspection permissions."
                ),
                status="ERROR",
            ))

    return findings
