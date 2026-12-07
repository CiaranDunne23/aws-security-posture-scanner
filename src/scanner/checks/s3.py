import json

from botocore.exceptions import ClientError

from scanner.main import Finding, create_finding


def scan_bucket(s3_client, bucket_name: str) -> list[Finding]:
    """
    Perform read-only security checks against an S3 bucket.
    """

    findings = []

    # 1. Check public access block configuration
    try:
        response = s3_client.get_public_access_block(
            Bucket=bucket_name
        )

        config = response["PublicAccessBlockConfiguration"]

        protections = [
            config.get("BlockPublicAcls", False),
            config.get("IgnorePublicAcls", False),
            config.get("BlockPublicPolicy", False),
            config.get("RestrictPublicBuckets", False),
        ]

        if not all(protections):
            findings.append(create_finding(
                service="S3",
                resource=bucket_name,
                check="public_access_block",
                severity="HIGH",
                title="S3 public access protections incomplete",
                description=(
                    "One or more S3 Block Public Access settings "
                    "are disabled."
                ),
                recommendation=(
                    "Enable all four S3 Block Public Access settings "
                    "unless a documented exception exists."
                ),
            ))

    except ClientError as error:
        code = error.response["Error"]["Code"]

        if code in (
            "NoSuchPublicAccessBlockConfiguration",
            "NoSuchConfiguration",
        ):
            findings.append(create_finding(
                service="S3",
                resource=bucket_name,
                check="public_access_block",
                severity="HIGH",
                title="S3 public access block not configured",
                description=(
                    "No bucket-level public access block configuration "
                    "was found."
                ),
                recommendation=(
                    "Review the bucket and account-level public access "
                    "settings."
                ),
            ))
        else:
            raise

    # 2. Check default encryption
    try:
        s3_client.get_bucket_encryption(Bucket=bucket_name)

    except ClientError as error:
        code = error.response["Error"]["Code"]

        if code in (
            "ServerSideEncryptionConfigurationNotFoundError",
            "NoSuchEncryptionConfiguration",
        ):
            findings.append(create_finding(
                service="S3",
                resource=bucket_name,
                check="default_encryption",
                severity="MEDIUM",
                title="S3 default encryption not configured",
                description=(
                    "The bucket does not have an explicit default "
                    "encryption configuration."
                ),
                recommendation=(
                    "Configure default server-side encryption, "
                    "using SSE-S3 or SSE-KMS as appropriate."
                ),
            ))
        else:
            raise

    # 3. Check bucket versioning
    try:
        response = s3_client.get_bucket_versioning(
            Bucket=bucket_name
        )

        if response.get("Status") != "Enabled":
            findings.append(create_finding(
                service="S3",
                resource=bucket_name,
                check="versioning",
                severity="MEDIUM",
                title="S3 bucket versioning is not enabled",
                description=(
                    "Bucket versioning is not currently enabled."
                ),
                recommendation=(
                    "Enable versioning where recovery from accidental "
                    "deletion or overwrites is required."
                ),
            ))

    except ClientError:
        raise

    # 4. Check server access logging
    try:
        response = s3_client.get_bucket_logging(
            Bucket=bucket_name
        )

        if "LoggingEnabled" not in response:
            findings.append(create_finding(
                service="S3",
                resource=bucket_name,
                check="server_access_logging",
                severity="LOW",
                title="S3 server access logging not configured",
                description=(
                    "No server access logging destination was found."
                ),
                recommendation=(
                    "Consider enabling server access logging or "
                    "using an appropriate alternative audit solution."
                ),
            ))

    except ClientError:
        raise

    return findings


def check_bucket_policy(s3_client, bucket_name: str) -> list[Finding]:
    """
    Detect bucket policies containing an unrestricted public principal.

    This is a conservative static check, not a complete evaluation
    of effective S3 public access.
    """

    findings = []

    try:
        response = s3_client.get_bucket_policy(Bucket=bucket_name)
        policy = json.loads(response["Policy"])

        for statement in policy.get("Statement", []):
            if statement.get("Effect") != "Allow":
                continue

            principal = statement.get("Principal")

            # Detect wildcard principals.
            is_public = (
                principal == "*"
                or (
                    isinstance(principal, dict)
                    and principal.get("AWS") == "*"
                )
            )

            if not is_public:
                continue

            # Conditions may restrict access, so don't automatically
            # classify every wildcard principal as publicly accessible.
            if statement.get("Condition"):
                continue

            findings.append(create_finding(
                service="S3",
                resource=bucket_name,
                check="bucket_policy_public_access",
                severity="HIGH",
                title="Potentially public S3 bucket policy",
                description=(
                    "An Allow statement contains a wildcard principal "
                    "without a restricting condition."
                ),
                recommendation=(
                    "Review the bucket policy and restrict access "
                    "to explicitly authorised principals."
                ),
            ))

    except ClientError as error:
        code = error.response["Error"]["Code"]

        if code in ("NoSuchBucketPolicy", "NoSuchPolicy"):
            return findings

        findings.append(create_finding(
            service="S3",
            resource=bucket_name,
            check="bucket_policy_public_access",
            severity="INFORMATIONAL",
            title="Unable to inspect S3 bucket policy",
            description=f"AWS returned {code} while retrieving the policy.",
            recommendation=(
                "Verify that the scanner has s3:GetBucketPolicy "
                "permission and review the bucket policy manually."
            ),
            status="ERROR",
        ))

    except (KeyError, ValueError, TypeError) as error:
        findings.append(create_finding(
            service="S3",
            resource=bucket_name,
            check="bucket_policy_public_access",
            severity="INFORMATIONAL",
            title="Unable to interpret S3 bucket policy",
            description=str(error),
            recommendation="Review the returned policy document.",
            status="ERROR",
        ))

    return findings
