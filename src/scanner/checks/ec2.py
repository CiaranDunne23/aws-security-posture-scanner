
from botocore.exceptions import ClientError

from scanner.main import Finding, create_finding


PUBLIC_IPV4 = "0.0.0.0/0"
PUBLIC_IPV6 = "::/0"


def is_public_permission(permission: dict) -> bool:
    """Check whether an ingress rule allows unrestricted internet access."""

    ipv4_public = any(
        item.get("CidrIp") == PUBLIC_IPV4
        for item in permission.get("IpRanges", [])
    )

    ipv6_public = any(
        item.get("CidrIpv6") == PUBLIC_IPV6
        for item in permission.get("Ipv6Ranges", [])
    )

    return ipv4_public or ipv6_public


def scan_security_group(group: dict) -> list[Finding]:
    """
    Analyse a simulated EC2 security group.

    This function is deliberately independent of boto3 so it can
    be tested entirely with local data.
    """

    findings = []

    group_id = group.get("GroupId", "unknown")
    group_name = group.get("GroupName", "unknown")

    for permission in group.get("IpPermissions", []):
        if not is_public_permission(permission):
            continue

        protocol = str(permission.get("IpProtocol", "")).lower()
        from_port = permission.get("FromPort")
        to_port = permission.get("ToPort")

        resource = f"{group_id} ({group_name})"

        # All protocols open to the internet.
        if protocol == "-1":
            findings.append(create_finding(
                service="EC2",
                resource=resource,
                check="unrestricted_ingress",
                severity="CRITICAL",
                title="All inbound traffic exposed to the internet",
                description=(
                    "The security group allows all protocols and "
                    "ports from an unrestricted IP range."
                ),
                recommendation=(
                    "Remove unrestricted ingress and allow only "
                    "the specific protocols, ports and trusted "
                    "source networks required."
                ),
            ))
            continue

        # All TCP ports exposed.
        if protocol == "tcp" and from_port == 0 and to_port == 65535:
            findings.append(create_finding(
                service="EC2",
                resource=resource,
                check="all_tcp_ports_public",
                severity="CRITICAL",
                title="All TCP ports exposed to the internet",
                description=(
                    "The security group allows all TCP ports "
                    "from an unrestricted IP range."
                ),
                recommendation=(
                    "Restrict inbound TCP access to explicitly "
                    "required ports and trusted source networks."
                ),
            ))
            continue

        if protocol != "tcp":
            continue

        # SSH exposed to the internet.
        if from_port <= 22 <= to_port:
            findings.append(create_finding(
                service="EC2",
                resource=resource,
                check="public_ssh",
                severity="HIGH",
                title="SSH exposed to the internet",
                description=(
                    "TCP port 22 is reachable from an unrestricted "
                    "IP range."
                ),
                recommendation=(
                    "Restrict SSH access to trusted IP addresses "
                    "or use a managed access solution."
                ),
            ))

        # RDP exposed to the internet.
        if from_port <= 3389 <= to_port:
            findings.append(create_finding(
                service="EC2",
                resource=resource,
                check="public_rdp",
                severity="HIGH",
                title="RDP exposed to the internet",
                description=(
                    "TCP port 3389 is reachable from an unrestricted "
                    "IP range."
                ),
                recommendation=(
                    "Restrict RDP access to trusted networks and "
                    "use secure remote administration practices."
                ),
            ))

    return findings


def scan_ec2(ec2_client) -> list[Finding]:
    """
    Retrieve and inspect EC2 security groups.

    Uses the AWS describe_security_groups API.
    """

    findings = []

    try:
        paginator = ec2_client.get_paginator("describe_security_groups")

        for page in paginator.paginate():
            for group in page.get("SecurityGroups", []):
                findings.extend(scan_security_group(group))

    except ClientError as error:
        code = error.response["Error"]["Code"]

        findings.append(create_finding(
            service="EC2",
            resource="AWS account",
            check="security_group_inspection",
            severity="INFORMATIONAL",
            title="Unable to inspect EC2 security groups",
            description=f"AWS returned {code}.",
            recommendation=(
                "Verify ec2:DescribeSecurityGroups permission "
                "and retry the inspection."
            ),
            status="ERROR",
        ))

    return findings
