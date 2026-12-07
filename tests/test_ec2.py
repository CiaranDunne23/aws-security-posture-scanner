
from unittest.mock import Mock

from scanner.checks.ec2 import scan_security_group, scan_ec2


def make_group(permissions):
    return {
        "GroupId": "sg-12345678",
        "GroupName": "test-security-group",
        "IpPermissions": permissions
    }


def test_detects_public_ssh():
    group = make_group([{
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
    }])

    findings = scan_security_group(group)

    assert len(findings) == 1
    assert findings[0].check == "public_ssh"
    assert findings[0].severity == "HIGH"


def test_detects_public_rdp():
    group = make_group([{
        "IpProtocol": "tcp",
        "FromPort": 3389,
        "ToPort": 3389,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
    }])

    findings = scan_security_group(group)

    assert len(findings) == 1
    assert findings[0].check == "public_rdp"
    assert findings[0].severity == "HIGH"


def test_detects_all_tcp_ports_exposed():
    group = make_group([{
        "IpProtocol": "tcp",
        "FromPort": 0,
        "ToPort": 65535,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
    }])

    findings = scan_security_group(group)

    assert len(findings) == 1
    assert findings[0].check == "all_tcp_ports_public"
    assert findings[0].severity == "CRITICAL"


def test_does_not_flag_restricted_ssh():
    group = make_group([{
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "IpRanges": [{"CidrIp": "192.0.2.10/32"}]
    }])

    findings = scan_security_group(group)

    assert findings == []


def test_detects_public_ipv6_ssh():
    group = make_group([{
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "Ipv6Ranges": [{"CidrIpv6": "::/0"}]
    }])

    findings = scan_security_group(group)

    assert len(findings) == 1
    assert findings[0].check == "public_ssh"


def test_scan_ec2_uses_paginator():
    ec2 = Mock()

    paginator = Mock()
    ec2.get_paginator.return_value = paginator

    paginator.paginate.return_value = [{
        "SecurityGroups": [
            make_group([{
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
            }])
        ]
    }]

    findings = scan_ec2(ec2)

    ec2.get_paginator.assert_called_once_with(
        "describe_security_groups"
    )
    assert len(findings) == 1
    assert findings[0].check == "public_ssh"
