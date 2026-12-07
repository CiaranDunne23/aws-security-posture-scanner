
from dataclasses import dataclass, asdict
from typing import Optional


@dataclass
class Finding:
    """
    Represents an individual AWS security finding.
    """
    service: str
    resource: str
    check: str
    severity: str
    title: str
    description: str
    recommendation: str
    status: str = "FAIL"

    def to_dict(self):
        return asdict(self)


def create_finding(
    service: str,
    resource: str,
    check: str,
    severity: str,
    title: str,
    description: str,
    recommendation: str,
    status: str = "FAIL",
) -> Finding:
    return Finding(
        service=service,
        resource=resource,
        check=check,
        severity=severity,
        title=title,
        description=description,
        recommendation=recommendation,
        status=status,
    )
