# AWS Security Posture Scanner

A Python-based AWS security posture scanner that identifies common cloud misconfigurations across Amazon S3, IAM, EC2 and CloudTrail.

The project demonstrates cloud security engineering principles through modular security checks, simulated AWS environments, automated testing and HTML/JSON reporting.

**Currently runs entirely locally using mocked AWS service responses. No AWS account, credentials or cloud resources are required.**

## Example Security Report

The scanner generates an HTML security dashboard and a machine-readable JSON report.

[**View Example HTML Security Report**](examples/security-report.html)

The example assessment identifies eight simulated security findings across four AWS services.

### Example scan results

| Severity | Findings |
|---|---:|
| Critical | 0 |
| High | 5 |
| Medium | 2 |
| Low | 1 |
| **Total** | **8** |
| Errors | 0 |

## Features

### Amazon S3
- Detects incomplete S3 Block Public Access configurations.
- Checks default server-side encryption configuration.
- Identifies buckets without versioning.
- Checks server access logging configuration.
- Detects potentially public bucket policies.

### AWS IAM
- Identifies IAM users without MFA.
- Checks for multiple active access keys.
- Identifies potentially unused or old access keys.
- Distinguishes users without console login profiles.

### Amazon EC2
- Identifies security groups exposing services to unrestricted public IPv4 or IPv6 addresses.
- Detects publicly exposed SSH and RDP.
- Identifies unrestricted ingress rules and broad TCP port exposure.

### AWS CloudTrail
- Checks whether CloudTrail trails exist.
- Identifies trails that are not logging.
- Checks whether trails are configured for multiple regions.

### Reporting
- Generates structured JSON security reports.
- Generates HTML security dashboards.
- Includes severity summaries and remediation recommendations.
- Records scan generation timestamps.

## Architecture

```text
                 AWS Security Posture Scanner
                              |
                              v
                     Simulated AWS Clients
                              |
          +-------------------+-------------------+
          |                   |                   |
          v                   v                   v
         S3                  IAM                 EC2
          |                   |                   |
          +-------------------+-------------------+
                              |
                              v
                         CloudTrail
                              |
                              v
                       Scan Engine
                              |
                              v
                         Findings
                              |
                   +----------+----------+
                   |                     |
                   v                     v
               JSON Report          HTML Report
```

## Technology Stack

- **Language:** Python
- **AWS SDK:** Boto3 / Botocore
- **Testing:** Pytest
- **Mocking:** unittest.mock
- **Reporting:** HTML and JSON
- **Version control:** Git and GitHub

## Getting Started

### Requirements

- Python 3.10 or later
- Git
- macOS, Linux or Windows

### 1. Clone the repository

```bash
git clone https://github.com/CiaranDunne23/aws-security-posture-scanner.git

cd aws-security-posture-scanner
```

### 2. Create a virtual environment

```bash
python3 -m venv .venv
```

Activate it:

**macOS / Linux**

```bash
source .venv/bin/activate
```

**Windows**

```powershell
.venv\Scripts\activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the security scanner

Run both report formats:

```bash
PYTHONPATH=src python -m scanner --format both
```

Generate HTML only:

```bash
PYTHONPATH=src python -m scanner --format html
```

Generate JSON only:

```bash
PYTHONPATH=src python -m scanner --format json
```

### 5. View the HTML report

On macOS:

```bash
open reports/security-report.html
```

Generated reports are saved under:

```text
reports/
├── security-report.html
└── security-report.json
```

## Running Tests

The project uses Pytest and mocked AWS service clients to test scanner behaviour without connecting to AWS.

Run the complete test suite:

```bash
PYTHONPATH=src pytest -v
```

Current test coverage includes:

- S3 security checks
- IAM security checks
- EC2 security group checks
- CloudTrail checks
- Scan engine functionality
- JSON report generation
- HTML report generation
- HTML content escaping

**Current test suite: 28 passing tests.**

## Project Structure

```text
aws-security-posture-scanner/
│
├── src/
│   └── scanner/
│       ├── checks/
│       │   ├── s3.py
│       │   ├── iam.py
│       │   ├── ec2.py
│       │   └── cloudtrail.py
│       │
│       ├── templates/
│       │   └── report.html
│       │
│       ├── __init__.py
│       ├── __main__.py
│       ├── main.py
│       ├── engine.py
│       ├── mock_aws.py
│       ├── reporting.py
│       └── html_report.py
│
├── tests/
│   ├── fixtures/
│   ├── test_s3.py
│   ├── test_iam.py
│   ├── test_ec2.py
│   ├── test_cloudtrail.py
│   ├── test_engine.py
│   ├── test_reporting.py
│   └── test_html_report.py
│
├── examples/
│   └── security-report.html
│
├── reports/
├── docs/
├── requirements.txt
├── README.md
└── .gitignore
```

## Security Design Principles

The project is designed around several important security engineering principles:

- **Read-only assessment:** Security checks identify potential misconfigurations without modifying AWS resources.
- **Least privilege:** A future live AWS integration should use appropriately scoped read-only permissions.
- **Separation of concerns:** Individual AWS service checks are separated from the scan engine and reporting layer.
- **Testability:** AWS responses are mocked so scanner behaviour can be tested locally.
- **Safe reporting:** Dynamic HTML content is escaped before being inserted into reports.

## Current Limitations

This is an evolving portfolio project, not a production-certified AWS security auditing solution.

Current limitations include:

- Development and demonstration currently use simulated AWS responses.
- Some IAM discovery operations still need pagination improvements.
- S3 bucket policy analysis is a conservative static check, not a complete evaluation of effective public access.
- EC2 security group analysis does not evaluate every possible network path or referenced security group.
- CloudTrail checks do not yet cover every logging, encryption and integrity configuration.
- The scanner does not currently remediate findings.

Findings should be validated against the actual AWS environment before making security decisions.

## Roadmap

- [x] Modular Python scanner architecture
- [x] S3 security checks
- [x] IAM security checks
- [x] EC2 security group checks
- [x] CloudTrail checks
- [x] Mocked AWS service clients
- [x] Automated test suite
- [x] JSON reporting
- [x] HTML reporting dashboard
- [x] Command-line interface
- [ ] Improved IAM pagination
- [ ] Expanded AWS security checks
- [ ] Code coverage reporting
- [ ] GitHub Actions CI pipeline
- [ ] Additional security documentation
- [ ] Optional live AWS testing in an isolated sandbox account

## Disclaimer

This project is intended for educational, research and portfolio purposes.

It currently operates using simulated AWS service responses. It does not connect to, modify or assess real AWS environments.

---

**Author:** Ciaran Dunne

**GitHub:** [CiaranDunne23](https://github.com/CiaranDunne23)

**Repository:** [aws-security-posture-scanner](https://github.com/CiaranDunne23/aws-security-posture-scanner)
