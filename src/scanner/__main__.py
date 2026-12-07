
import argparse
from pathlib import Path

from scanner.engine import run_scan, generate_summary
from scanner.mock_aws import create_mock_aws_clients
from scanner.reporting import write_json_report
from scanner.html_report import write_html_report


def main():
    parser = argparse.ArgumentParser(
        description="AWS Security Posture Scanner"
    )

    parser.add_argument(
        "--format",
        choices=["json", "html", "both"],
        default="both",
        help="Report format to generate"
    )

    parser.add_argument(
        "--output",
        default="reports/security-report",
        help="Output file path without extension"
    )

    args = parser.parse_args()

    print("\nAWS Security Posture Scanner")
    print("============================")

    print("\nRunning local simulated security assessment...")

    clients = create_mock_aws_clients()

    findings = run_scan(clients)
    summary = generate_summary(findings)

    output = Path(args.output)

    if args.format in ("json", "both"):
        json_path = write_json_report(
            findings,
            f"{output}.json"
        )
        print(f"\nJSON report created: {json_path}")

    if args.format in ("html", "both"):
        html_path = write_html_report(
            findings,
            summary,
            f"{output}.html"
        )
        print(f"HTML report created: {html_path}")

    print("\nScan Summary")
    print("------------")
    print(f"Total findings: {summary['total']}")
    print(f"Critical:       {summary['critical']}")
    print(f"High:           {summary['high']}")
    print(f"Medium:         {summary['medium']}")
    print(f"Low:            {summary['low']}")
    print(f"Errors:         {summary['errors']}")

    print("\nAssessment completed.")


if __name__ == "__main__":
    main()
