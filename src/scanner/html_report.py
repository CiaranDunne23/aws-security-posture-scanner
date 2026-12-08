import shutil
from datetime import datetime, timezone
from html import escape
from pathlib import Path


def generate_html_report(findings, summary):
    """
    Generate an HTML security report from scanner findings.
    """

    template_path = (
        Path(__file__).parent
        / "templates"
        / "report.html"
    )

    template = template_path.read_text(encoding="utf-8")

    generated_at = datetime.now(timezone.utc).isoformat()

    summary_cards = ""

    summary_labels = {
        "total": "Total findings",
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "errors": "Errors",
    }

    for key, label in summary_labels.items():
        value = summary.get(key, 0)

        summary_cards += f"""
        <div class="summary-card">
            <div class="label">{escape(label)}</div>
            <div class="value">{value}</div>
        </div>
        """

    findings_html = ""

    for finding in findings:
        severity = escape(finding.severity.upper())
        title = escape(finding.title)
        resource = escape(finding.resource)
        description = escape(finding.description)
        recommendation = escape(finding.recommendation)

        findings_html += f"""
        <article class="finding">
            <div class="finding-header">
                <h3>{title}</h3>
                <span class="severity {severity}">
                    {severity}
                </span>
            </div>

            <p class="resource">
                Service: {escape(finding.service)}
                | Resource: {resource}
            </p>

            <p>{description}</p>

            <div class="recommendation">
                <strong>Recommendation:</strong>
                {recommendation}
            </div>
        </article>
        """

    if not findings_html:
        findings_html = "<p>No security findings detected.</p>"

    return (
        template
        .replace("{{generated_at}}", escape(generated_at))
        .replace("{{summary_cards}}", summary_cards)
        .replace("{{findings_html}}", findings_html)
    )



def write_html_report(findings, summary, output_path):
    """
    Generate and save an HTML security report and its stylesheet.
    """

    report = generate_html_report(findings, summary)

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    path.write_text(report, encoding="utf-8")

    template_css = (
        Path(__file__).parent
        / "templates"
        / "styles.css"
    )

    output_css = path.parent / "styles.css"

    shutil.copy2(template_css, output_css)

    return path
