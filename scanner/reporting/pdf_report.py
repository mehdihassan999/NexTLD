"""Professional PDF security report generator using fpdf2."""

from pathlib import Path
from typing import Any, Dict, List
from fpdf import FPDF, XPos, YPos


def _safe_text(val: Any) -> str:
    """Sanitize text to Latin-1 compatible string for standard PDF fonts."""
    text = str(val if val is not None else "N/A")
    return text.encode("latin-1", errors="replace").decode("latin-1")


class _NexTLDPDF(FPDF):
    def header(self) -> None:
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(40, 60, 100)
        self.cell(
            0, 8,
            "NexTLD - Global Domain Intelligence & Security Platform",
            new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L",
        )
        self.set_draw_color(200, 210, 225)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(3)

    def footer(self) -> None:
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(120, 120, 120)
        self.cell(0, 10, f"Page {self.page_no()}", align="C")


def _section_title(pdf: FPDF, title: str) -> None:
    pdf.ln(3)
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(20, 40, 80)
    pdf.cell(0, 8, _safe_text(title), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_text_color(30, 30, 30)
    pdf.set_font("Helvetica", "", 10)


def _write_block(pdf: FPDF, text: str) -> None:
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, 5, _safe_text(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def generate_domain_report_pdf(assessment: Dict[str, Any], output_path: Path) -> Path:
    """Generate a complete single-domain security assessment PDF report."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    pdf = _NexTLDPDF()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()

    domain = assessment.get("domain", "unknown")
    risk = assessment.get("risk_summary", {})
    findings: List[Dict[str, Any]] = assessment.get("findings", [])

    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 12, _safe_text(f"Security Assessment Report: {domain}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, _safe_text(f"Assessment Timestamp (UTC): {assessment.get('assessed_at', 'N/A')}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.cell(0, 6, _safe_text(f"Overall Risk: {str(risk.get('overall_risk', 'informational')).upper()} (Score: {risk.get('risk_score', 0.0)} / 10.0)"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    _section_title(pdf, "1. Scope & Methodology")
    _write_block(
        pdf,
        "This non-destructive assessment evaluated domain registration intelligence (RDAP), "
        "DNS & DNSSEC configuration, email authentication (SPF, DKIM, DMARC, MTA-STS, TLS-RPT), "
        "and TLS/X.509 certificate posture. Observations distinguish confirmed vulnerabilities "
        "from misconfigurations, informational notes, and inconclusive checks.",
    )

    _section_title(pdf, "2. Executive Summary")
    _write_block(
        pdf,
        f"Total Findings: {len(findings)} | "
        f"Overall Risk Level: {str(risk.get('overall_risk', 'informational')).upper()} | "
        f"Alerts Generated: {len(assessment.get('alerts', []))}",
    )

    _section_title(pdf, "3. Domain Registration Intelligence (RDAP)")
    rdap = assessment.get("rdap", {})
    if rdap.get("success") and rdap.get("parsed"):
        p = rdap["parsed"]
        exp = rdap.get("expiry", {})
        _write_block(
            pdf,
            f"Registrar: {p.get('registrar') or 'N/A'}\n"
            f"Expiration Date: {p.get('expiration_date') or 'N/A'}\n"
            f"Days Remaining: {exp.get('days_remaining')} ({exp.get('expiry_status', 'unknown')})\n"
            f"Nameservers: {', '.join(p.get('nameservers', [])) or 'None'}",
        )
    else:
        _write_block(pdf, f"RDAP lookup unavailable: {rdap.get('error', 'Not run')}")

    _section_title(pdf, "4. DNS & Email Authentication Summary")
    dnssec = assessment.get("dns", {}).get("dnssec", {})
    email = assessment.get("email_auth", {})
    _write_block(
        pdf,
        f"DNSSEC Status: {dnssec.get('validation_status', 'not_run')}\n"
        f"SPF Present: {email.get('spf', {}).get('present', 'N/A')} | "
        f"DMARC Policy: {email.get('dmarc', {}).get('policy', 'N/A')} | "
        f"Email Posture: {email.get('posture_grade', 'N/A')}",
    )

    _section_title(pdf, "5. TLS Certificate Summary")
    tls = assessment.get("tls", {})
    if tls.get("success") and tls.get("certificate"):
        c = tls["certificate"]
        _write_block(
            pdf,
            f"Common Name: {c.get('common_name')}\n"
            f"Issuer: {c.get('issuer')}\n"
            f"Key: {c.get('key_algorithm')} {c.get('key_size')} bits | Sig: {c.get('signature_algorithm')}\n"
            f"Valid Until: {c.get('not_after')} ({c.get('expiry_status')}) | Chain Valid: {c.get('chain_valid')}",
        )
    else:
        _write_block(pdf, f"TLS inspection unavailable: {tls.get('error', 'Not run')}")

    _section_title(pdf, "6. Security Findings & Remediation")
    if not findings:
        _write_block(pdf, "No security findings were generated.")
    else:
        for idx, f in enumerate(findings, 1):
            pdf.set_font("Helvetica", "B", 10)
            _write_block(
                pdf,
                f"{idx}. [{str(f.get('severity', '')).upper()}] {f.get('title')} (Score: {f.get('risk_score')})",
            )
            pdf.set_font("Helvetica", "", 9)
            _write_block(
                pdf,
                f"Category: {f.get('category')} | Verification: {f.get('verification_status')} | Confidence: {f.get('confidence')}\n"
                f"Evidence: {f.get('technical_evidence')}\n"
                f"Remediation: {f.get('remediation')}",
            )
            pdf.ln(2)

    _section_title(pdf, "7. Limitations & Conclusion")
    _write_block(
        pdf,
        "Automated external scans cannot observe internal network controls, private DKIM selectors not "
        "in the tested candidate list, or registry records where RDAP is unavailable. "
        "Prioritize Critical and High findings for immediate remediation.",
    )

    pdf.output(str(output_path))
    return output_path
