from __future__ import annotations

import textwrap
from datetime import datetime, timezone

from flaw.core.security import redact_secrets
from flaw.models.bounty import Program
from flaw.models.intelligence import Evidence, Finding


def render_finding_markdown(
    finding: Finding,
    program: Program | None,
    evidence_items: list[Evidence],
    template_name: str = "standard_v1",
) -> tuple[str, str]:
    """Render report Markdown and return (raw_markdown, sanitized_markdown)."""
    prog_label = f"{program.name} (`{program.handle}`)" if program else "Standalone Assessment"
    evidence_lines = (
        "\n".join(
            f"- **{e.title}** (`{e.evidence_type}`) — `{e.file_name}` (`sha256:{e.sha256_hash[:16]}...`, {e.size_bytes} bytes)"
            for e in evidence_items
        )
        or "- No evidence files attached yet."
    )
    refs_lines = "\n".join(f"- {r}" for r in (finding.references_json or [])) or "- N/A"

    if template_name == "executive_summary_v1":
        md = f"""# Executive Vulnerability Brief: {finding.title}

- **Program:** {prog_label}
- **Severity:** {finding.severity.upper()} {f"(CVSS {finding.cvss_score})" if finding.cvss_score is not None else ""}
- **Category:** {finding.vulnerability_type} ({finding.cwe_id or 'CWE pending'})
- **Affected Asset:** `{finding.affected_asset or 'N/A'}`

## Summary
{finding.summary or 'Summary pending.'}

## Business & Security Impact
{finding.impact or 'Impact pending.'}

## Recommended Remediation
{finding.remediation or 'Remediation pending.'}
"""
    else:
        md = f"""# {finding.title}

- **Program:** {prog_label}
- **Severity:** {finding.severity.upper()} {f"| CVSS: {finding.cvss_score} ({finding.cvss_vector})" if finding.cvss_score is not None else ""}
- **Vulnerability Type:** {finding.vulnerability_type}
- **Classification:** {finding.cwe_id or 'CWE-Unspecified'} | {finding.owasp_category or 'OWASP-Unspecified'}
- **Status:** {finding.status}
- **Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}

## Summary
{finding.summary or 'No summary recorded.'}

## Affected Target
- **Asset:** `{finding.affected_asset or 'N/A'}`
- **Endpoint:** `{finding.affected_endpoint or 'N/A'}`
- **Parameter:** `{finding.affected_parameter or 'N/A'}`

## Preconditions
{finding.preconditions or 'None documented.'}

## Steps to Reproduce
{finding.reproduction_steps or 'Steps pending.'}

## Expected vs Actual Behavior
- **Expected Behavior:** {finding.expected_behavior or 'N/A'}
- **Actual Behavior:** {finding.actual_behavior or 'N/A'}

## Root Cause Analysis
{finding.root_cause or 'Root cause analysis pending.'}

## Security Impact
{finding.impact or 'Impact assessment pending.'}

## Evidence References
{evidence_lines}

## Remediation
{finding.remediation or 'Remediation guidance pending.'}

## References
{refs_lines}
"""
    sanitized = redact_secrets(md)
    return md, sanitized


def _pdf_escape(text: str) -> str:
    safe = text.encode("latin-1", "replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def render_markdown_to_pdf_bytes(title: str, markdown_text: str) -> bytes:
    """Generate a standards-compliant multi-page PDF 1.4 binary document using pure Python."""
    wrapped_lines: list[str] = [title, "=" * min(len(title), 72), ""]
    for raw_line in markdown_text.splitlines():
        line = raw_line.rstrip()
        if not line:
            wrapped_lines.append("")
            continue
        for chunk in textwrap.wrap(line, width=88, break_long_words=True, replace_whitespace=False):
            wrapped_lines.append(chunk)

    lines_per_page = 46
    pages = [
        wrapped_lines[i : i + lines_per_page]
        for i in range(0, max(1, len(wrapped_lines)), lines_per_page)
    ]

    objects: list[bytes] = []
    # Object 1: Catalog, Object 2: Pages, Object 3: Font
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")

    page_obj_nums = []
    content_obj_nums = []
    next_num = 4
    for _ in pages:
        page_obj_nums.append(next_num)
        content_obj_nums.append(next_num + 1)
        next_num += 2

    kids = " ".join(f"{n} 0 R" for n in page_obj_nums)
    objects.append(
        f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>\nendobj\n".encode("ascii")
    )
    objects.append(
        b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n"
    )

    for idx, page_lines in enumerate(pages):
        p_num = page_obj_nums[idx]
        c_num = content_obj_nums[idx]
        stream_cmds = ["BT", "/F1 10 Tf", "50 755 Td", "14 TL"]
        for line in page_lines:
            stream_cmds.append(f"({_pdf_escape(line)}) Tj T*")
        stream_cmds.append("ET")
        stream_bytes = ("\n".join(stream_cmds) + "\n").encode("latin-1", "replace")

        objects.append(
            f"{p_num} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {c_num} 0 R >>\nendobj\n".encode(
                "ascii"
            )
        )
        objects.append(
            f"{c_num} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"endstream\nendobj\n"
        )

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    out.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(out)
