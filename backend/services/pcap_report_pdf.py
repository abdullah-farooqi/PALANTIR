"""Investigation report as a multi-page A4 PDF.

Sections follow ISO/IEC 27037 (identify, collect, preserve digital evidence: identification, hashes,
acquisition, handling) and NIST SP 800-86 / 800-61 (analysis method, findings). The report states what
the data shows and what it cannot show. It makes no certification claim.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from io import BytesIO
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

MARKING = "TLP:AMBER"  # distribution limited to the receiving organisation; change before wider sharing
MAX_ROWS = {"evidence": 30, "detections": 50, "iocs": 100, "artifacts": 50, "cves": 50}
SEVERITY_COLOUR = {"critical": "#8b0000", "high": "#c0392b", "medium": "#b9770e", "low": "#1e7e34", "info": "#555555"}
BANDS = "low below 4.0, medium 4.0 to 6.9, high 7.0 to 8.9, critical 9.0 and above (scale 0 to 10)"
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_FONTS = False


def _fonts() -> None:
    global _FONTS
    if not _FONTS:  # embedded, so the file looks the same on every machine
        for name, file in (("Vera", "Vera.ttf"), ("Vera-Bold", "VeraBd.ttf"), ("Vera-Italic", "VeraIt.ttf")):
            pdfmetrics.registerFont(TTFont(name, file))
        pdfmetrics.registerFontFamily("Vera", normal="Vera", bold="Vera-Bold", italic="Vera-Italic", boldItalic="Vera-Bold")
        _FONTS = True


def _t(value: Any) -> str:
    """Text from captured traffic is hostile: no markup, no control characters, nothing the font cannot draw."""
    text = _CONTROL.sub("", "" if value is None else str(value))
    return escape(text.encode("latin-1", "replace").decode("latin-1"))


def _defang(ioc_type: str, value: Any) -> str:
    text = "" if value is None else str(value)
    if ioc_type in ("ipv4", "domain", "url"):  # a report must not hold a live link to an attacker's server
        text = text.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")
    return text


def _stamp(value: Any) -> str:
    if not value:
        return "n/a"
    try:
        return datetime.fromisoformat(str(value)).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except ValueError:
        return str(value)


def _styles() -> dict[str, ParagraphStyle]:
    base = ParagraphStyle("base", fontName="Vera", fontSize=8.5, leading=11.5, alignment=TA_LEFT)
    return {
        "body": base,
        "small": ParagraphStyle("small", parent=base, fontSize=7.5, leading=10),
        "mono": ParagraphStyle("mono", parent=base, fontName="Courier", fontSize=7, leading=9),
        "head": ParagraphStyle("head", parent=base, fontName="Vera-Bold", fontSize=7.5, textColor=colors.white),
        "h1": ParagraphStyle("h1", parent=base, fontName="Vera-Bold", fontSize=18, leading=22, spaceAfter=4),
        "h2": ParagraphStyle("h2", parent=base, fontName="Vera-Bold", fontSize=11.5, leading=15, spaceBefore=12,
                             spaceAfter=5, textColor=colors.HexColor("#1f2d3d")),
    }


class _Numbered(Canvas):
    """Draws "Page x of y" once the page count is known."""

    def __init__(self, *args: Any, footer: str = "", **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._saved: list[dict[str, Any]] = []
        self._footer = footer

    def showPage(self) -> None:
        self._saved.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        total = len(self._saved)
        for state in self._saved:
            self.__dict__.update(state)
            width, _ = A4
            self.setFont("Vera", 7)
            self.setFillColor(colors.HexColor("#444444"))
            self.drawString(18 * mm, 10 * mm, self._footer)
            self.drawRightString(width - 18 * mm, 10 * mm, f"Page {self._pageNumber} of {total}")
            self.drawString(18 * mm, A4[1] - 10 * mm, "PALANTIR  |  Digital Forensic Investigation Report")
            self.drawRightString(width - 18 * mm, A4[1] - 10 * mm, MARKING)
            super().showPage()
        super().save()


def _once(rows: list[dict[str, Any]], key: Any) -> list[dict[str, Any]]:
    """One row per distinct item: an investigation holds many captures, which repeat the same hosts and CVEs."""
    seen: dict[Any, dict[str, Any]] = {}
    for row in rows:
        seen.setdefault(key(row), row)
    return list(seen.values())


def _table(rows: list[list[Any]], widths: list[float], styles: dict[str, ParagraphStyle], *, mono: set[int] = frozenset(),
           header: bool = True, row_height: float | None = None) -> Table:
    cells = []
    for number, row in enumerate(rows):
        style = lambda col: styles["head"] if header and number == 0 else styles["mono" if col in mono else "small"]  # noqa: E731
        cells.append([cell if not isinstance(cell, (str, int, float)) else Paragraph(_t(cell), style(col))
                      for col, cell in enumerate(row)])
    table = Table(cells, colWidths=[w * mm for w in widths], repeatRows=1 if header else 0,
                  rowHeights=[None] + [row_height * mm] * (len(rows) - 1) if row_height else None)
    rules = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#b8c0c8")),
             ("TOPPADDING", (0, 0), (-1, -1), 2.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5)]
    if header:
        rules.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")))
        rules += [("BACKGROUND", (0, n), (-1, n), colors.HexColor("#f3f5f7")) for n in range(2, len(rows), 2)]
    table.setStyle(TableStyle(rules))
    return table


def _facts(pairs: list[tuple[str, Any]], styles: dict[str, ParagraphStyle]) -> Table:
    table = _table([[Paragraph(f"<b>{_t(k)}</b>", styles["small"]), v if isinstance(v, Paragraph) else Paragraph(_t(v), styles["small"])]
                    for k, v in pairs],
                   [48, 126], styles, header=False)
    table.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eaeef2"))]))
    return table


def _hash_state(row: dict[str, Any]) -> str:
    ours, theirs = row.get("sha256"), row.get("collector_sha256")
    if ours and theirs:
        return "Verified: master and host hashes match" if ours == theirs else "MISMATCH: master and host hashes differ"
    return f"Not verified ({row.get('hash_status') or 'no host hash'})"


def _limitations(payload: dict[str, Any]) -> list[str]:
    found: list[str] = []
    evidence = payload.get("evidence") or []
    if not payload.get("severity"):
        found.append("No analysis run completed for this investigation, so no risk score or findings are available.")
    if any(e.get("dropped_packets") for e in evidence):
        total = sum(int(e.get("dropped_packets") or 0) for e in evidence)
        found.append(f"The capturing host reported {total:,} packet(s) dropped while recording; those packets are not in the evidence.")
    if any(e.get("status") not in (None, "complete") for e in evidence):
        found.append("At least one evidence file did not complete transfer or analysis; its content is not in this report.")
    windows = sorted((e["capture_started_at"], e["capture_finished_at"], e.get("id")) for e in evidence
                     if e.get("capture_started_at") and e.get("capture_finished_at"))
    for (_s1, end1, id1), (start2, _e2, id2) in zip(windows, windows[1:]):
        if start2 < end1:  # ISO strings in one timezone sort in time order
            found.append(f"The capture windows of evidence {id1} and {id2} overlap (by design, so nothing falls between them). "
                         "Traffic in the overlap is in both files and is counted in both.")
    analysis = payload.get("analysis") or {}
    found += [str(x) for x in analysis.get("limits") or []]
    found.append("Times come from the capturing host's clock and are shown in UTC. The clock's accuracy was not independently verified.")
    found.append("Findings are signature and threshold matches on captured traffic. An exploit attempt is not proof that a "
                 "system was compromised, and a clean result is not proof that it was not. Encrypted content was not inspected.")
    return found


def build_investigation_pdf(payload: dict[str, Any]) -> bytes:
    _fonts()
    st = _styles()
    inv = payload.get("investigation") or {}
    node = inv.get("node") or {}
    severity = payload.get("severity") or {}
    report_id = f"PALANTIR-INV-{inv.get('id')}"
    generated = _stamp(payload.get("exported_at") or datetime.now(timezone.utc).isoformat())
    out = BytesIO()
    doc = SimpleDocTemplate(out, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm, bottomMargin=18 * mm,
                            title=f"Digital Forensic Investigation Report {report_id}", author="PALANTIR",
                            subject=f"Investigation #{inv.get('id')} on {node.get('hostname') or 'unknown host'}",
                            creator="PALANTIR report generator", keywords=f"{report_id}, {MARKING}")
    story: list[Any] = [Paragraph("Digital Forensic Investigation Report", st["h1"]),
                        Paragraph(f"{_t(report_id)}  |  Generated {_t(generated)}  |  Marking {MARKING}", st["small"]), Spacer(1, 6)]

    # 1. Summary and verdict
    story.append(Paragraph("1. Summary and verdict", st["h2"]))
    label = (severity.get("overall_severity") or "not scored").lower()
    score = severity.get("overall_score")
    verdict = (f'<font color="{SEVERITY_COLOUR.get(label, "#555555")}"><b>{_t(label.upper())}</b></font> '
               f"- risk score {score:.1f} of 10 ({score * 10:.0f} of 100)") if score is not None else "<b>NOT SCORED</b>"
    story.append(Paragraph(verdict, ParagraphStyle("verdict", parent=st["body"], fontSize=11, leading=15)))
    if severity.get("evidence_id"):
        story.append(Paragraph(f"Scored on evidence file {severity['evidence_id']}, the highest-scoring file of this investigation.", st["small"]))
    story.append(Paragraph(f"Bands: {BANDS}. The score weighs CVSS-rated exploit signatures, threat-list matches and traffic "
                           "anomalies, and is raised to the level of any serious finding in section 5.", st["small"]))
    story.append(Spacer(1, 4))
    story.append(_facts([
        ("Investigation", f"#{inv.get('id')} ({inv.get('status')})"), ("Trigger", inv.get("trigger_type")),
        ("Host examined", f"{node.get('hostname') or 'unknown'} (node {node.get('id')})"),
        ("Investigation started", _stamp(inv.get("started_at"))), ("Investigation completed", _stamp(inv.get("completed_at"))),
        ("Evidence files", payload.get("evidence_count", 0)),
        ("Flow / indicator / CVE-match records", f"{payload.get('flows_count', 0):,} / {payload.get('iocs_count', 0):,} / {payload.get('cves_count', 0):,}"),
    ], st))

    # 2. Evidence identification and integrity
    story.append(Paragraph("2. Evidence identification and integrity (ISO/IEC 27037)", st["h2"]))
    evidence = sorted(payload.get("evidence") or [], key=lambda e: (e.get("id") != severity.get("evidence_id"), e.get("status") != "complete", e.get("id") or 0))
    if evidence:
        shown = evidence[:MAX_ROWS["evidence"]]
        rows: list[list[Any]] = [["ID", "File", "Status", "Integrity check", "Packets", "Capture window (UTC)"]]
        spans: list[tuple[str, tuple[int, int], tuple[int, int]]] = []
        for row in shown:
            rows.append([row.get("id"), row.get("file_name") or "no file", row.get("status"), _hash_state(row),
                         f"{row.get('packet_count') or 0:,}",
                         f"{_stamp(row.get('capture_started_at'))[:19]} to {_stamp(row.get('capture_finished_at'))[11:19]}"])
            if row.get("sha256"):
                rows.append([Paragraph(_t(f"SHA-256 {row['sha256']}"), st["mono"])] + [""] * 5)
                spans.append(("SPAN", (0, len(rows) - 1), (-1, len(rows) - 1)))
        table = _table(rows, [10, 42, 17, 38, 18, 49], st)
        table.setStyle(TableStyle(spans))
        story.append(table)
        if len(evidence) > len(shown):
            story.append(Paragraph(f"{len(evidence) - len(shown):,} more evidence rows (including failed or pending transfers) are in the JSON export.", st["small"]))
        story.append(Paragraph("The host and master hashes are computed independently; a file is only trusted when both agree. "
                               "Each evidence file is analysed read-only: results never alter it.", st["small"]))
    else:
        story.append(Paragraph("No evidence files are attached to this investigation.", st["body"]))

    # 3. Handling and chain of custody
    story.append(Paragraph("3. Acquisition, handling and chain of custody", st["h2"]))
    story.append(Paragraph("Acquisition was automatic: the host collector recorded the traffic, the master downloaded the file, "
                           "recomputed its SHA-256 and compared it with the host's value (section 2). Hand-over after export is "
                           "recorded below by the people involved.", st["body"]))
    story.append(Spacer(1, 4))
    story.append(_table([["Date / time (UTC)", "Released by", "Received by", "Purpose", "Signature"]] + [[" "] * 5] * 4,
                        [32, 34, 34, 40, 34], st, row_height=9))

    # 4. Analysis method
    analysis = payload.get("analysis") or {}
    story.append(Paragraph("4. Analysis method", st["h2"]))
    story.append(_facts([
        ("Engine", analysis.get("engine") or "PALANTIR native analysis"),
        ("Analysis completed", _stamp(analysis.get("completed_at"))),
        ("Steps", "flow and session reconstruction, HTTP/DNS/TLS artifact carving, indicator extraction, threat-list and "
                  "reputation lookups, exploit-signature matching, severity scoring"),
        ("Threat sources", ", ".join(analysis.get("intel_sources") or []) or "none recorded"),
    ], st))

    # 5. Findings
    story.append(Paragraph("5. Findings", st["h2"]))
    detections = _once(payload.get("detections") or [], lambda d: (d.get("severity"), d.get("description")))
    if detections:
        story.append(_table([["Severity", "Finding", "Confidence", "MITRE"]] + [
            [d.get("severity"), d.get("description"), d.get("confidence"), d.get("mitre_technique") or "-"]
            for d in detections[:MAX_ROWS["detections"]]], [20, 108, 24, 22], st))
    else:
        story.append(Paragraph("No behavioural or signature detections were raised.", st["body"]))
    factors = sorted((f for f in severity.get("top_risk_factors") or [] if isinstance(f, dict)),
                     key=lambda f: f.get("points") or 0, reverse=True)  # the rows that carry the score come first
    if factors:
        story.append(Paragraph("Score breakdown (points add up to the score out of 100)", st["h2"]))
        story.append(_table([["Severity", "Factor", "Points"]] + [
            [f.get("severity"), f.get("title"), f.get("points")] for f in factors[:15]], [20, 132, 22], st))
    cves = _once(payload.get("cve_matches") or [], lambda c: (c.get("cve_id"), c.get("location")))
    if cves:
        story.append(Paragraph("Exploit and vulnerability signatures", st["h2"]))
        story.append(_table([["CVE", "CVSS", "Severity", "Where"]] + [
            [c.get("cve_id"), c.get("cvss"), c.get("severity"), c.get("location") or "-"] for c in cves[:MAX_ROWS["cves"]]],
            [30, 16, 24, 104], st))
    live = [i for i in payload.get("iocs") or [] if not i.get("allowlisted")]
    live.sort(key=lambda i: not (i.get("threat_intel_match") or {}).get("providers"))  # listed ones win the de-duplication
    live = _once(live, lambda i: (i.get("type"), i.get("value")))
    story.append(Paragraph("Indicators of compromise (defanged)", st["h2"]))
    if live:
        story.append(_table([["Type", "Value", "Threat-intelligence match"]] + [
            [i.get("type"), _defang(i.get("type"), i.get("value")), (i.get("threat_intel_match") or {}).get("description") or "-"]
            for i in live[:MAX_ROWS["iocs"]]], [18, 86, 70], st, mono={1}))
        if len(live) > MAX_ROWS["iocs"]:
            story.append(Paragraph(f"{len(live) - MAX_ROWS['iocs']:,} more indicators are in the JSON export.", st["small"]))
    else:
        story.append(Paragraph("No indicators remain after the allowlist (private, local and configured-safe values are removed).", st["body"]))

    # 6. Artifacts
    artifacts = _once(payload.get("artifacts") or [], lambda a: a.get("sha256"))
    story.append(Paragraph("6. Recovered artifacts (SHA-256)", st["h2"]))
    if artifacts:
        story.append(_table([["Type", "Size (bytes)", "SHA-256"]] + [
            [a.get("type"), f"{a.get('size_bytes') or 0:,}", a.get("sha256")] for a in artifacts[:MAX_ROWS["artifacts"]]],
            [28, 26, 120], st, mono={2}))
        if len(artifacts) > MAX_ROWS["artifacts"]:
            story.append(Paragraph(f"{len(artifacts) - MAX_ROWS['artifacts']:,} more are in the JSON export.", st["small"]))
    else:
        story.append(Paragraph("No files were recovered from the traffic.", st["body"]))

    # 7. Limitations and standards
    story.append(Paragraph("7. Limitations and standards", st["h2"]))
    for item in _limitations(payload):
        story.append(Paragraph(f"- {_t(item)}", st["body"]))
    story.append(Spacer(1, 5))
    story.append(Paragraph(
        "This automated report is structured after ISO/IEC 27037, NIST SP 800-86 and NIST SP 800-61. It is not a certificate of "
        "compliance with any standard. Whether electronic evidence is admissible is for the court: in Pakistan the Prevention of "
        "Electronic Crimes Act 2016, the Qanun-e-Shahadat Order 1984 (Art. 164) and the Electronic Transactions Ordinance 2002 "
        "may apply, and a qualified examiner or counsel should review it first. Verify the file you received against the "
        "SHA-256 supplied with it.", st["small"]))

    doc.build(story, canvasmaker=lambda *a, **k: _Numbered(*a, footer=f"{report_id}  |  {MARKING}  |  Generated {generated}", **k))
    return out.getvalue()
