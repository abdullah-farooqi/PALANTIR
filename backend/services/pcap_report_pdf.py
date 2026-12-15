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
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import CondPageBreak, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from reportlab.platypus.tableofcontents import TableOfContents

from services.attack_reference import ATTACK

MARKING = "TLP:AMBER"  # FIRST TLP 2.0: need-to-know in the receiving organisation and its clients; change before wider sharing
MAX_ROWS = {"evidence": 30, "factors": 15, "detections": 500, "iocs": 100, "artifacts": 50, "cves": 50, "notes": 200, "pins": 50}
SEVERITY_COLOUR = {"critical": "#8b0000", "high": "#c0392b", "medium": "#b9770e", "low": "#1e7e34", "info": "#555555"}
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITY_COLOUR)}
NAVY = colors.HexColor("#1f2d3d")
ACCENT = colors.HexColor("#2f6f9f")
SHADE = colors.HexColor("#f3f5f7")
LINE = colors.HexColor("#d5dbe1")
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
        "mono": ParagraphStyle("mono", parent=base, fontName="Courier", fontSize=6.5, leading=9),
        "head": ParagraphStyle("head", parent=base, fontName="Vera-Bold", fontSize=7.5, textColor=colors.white),
        "title": ParagraphStyle("title", parent=base, fontName="Vera-Bold", fontSize=22, leading=28, textColor=NAVY),
        "sub": ParagraphStyle("sub", parent=base, fontSize=12, leading=17, textColor=colors.HexColor("#555555")),
        "h1": ParagraphStyle("h1", parent=base, fontName="Vera-Bold", fontSize=13, leading=17, spaceBefore=14,
                             spaceAfter=2, textColor=NAVY),
        "h2": ParagraphStyle("h2", parent=base, fontName="Vera-Bold", fontSize=10, leading=14, spaceBefore=9,
                             spaceAfter=4, textColor=ACCENT),
        "kpi": ParagraphStyle("kpi", parent=base, fontName="Vera-Bold", fontSize=15, leading=19, alignment=TA_CENTER, textColor=NAVY),
        "kpilabel": ParagraphStyle("kpilabel", parent=base, fontSize=7, leading=9, alignment=TA_CENTER,
                                   textColor=colors.HexColor("#5b6773")),
        "item": ParagraphStyle("item", parent=base, leftIndent=10, bulletIndent=1, spaceAfter=3),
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
            if self._pageNumber == 1:  # the cover carries its own title and marking
                self.setFillColor(NAVY)
                self.rect(0, A4[1] - 34 * mm, A4[0], 34 * mm, stroke=0, fill=1)
                self.setFillColor(ACCENT)
                self.rect(0, A4[1] - 36 * mm, A4[0], 2 * mm, stroke=0, fill=1)
                self.setFillColor(colors.white)
                self.setFont("Vera-Bold", 16)
                self.drawString(18 * mm, A4[1] - 19 * mm, "PALANTIR")
                self.setFont("Vera", 9)
                self.drawString(18 * mm, A4[1] - 26 * mm, "Digital forensics and incident response")
                super().showPage()
                continue
            width, _ = A4
            self.setStrokeColor(colors.HexColor("#b8c0c8"))
            self.setLineWidth(0.4)
            self.line(18 * mm, A4[1] - 12 * mm, width - 18 * mm, A4[1] - 12 * mm)
            self.line(18 * mm, 13.5 * mm, width - 18 * mm, 13.5 * mm)
            self.setFont("Vera", 7)
            self.setFillColor(colors.HexColor("#444444"))
            self.drawString(18 * mm, 10 * mm, self._footer)
            self.drawRightString(width - 18 * mm, 10 * mm, f"Page {self._pageNumber} of {total}")
            self.drawString(18 * mm, A4[1] - 10 * mm, "PALANTIR  |  Digital Forensic Investigation Report")
            self.drawRightString(width - 18 * mm, A4[1] - 10 * mm, MARKING)
            super().showPage()
        super().save()


class _Report(SimpleDocTemplate):
    """Feeds the table of contents with the page each heading lands on."""

    def afterFlowable(self, flowable: Any) -> None:
        level = {"h1": 0, "h2": 1}.get(getattr(getattr(flowable, "style", None), "name", ""))
        text = flowable.getPlainText() if level is not None else ""
        if text[:1].isdigit() or text.startswith("Appendix"):
            self.notify("TOCEntry", (level, escape(text), self.page))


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
    rules = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("BOX", (0, 0), (-1, -1), 0.5, LINE),
             ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
             ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5)]
    if row_height:  # a form to be filled in by hand needs its columns drawn
        rules.append(("INNERGRID", (0, 0), (-1, -1), 0.4, LINE))
    if header:
        rules.append(("BACKGROUND", (0, 0), (-1, 0), NAVY))
        rules += [("BACKGROUND", (0, n), (-1, n), SHADE) for n in range(2, len(rows), 2)]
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
        return "Hashes match" if ours == theirs else "MISMATCH"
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
    overlaps = [f"{id1} and {id2}" for (_s1, end1, id1), (start2, _e2, id2) in zip(windows, windows[1:])
                if start2 < end1]  # ISO strings in one timezone sort in time order
    if overlaps:
        pairs = "; ".join(overlaps[:5]) + (f" and {len(overlaps) - 5} more pairs" if len(overlaps) > 5 else "")
        found.append(f"The capture windows of evidence {pairs} overlap (by design, so nothing falls between them). "
                     "Traffic in an overlap is in both files and is counted in both.")
    analysis = payload.get("analysis") or {}
    found += [str(x) for x in analysis.get("limits") or []]
    found.append("Times come from the capturing host's clock and are shown in UTC. The clock's accuracy was not independently verified.")
    found.append("Findings are signature and threshold matches on captured traffic. An exploit attempt is not proof that a "
                 "system was compromised, and a clean result is not proof that it was not. Encrypted content was not inspected.")
    return found


def _heading(story: list[Any], text: str, st: dict[str, ParagraphStyle], level: str = "h1") -> None:
    story.append(CondPageBreak(38 * mm))  # never leave a heading alone at the foot of a page
    story.append(Paragraph(escape(text), st[level]))
    if level == "h1":
        story.append(Table([[""]], colWidths=[174 * mm], rowHeights=[2], spaceAfter=7,
                           style=TableStyle([("LINEABOVE", (0, 0), (-1, 0), 1.2, ACCENT)])))


def _sev(value: Any, st: dict[str, ParagraphStyle]) -> Paragraph:
    label = str(value or "n/a").lower()
    chip = ParagraphStyle("chip", parent=st["small"], fontName="Vera-Bold", fontSize=6.5, leading=9, alignment=TA_CENTER,
                          textColor=colors.white, backColor=colors.HexColor(SEVERITY_COLOUR.get(label, "#555555")))
    return Paragraph(_t(label.upper()), chip)


def _findings(payload: dict[str, Any]) -> list[dict[str, Any]]:
    rows = _once(payload.get("detections") or [], lambda d: (d.get("severity"), d.get("description")))
    return sorted(rows, key=lambda d: SEVERITY_RANK.get(str(d.get("severity")).lower(), len(SEVERITY_RANK)))  # worst first


def _more(story: list[Any], hidden: int, what: str, st: dict[str, ParagraphStyle]) -> None:
    if hidden > 0:
        story.append(Paragraph(f"Not shown here: {hidden:,} {what}. See the JSON export.", st["small"]))


def _cover(story: list[Any], payload: dict[str, Any], report_id: str, generated: str, st: dict[str, ParagraphStyle]) -> None:
    inv = payload.get("investigation") or {}
    node = inv.get("node") or {}
    mark = Table([[Paragraph(f'<font color="#ffc000"><b>{MARKING}</b></font>', st["sub"])]], colWidths=[32 * mm], hAlign="LEFT",
                 style=TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.black), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    story += [Spacer(1, 30 * mm), mark, Spacer(1, 10 * mm),
              Paragraph("Digital Forensic Investigation Report", st["title"]),
              Paragraph(f"Network evidence analysis of host {_t(node.get('hostname') or 'unknown')}", st["sub"]), Spacer(1, 12 * mm),
              _facts([("Report reference", report_id), ("Investigation", f"#{inv.get('id')}"), ("Generated", generated),
                      ("Prepared by", "PALANTIR automated analysis"), ("Distribution", f"{MARKING}: need-to-know within the receiving organisation and its clients")], st),
              Spacer(1, 14 * mm), Paragraph("Review and sign-off", st["sub"]), Spacer(1, 3 * mm),
              _table([["Role", "Name", "Signature", "Date"], ["Examiner", inv.get("assignee") or " ", " ", " "], ["Reviewer", " ", " ", " "]],
                     [34, 56, 56, 28], st, row_height=11),
              PageBreak()]


def _contents(story: list[Any], st: dict[str, ParagraphStyle]) -> None:
    toc = TableOfContents(dotsMinLevel=0)
    toc.levelStyles = [ParagraphStyle("toc1", parent=st["body"], fontName="Vera-Bold", fontSize=9.5, leading=18),
                       ParagraphStyle("toc2", parent=st["body"], leftIndent=14, leading=14)]
    story += [Paragraph("Contents", st["title"]), Spacer(1, 6 * mm), toc, PageBreak()]


def _tiles(pairs: list[tuple[str, int]], st: dict[str, ParagraphStyle]) -> Table:
    return Table([[Paragraph(f"{value:,}", st["kpi"]) for _label, value in pairs],
                  [Paragraph(label, st["kpilabel"]) for label, _value in pairs]],
                 colWidths=[174 / len(pairs) * mm] * len(pairs), spaceBefore=4, spaceAfter=4, style=TableStyle([
                     ("BACKGROUND", (0, 0), (-1, -1), SHADE), ("LINEABOVE", (0, 0), (-1, 0), 2, ACCENT),
                     ("LINEAFTER", (0, 0), (-2, -1), 2, colors.white), ("TOPPADDING", (0, 0), (-1, 0), 7),
                     ("BOTTOMPADDING", (0, 1), (-1, 1), 6)]))


def _severity_chart(findings: list[dict[str, Any]]) -> Drawing:
    counts = [sum(str(d.get("severity")).lower() == name for d in findings) for name in SEVERITY_COLOUR]
    row, left, span = 13, 62, 380
    chart = Drawing(174 * mm, row * len(counts) + 4)
    for index, (name, count) in enumerate(zip(SEVERITY_COLOUR, counts)):
        y = row * (len(counts) - 1 - index) + 4
        width = span * count / max(max(counts), 1)
        chart.add(String(0, y + 1.5, name.capitalize(), fontName="Vera", fontSize=8))
        chart.add(Rect(left, y, span, 9, fillColor=SHADE, strokeColor=None))
        if count:
            chart.add(Rect(left, y, max(width, 2), 9, fillColor=colors.HexColor(SEVERITY_COLOUR[name]), strokeColor=None))
        chart.add(String(left + span + 6, y + 1.5, str(count), fontName="Vera-Bold", fontSize=8))
    return chart


def _capture_period(evidence: list[dict[str, Any]]) -> tuple[str, str]:
    starts = sorted(e["capture_started_at"] for e in evidence if e.get("capture_started_at"))
    ends = sorted(e["capture_finished_at"] for e in evidence if e.get("capture_finished_at"))
    return _stamp(starts[0] if starts else None), _stamp(ends[-1] if ends else None)


def _summary(story: list[Any], payload: dict[str, Any], st: dict[str, ParagraphStyle]) -> None:
    severity = payload.get("severity") or {}
    findings = _findings(payload)
    evidence = payload.get("evidence") or []
    host = ((payload.get("investigation") or {}).get("node") or {}).get("hostname") or "unknown"
    packets = sum(int(e.get("packet_count") or 0) for e in evidence)
    _heading(story, "1. Executive summary", st)
    label = (severity.get("overall_severity") or "not scored").lower()
    score = severity.get("overall_score")
    colour = SEVERITY_COLOUR.get(label, "#555555")
    verdict = (f'Overall severity: <font color="{colour}"><b>{_t(label.upper())}</b></font>, '
               f"risk score {score:.1f} of 10 ({score * 10:.0f} of 100)") if score is not None else "<b>NOT SCORED</b>"
    story.append(Table([[Paragraph(verdict, ParagraphStyle("verdict", parent=st["body"], fontSize=11.5, leading=16))]],
                       colWidths=[174 * mm], spaceAfter=6, style=TableStyle([
                           ("BACKGROUND", (0, 0), (-1, -1), SHADE),
                           ("LINEBEFORE", (0, 0), (0, -1), 4, colors.HexColor(colour)),
                           ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 9)])))
    start, end = _capture_period(evidence)
    period = f" between {start} and {end}" if evidence and start != "n/a" else ""
    scored = f" The score comes from evidence file {severity['evidence_id']}, the highest-scoring file." if severity.get("evidence_id") else ""
    story.append(Paragraph(_t(f"This report covers {len(evidence):,} network capture record(s) from host {host}{period}, "
                              f"holding {packets:,} packets. Analysis raised {len(findings):,} distinct finding(s).{scored}"), st["body"]))
    story.append(_tiles([("Evidence files", payload.get("evidence_count") or 0), ("Packets analysed", packets),
                         ("Findings", len(findings)), ("Indicators", payload.get("iocs_count") or 0),
                         ("Recovered artifacts", len(_once(payload.get("artifacts") or [], lambda a: a.get("sha256"))))], st))
    story.append(Paragraph(f"Bands: {BANDS}. The score weighs CVSS-rated exploit signatures, threat-list matches and traffic "
                           "anomalies, and is raised to the level of any serious finding in section 7.", st["small"]))
    _heading(story, "Findings by severity", st, "h2")
    story.append(_severity_chart(findings))
    _heading(story, "Most serious findings", st, "h2")
    if findings:
        for d in findings[:5]:
            story.append(Paragraph(f"<b>{_t(str(d.get('severity')).upper())}</b>: {_t(d.get('description'))}", st["item"], bulletText="•"))
        story.append(Paragraph("Recommended response actions are in section 8.", st["body"]))
    else:
        story.append(Paragraph("No behavioural or signature detections were raised. See section 9 for what this does not prove.", st["body"]))


def _case(story: list[Any], payload: dict[str, Any], st: dict[str, ParagraphStyle]) -> None:
    inv = payload.get("investigation") or {}
    node = inv.get("node") or {}
    evidence = payload.get("evidence") or []
    interfaces = sorted({str(e["capture_interface"]) for e in evidence if e.get("capture_interface")})
    size = sum(int(e.get("size_bytes") or 0) for e in evidence)
    _heading(story, "2. Scope and case details", st)
    story.append(Paragraph("Objective: identify, preserve and analyse the network traffic recorded on the host below, and report "
                           "signs of attack or misuse. Scope: the capture files listed in section 4 and nothing else. Host disk, "
                           "memory and system logs were not examined.", st["body"]))
    story.append(Spacer(1, 5))
    story.append(_facts([
        ("Investigation", f"#{inv.get('id')} ({inv.get('status')})"), ("Trigger", inv.get("trigger_type")),
        ("Host examined", f"{node.get('hostname') or 'unknown'} (node {node.get('id')})"),
        ("Capture interface", ", ".join(interfaces) or "not recorded"),
        ("Evidence files", payload.get("evidence_count", 0)), ("Evidence volume", f"{size:,} bytes"),
        ("Flow / indicator / CVE-match records", f"{payload.get('flows_count', 0):,} / {payload.get('iocs_count', 0):,} / {payload.get('cves_count', 0):,}"),
        ("Investigation note", inv.get("summary") or "none"),
        ("Case status", str(inv.get("case_status") or "new").replace("_", " ")),
        ("Assigned to", inv.get("assignee") or "nobody"), ("Tags", ", ".join(inv.get("tags") or []) or "none"),
    ], st))
    if payload.get("notes"):
        story += [Spacer(1, 6), Paragraph("Analyst notes", st["sub"]), Spacer(1, 3)]
        story.append(_table([["When", "Author", "Note"]] + [[_stamp(n.get("created_at")), n.get("author") or "unknown", n.get("body")]
                                                         for n in payload["notes"][:MAX_ROWS["notes"]]], [36, 30, 108], st))
    if payload.get("pins"):
        story += [Spacer(1, 6), Paragraph("Pinned evidence", st["sub"]), Spacer(1, 3)]
        story.append(_table([["When", "Pinned by", "Kind", "Finding"]] + [[_stamp(x.get("created_at")), x.get("author") or "unknown", x.get("kind"), x.get("label")]
                                                                         for x in payload["pins"][:MAX_ROWS["pins"]]], [36, 28, 22, 90], st))


def _timeline(story: list[Any], payload: dict[str, Any], st: dict[str, ParagraphStyle]) -> None:
    inv = payload.get("investigation") or {}
    start, end = _capture_period(payload.get("evidence") or [])
    events = [(start, "First capture started"), (end, "Last capture ended"),
              (_stamp(inv.get("started_at")), "Investigation opened"),
              (_stamp(inv.get("completed_at")), "Investigation completed"),
              (_stamp((payload.get("analysis") or {}).get("completed_at")), "Analysis of the scored evidence completed"),
              (_stamp(payload.get("exported_at")), "Report generated")]
    story.append(CondPageBreak(60 * mm))  # a short table reads badly split over two pages
    _heading(story, "3. Timeline", st)
    story.append(_table([["Time (UTC)", "Event"]] + [list(e) for e in sorted(events) if e[0].endswith(" UTC")], [50, 124], st))


def _evidence_rows(payload: dict[str, Any]) -> list[dict[str, Any]]:
    scored = (payload.get("severity") or {}).get("evidence_id")
    return sorted(payload.get("evidence") or [], key=lambda e: (e.get("id") != scored, e.get("status") != "complete", e.get("id") or 0))


def _evidence(story: list[Any], payload: dict[str, Any], st: dict[str, ParagraphStyle]) -> None:
    _heading(story, "4. Evidence identification and integrity (ISO/IEC 27037)", st)
    evidence = _evidence_rows(payload)
    if not evidence:
        story.append(Paragraph("No evidence files are attached to this investigation.", st["body"]))
    else:
        shown = evidence[:MAX_ROWS["evidence"]]
        story.append(Paragraph("The host and master hashes are computed independently; a file is only trusted when both agree. "
                               "Each evidence file is analysed read-only: results never alter it. SHA-256 values are in Appendix A.", st["body"]))
        story.append(Spacer(1, 5))
        story.append(_table([["ID", "File", "Status", "Integrity", "Packets", "Capture window (UTC)"]] + [
            [e.get("id"), e.get("file_name") or "no file", e.get("status"), _hash_state(e), f"{e.get('packet_count') or 0:,}",
             f"{_stamp(e.get('capture_started_at'))[:19]} to {_stamp(e.get('capture_finished_at'))[11:19]}"]
            for e in shown], [11, 69, 18, 20, 17, 39], st, mono={1}))
        _more(story, len(evidence) - len(shown), "further evidence rows (including failed or pending transfers)", st)


def _custody(story: list[Any], payload: dict[str, Any], st: dict[str, ParagraphStyle]) -> None:
    _heading(story, "5. Acquisition, handling and chain of custody", st)
    uploads = [e for e in payload.get("evidence") or [] if e.get("uploaded_by")]
    story.append(Paragraph("Acquisition was automatic: the host collector recorded the traffic, the master downloaded the file, "
                           "recomputed its SHA-256 and compared it with the host's value (section 4). Hand-over after export is "
                           "recorded below by the people involved.", st["body"]))
    for e in uploads:  # these files were not recorded by the collector: say who handed them over, and that nothing earlier is known
        story.append(Paragraph(_t(f"{e.get('file_name')} was uploaded by {e['uploaded_by']} at {_stamp(e.get('uploaded_at'))}. It was recorded elsewhere: "
                                  f"nothing is known of how it was captured or handled before that, and the SHA-256 in section 4 is the master's own."), st["body"]))
    story.append(Spacer(1, 5))
    story.append(_table([["Date / time (UTC)", "Released by", "Received by", "Purpose", "Signature"]] + [[" "] * 5] * 4,
                        [32, 34, 34, 40, 34], st, row_height=9))


def _method(story: list[Any], payload: dict[str, Any], st: dict[str, ParagraphStyle]) -> None:
    analysis = payload.get("analysis") or {}
    _heading(story, "6. Analysis method (NIST SP 800-86)", st)
    story.append(_facts([
        ("Engine", analysis.get("engine") or "PALANTIR native analysis"),
        ("Analysis completed", _stamp(analysis.get("completed_at"))),
        ("Steps", "flow and session reconstruction, HTTP/DNS/TLS artifact carving, indicator extraction, threat-list and "
                  "reputation lookups, exploit-signature matching, severity scoring"),
        ("Threat sources", ", ".join(analysis.get("intel_sources") or []) or "none recorded"),
    ], st))


def _techniques(findings: list[dict[str, Any]]) -> list[tuple[str, str, list[str]]]:
    """(technique, worst severity, finding refs), worst first: the findings arrive already sorted."""
    seen: dict[str, tuple[str, list[str]]] = {}
    for number, d in enumerate(findings, 1):  # all of them: a late finding still needs its action
        if d.get("mitre_technique"):
            seen.setdefault(d["mitre_technique"], (str(d.get("severity")), []))[1].append(f"F-{number:02d}")
    return [(code, worst, refs) for code, (worst, refs) in seen.items()]


def _actions(story: list[Any], payload: dict[str, Any], st: dict[str, ParagraphStyle]) -> None:
    _heading(story, "8. Recommended response actions (NIST SP 800-61)", st)
    findings = _findings(payload)
    listed = any((i.get("threat_intel_match") or {}).get("providers") and not i.get("allowlisted") for i in payload.get("iocs") or [])
    rows = [[worst, ATTACK[code][2], f"{code}: {', '.join(refs[:4])}"]
            for code, worst, refs in _techniques(findings) if code in ATTACK]
    if listed:
        rows.append(["high", "Block the threat-listed indicators in Appendix B and search other hosts for them.", "Appendix B"])
    if not rows and not findings:
        story.append(Paragraph("The findings indicate no response action. Keep the evidence according to your retention policy.", st["body"]))
        return
    story.append(Paragraph("These are standard first steps for each technique observed, in order of severity. An examiner should "
                           "confirm the finding is real and not authorised activity before acting.", st["body"]))
    story.append(Spacer(1, 5))
    rows.sort(key=lambda r: SEVERITY_RANK.get(r[0].lower(), len(SEVERITY_RANK)))
    rows.append(["info", "Preserve the evidence files and this report unchanged and record every hand-over in section 5.", "All"])
    story.append(_table([["Priority", "Action", "Basis"]] + [[_sev(r[0], st), *r[1:]] for r in rows], [20, 116, 38], st))


def _results(story: list[Any], payload: dict[str, Any], st: dict[str, ParagraphStyle]) -> None:
    _heading(story, "7. Findings", st)
    _heading(story, "7.1 Behavioural and signature detections", st, "h2")
    findings = _findings(payload)
    if findings:
        story.append(_table([["Ref", "Severity", "Finding", "Confidence", "MITRE"]] + [
            [f"F-{n:02d}", _sev(d.get("severity"), st), d.get("description"), d.get("confidence"), d.get("mitre_technique") or "-"]
            for n, d in enumerate(findings[:MAX_ROWS["detections"]], 1)], [12, 20, 98, 23, 21], st))
        _more(story, len(findings) - MAX_ROWS["detections"], "further findings", st)
    else:
        story.append(Paragraph("No behavioural or signature detections were raised.", st["body"]))
    techniques = _techniques(findings)
    if techniques:
        _heading(story, "7.2 MITRE ATT&CK technique mapping", st, "h2")
        story.append(_table([["Technique", "Name", "Tactic", "Highest", "Findings"]] + [
            [code, ATTACK.get(code, ("see attack.mitre.org", "-", ""))[0], ATTACK.get(code, ("", "-", ""))[1],
             _sev(worst, st), ", ".join(refs[:8]) + (f" +{len(refs) - 8}" if len(refs) > 8 else "")]
            for code, worst, refs in techniques], [20, 50, 42, 18, 44], st))
    factors = [f for f in (payload.get("severity") or {}).get("top_risk_factors") or [] if isinstance(f, dict)]
    scoring = sorted((f for f in factors if f.get("points")), key=lambda f: f["points"], reverse=True)
    if factors:
        _heading(story, "7.3 Score breakdown (points add up to the score out of 100)", st, "h2")
        if scoring:
            story.append(_table([["Severity", "Factor", "Points"]] + [
                [_sev(f.get("severity"), st), f.get("title"), f.get("points")] for f in scoring[:MAX_ROWS["factors"]]], [20, 138, 16], st))
        _more(story, len(factors) - len(scoring[:MAX_ROWS["factors"]]), "further factor(s), including those adding no points", st)
    cves = _once(payload.get("cve_matches") or [], lambda c: (c.get("cve_id"), c.get("location")))
    if cves:
        _heading(story, "7.4 Exploit and vulnerability signatures", st, "h2")
        story.append(_table([["CVE / signature", "CVSS", "Severity", "Where"]] + [
            [c.get("cve_id"), "-" if c.get("cvss") is None else c.get("cvss"), _sev(c.get("severity"), st), c.get("location") or "-"]
            for c in cves[:MAX_ROWS["cves"]]], [36, 14, 22, 102], st))
        _more(story, len(cves) - MAX_ROWS["cves"], "further signature matches", st)


def _closing(story: list[Any], payload: dict[str, Any], st: dict[str, ParagraphStyle]) -> None:
    _heading(story, "9. Limitations", st)
    for item in _limitations(payload):
        story.append(Paragraph(_t(item), st["item"], bulletText="•"))
    story.append(CondPageBreak(75 * mm))  # keep the standards table and legal note together
    _heading(story, "10. Standards and legal note", st)
    story.append(_table([["Standard", "How this report uses it"],
                         ["ISO/IEC 27037:2012", "Identification, collection and preservation of digital evidence (sections 4 and 5)"],
                         ["NIST SP 800-86", "Collection, examination, analysis and reporting process (sections 6 and 7)"],
                         ["NIST SP 800-61", "Incident response actions (section 8)"],
                         ["MITRE ATT&CK", "Naming of attacker techniques (section 7)"],
                         ["FIRST TLP 2.0", f"Distribution marking {MARKING}"]], [40, 134], st))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        "This automated report is structured after these documents. It is not a certificate of compliance with any standard. "
        "Whether electronic evidence is admissible is for the court: in Pakistan the Prevention of Electronic Crimes Act 2016, "
        "the Qanun-e-Shahadat Order 1984 (Art. 164) and the Electronic Transactions Ordinance 2002 may apply, and a qualified "
        "examiner or counsel should review it first. Verify the file you received against the SHA-256 supplied with it.", st["body"]))


def _appendices(story: list[Any], payload: dict[str, Any], st: dict[str, ParagraphStyle]) -> None:
    story.append(PageBreak())
    _heading(story, "Appendix A. Evidence file hashes (SHA-256)", st)
    hashed = [e for e in _evidence_rows(payload)[:MAX_ROWS["evidence"]] if e.get("sha256")]
    if hashed:
        story.append(_table([["ID", "SHA-256"]] + [[e.get("id"), e.get("sha256")] for e in hashed], [14, 160], st, mono={1}))
    else:
        story.append(Paragraph("No file hashes are recorded.", st["body"]))

    live = [i for i in payload.get("iocs") or [] if not i.get("allowlisted")]
    live.sort(key=lambda i: not (i.get("threat_intel_match") or {}).get("providers"))  # listed ones win the de-duplication
    live = _once(live, lambda i: (i.get("type"), i.get("value")))
    _heading(story, "Appendix B. Indicators of compromise (defanged)", st)
    if live:
        kinds: dict[str, int] = {}
        for i in live:
            kinds[str(i.get("type"))] = kinds.get(str(i.get("type")), 0) + 1
        story.append(Paragraph(_t("Distinct indicators by type: " + ", ".join(f"{k} {n:,}" for k, n in sorted(kinds.items()))), st["body"]))
        story.append(Spacer(1, 5))
        story.append(_table([["Type", "Value", "Threat-intelligence match"]] + [
            [i.get("type"), _defang(i.get("type"), i.get("value")), (i.get("threat_intel_match") or {}).get("description") or "-"]
            for i in live[:MAX_ROWS["iocs"]]], [16, 100, 58], st, mono={1}))
        _more(story, len(live) - MAX_ROWS["iocs"], "further indicators", st)
    else:
        story.append(Paragraph("No indicators remain after the allowlist (private, local and configured-safe values are removed).", st["body"]))

    artifacts = _once(payload.get("artifacts") or [], lambda a: a.get("sha256"))
    _heading(story, "Appendix C. Recovered artifacts (SHA-256)", st)
    if artifacts:
        story.append(_table([["Type", "Size (bytes)", "SHA-256"]] + [
            [a.get("type"), f"{a.get('size_bytes') or 0:,}", a.get("sha256")] for a in artifacts[:MAX_ROWS["artifacts"]]],
            [28, 26, 120], st, mono={2}))
        _more(story, len(artifacts) - MAX_ROWS["artifacts"], "further artifacts", st)
    else:
        story.append(Paragraph("No files were recovered from the traffic.", st["body"]))

    _heading(story, "Appendix D. Terms used", st)
    story.append(_facts([
        ("IOC", "Indicator of compromise: an address, name or hash that can be searched for on other systems."),
        ("Defanged", "Written with hxxp and [.] so it cannot be opened by accident."),
        ("SHA-256", "A fingerprint of a file. Any change to the file changes it."),
        ("CVE / CVSS", "Public identifier of a vulnerability, and its severity score from 0 to 10."),
        ("MITRE ATT&CK", "Public catalogue of attacker techniques (attack.mitre.org)."),
        ("Confidence", "How likely the detector's reading of the traffic is correct. It is separate from severity."),
        (MARKING, "Share on a need-to-know basis within the receiving organisation and its clients."),
    ], st))


def build_investigation_pdf(payload: dict[str, Any]) -> bytes:
    _fonts()
    st = _styles()
    inv = payload.get("investigation") or {}
    report_id = f"PALANTIR-INV-{inv.get('id')}"
    generated = _stamp(payload.get("exported_at") or datetime.now(timezone.utc).isoformat())
    out = BytesIO()
    doc = _Report(out, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm, bottomMargin=18 * mm,
                  title=f"Digital Forensic Investigation Report {report_id}", author="PALANTIR",
                  subject=f"Investigation #{inv.get('id')} on {(inv.get('node') or {}).get('hostname') or 'unknown host'}",
                  creator="PALANTIR report generator", keywords=f"{report_id}, {MARKING}")
    story: list[Any] = []
    _cover(story, payload, report_id, generated, st)
    _contents(story, st)
    _summary(story, payload, st)
    _case(story, payload, st)
    _timeline(story, payload, st)
    _evidence(story, payload, st)
    _custody(story, payload, st)
    _method(story, payload, st)
    _results(story, payload, st)
    _actions(story, payload, st)
    _closing(story, payload, st)
    _appendices(story, payload, st)
    doc.multiBuild(story, canvasmaker=lambda *a, **k: _Numbered(*a, footer=f"{report_id}  |  {MARKING}  |  Generated {generated}", **k))
    return out.getvalue()
