from api.v1.investigations import _safe_evidence_error, _safe_evidence_filename
from services.pcap_report_pdf import build_investigation_pdf


def test_evidence_api_hides_host_paths_and_agent_credentials():
    message = _safe_evidence_error(
        "Transfer failed at /var/lib/host/capture.pcap from http://user:secret@agent.local; "
        "Authorization: Bearer session-secret token=query-secret C:\\host\\capture.pcap"
    )

    assert message == (
        "Transfer failed at [path] from http://[redacted]@agent.local; "
        "Authorization: [redacted] token=[redacted] [path]"
    )
    assert "secret" not in message
    assert "/var/lib" not in message
    assert "C:\\host" not in message


def test_evidence_filename_is_a_basename_for_legacy_rows():
    assert _safe_evidence_filename("/var/lib/host/capture.pcap") == "capture.pcap"
    assert _safe_evidence_filename(r"C:\\host\\capture.pcap") == "capture.pcap"
    assert _safe_evidence_filename("../") is None


def test_pdf_report_lines_all_fit_on_the_page():
    payload = {
        "severity": {"overall_score": 9, "overall_severity": "high",
                     "top_risk_factors": [{"severity": "high", "title": f"f{n}", "points": 1} for n in range(5)]},
        "iocs": [{"type": "ipv4", "value": f"10.0.0.{n}"} for n in range(40)],
        "cve_matches": [{"cve_id": f"CVE-2020-{n}"} for n in range(40)],
        "artifacts": [{"type": "http_file", "sha256": "a" * 64} for _ in range(40)],
    }
    # Courier 10pt on 14pt leading starting at y=780 leaves room for 54 lines above the page edge.
    assert build_investigation_pdf(payload).count(b") Tj") <= 54
