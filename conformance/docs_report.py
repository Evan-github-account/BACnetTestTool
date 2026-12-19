"""Write the three test documents from a results.json summary.

    01_Test_Specification.docx    test scope and the BTL pre-test items (checklist rows) covered
    01a_BTL_Checklist.docx        copy of the BTL Functionality Checklist given as input (if any)
    02_Test_Procedure.docx        test environment, equipment configuration, test steps
    03_Test_Summary_Report.docx   PASS / FAIL of every checklist item and test case
    04_Test_Logs_Evidence.docx    step-by-step log, Wireshark frames, screenshots, file list

The Delta template (header table with Subject / Release Date, DETERMINE block)
is used when available; its body is replaced.

Regenerate the documents of an earlier run (e.g. after adding screenshots):
    python -m conformance.docs_report <run folder> [template.docx]
"""

import json
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor


COLORS = {"PASS": "C6EFCE", "FAIL": "FFC7CE", "ERROR": "FFC7CE", "SKIP": "FFEB9C",
          "MANUAL": "DDEBF7", "NOT RUN": "EDEDED", "N/A": "EDEDED", "INCOMPLETE": "FFEB9C"}
DEFAULT_TEMPLATE_NAMES = ["Delta Template.docx"]
SUBJECTS = {
    "specification": "BACnet / IP Conformance Test Specification",
    "procedure": "BACnet / IP Conformance Test Procedure",
    "summary": "BACnet / IP Conformance Test Summary Report",
    "evidence": "BACnet / IP Conformance Test Logs / Evidence",
}


# --------------------------------------------------------------------------- #
# docx helpers
# --------------------------------------------------------------------------- #


def _new_document(template: Optional[str], subject: str):
    if template and Path(template).is_file():
        doc = Document(template)
        body = doc.element.body
        for child in list(body):
            if child.tag != qn("w:sectPr"):
                body.remove(child)
        # embedded attachments / pictures of the template body are orphans now
        # (the header logo belongs to the header part and is kept)
        for rid, rel in list(doc.part.rels.items()):
            if rel.reltype.endswith(("/package", "/oleObject", "/image")):
                del doc.part.rels[rid]
        _fill_header(doc, subject)
    else:
        doc = Document()
        sec = doc.sections[0]
        sec.page_width, sec.page_height = Cm(21.0), Cm(29.7)
        for side in ("left_margin", "right_margin"):
            setattr(sec, side, Cm(1.9))
        doc.sections[0].header.paragraphs[0].text = subject
    style = doc.styles["Normal"]
    style.font.name = "Arial"
    style.font.size = Pt(10)
    return doc


def _fill_header(doc, subject: str) -> None:
    today = time.strftime("%b / %d / %Y")
    for section in doc.sections:
        for table in section.header.tables:
            for row in table.rows:
                seen = set()
                for cell in row.cells:
                    if id(cell._tc) in seen:
                        continue
                    seen.add(id(cell._tc))
                    text = cell.text
                    if "Conformance Test" in text:
                        _set_cell_text(cell, subject)
                    elif "/ 20" in text and "Page" not in text:
                        _set_cell_text(cell, today)


def _set_cell_text(cell, text: str) -> None:
    paragraph = cell.paragraphs[0]
    runs = paragraph.runs
    if runs:
        runs[0].text = text
        for run in runs[1:]:
            run.text = ""
    else:
        paragraph.add_run(text)


def _shade(cell, color: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), color)
    tc_pr.append(shd)


def _has_style(doc, name: str) -> bool:
    return any(st.name == name for st in doc.styles)


def _heading(doc, text: str, level: int = 1):
    if _has_style(doc, f"Heading {level}"):
        return doc.add_heading(text, level)
    else:  # the Delta template has Heading 1 and 3 only
        p = doc.add_paragraph()
        run = p.add_run(text)
        run.bold = True
        run.font.size = Pt(16 - 2 * level)
        return p


def _para(doc, text: str = "", bold: bool = False, size: Optional[float] = None, color: Optional[str] = None):
    p = doc.add_paragraph()
    run = p.add_run(text)
    run.bold = bold
    if size:
        run.font.size = Pt(size)
    if color:
        run.font.color.rgb = RGBColor.from_string(color)
    return p


TOOL_DESCRIPTION = "BACnet Test Tool is a Python script built on the bacpypes3 library."
TOOL_REFERENCE = "BACnet Test Tool (a Python script built on bacpypes3)"


def _report_versions(doc, summary: Dict[str, Any]) -> None:
    _para(doc, TOOL_DESCRIPTION, size=9)


def _bullets(doc, lines: Sequence[str], numbered: bool = False) -> None:
    style = "List Number" if numbered else "List Bullet"
    for n, line in enumerate(lines, 1):
        if _has_style(doc, style):
            doc.add_paragraph(line, style=style)
        else:
            doc.add_paragraph(f"{n}. {line}" if numbered else f"• {line}")


def _table(doc, headers: Sequence[str], rows: Sequence[Sequence[Any]], widths: Optional[Sequence[float]] = None,
           verdict_col: Optional[int] = None, size: float = 8.5, listing_col: Optional[int] = None):
    table = doc.add_table(rows=1, cols=len(headers))
    try:
        table.style = "Table Grid"
    except Exception:
        pass
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, head in enumerate(headers):
        cell = table.rows[0].cells[i]
        cell.text = ""
        run = cell.paragraphs[0].add_run(str(head))
        run.bold = True
        run.font.size = Pt(size)
        _shade(cell, "D9D9D9")
    for row in rows:
        cells = table.add_row().cells
        for i, value in enumerate(row):
            cells[i].text = ""
            if i == listing_col and isinstance(value, list):
                for part in value:
                    run = cells[i].paragraphs[0].add_run(part["text"])
                    run.font.size = Pt(size)
                    alignment = part.get("vertical_align", "baseline")
                    if alignment == "subscript":
                        run.font.subscript = True
                    else:
                        run.font.superscript = alignment == "superscript"
            else:
                run = cells[i].paragraphs[0].add_run("" if value is None else str(value))
                run.font.size = Pt(size)
            if verdict_col is not None and i == verdict_col:
                run.bold = True
                _shade(cells[i], COLORS.get(str(value), "FFFFFF"))
    if widths:
        for row in table.rows:
            for i, width in enumerate(widths):
                row.cells[i].width = Cm(width)
    doc.add_paragraph()
    return table


def _kv_table(doc, data: Dict[str, Any], widths=(5.5, 11.5)) -> None:
    _table(doc, ["Item", "Value"], [(k, v) for k, v in data.items()], widths)


def _determine(doc, overall: str, tester: str) -> None:
    doc.add_paragraph()
    _para(doc, "DETERMINE:", bold=True)
    p = doc.add_paragraph()
    for label in ("PASS", "FAIL", "INCOMPLETE"):
        box = p.add_run(("☒" if overall == label else "☐") + " ")
        box.font.name = "Segoe UI Symbol"
        box.font.size = Pt(13)
        text = p.add_run(f"{label}            ")
        text.bold = True
    doc.add_paragraph()
    _para(doc, f"Tested By:  {tester}")
    _para(doc, "Reviewed by:  ")
    _para(doc, "Approval by:  ")


def _page_break(doc) -> None:
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


def _fmt_time(epoch: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(epoch)) if epoch else "-"


def _duration(r: Dict[str, Any]) -> str:
    return f"{max(0.0, r['end'] - r['start']):.1f} s" if r.get("end") else "-"


def _remarks(r: Dict[str, Any]) -> str:
    rerun = f"Re-run {r['rerun']}" if r.get("rerun") else ""
    basis = r.get("result_basis", "")
    latest = f"Latest attempt: {r['latest_verdict']}" if r.get("latest_verdict") else ""
    return "; ".join(t for t in (rerun, basis, latest, r.get("reason", "")) if t)


def _reruns_section(doc, summary: Dict[str, Any], number: int) -> None:
    reruns = summary.get("reruns") or []
    if not reruns:
        return
    _heading(doc, f"{number}. Re-runs", 1)
    doc.add_paragraph("A PASS from the original run or any completed re-run is retained. Otherwise the latest "
                      "completed attempt is used; aborted re-runs do not replace results. All attempts, including "
                      "later failures, are retained in results.json. Safety restoration is evaluated separately.")
    _table(doc, ["Date", "Test case(s) and result", "Capture"],
           [(x["date"],
             ("ABORTED: " if x.get("aborted") else "") +
             (", ".join(f"{t} {v}" for t, v in x.get("verdicts", {}).items()) or ", ".join(x["tests"])) +
             ("; previous: " + ", ".join(f"{r['test_id']} {r['verdict']}" for r in x.get("previous_results", []))
              if x.get("previous_results") else ""),
             x.get("pcap") or x.get("wire_note") or "-") for x in reruns], (3.5, 9.0, 4.5), size=8)


def _iut_rows(summary: Dict[str, Any]) -> Dict[str, Any]:
    iut = summary["iut"]
    rows = {"IUT address": iut["address"], "Device instance": iut.get("device_id")}
    rows.update({k: v for k, v in iut.get("checklist_info", {}).items() if v})
    rows.update(iut.get("properties", {}))
    if iut.get("i_am"):
        i_am = iut["i_am"]
        rows["I-Am"] = (f"vendor {i_am.get('vendor_id')}, max APDU {i_am.get('max_apdu')}, "
                        f"segmentation {i_am.get('segmentation')}")
    return rows


# --------------------------------------------------------------------------- #
# 1. Test Specification
# --------------------------------------------------------------------------- #


def _items_text(r: Dict[str, Any]) -> str:
    return "; ".join(f"{s} / {o}" for s, o in r["items"]) or "(setup / prerequisite)"


def _supported(row: Dict[str, Any]) -> bool:
    return "X" in str(row.get("support", "")).upper()


def write_specification(summary: Dict[str, Any], path: Path, template: Optional[str],
                        checklist_copy: Optional[str] = None) -> Path:
    doc = _new_document(template, SUBJECTS["specification"])
    _para(doc, "Test Specification", bold=True, size=16)
    _report_versions(doc, summary)
    info = summary["iut"].get("checklist_info", {})
    results = summary["results"]
    coverage = summary.get("coverage", [])
    supported = [c for c in coverage if _supported(c)]

    _heading(doc, "1. Scope", 1)
    doc.add_paragraph(
        "This specification defines the scope of the BACnet pre-test performed before formal BTL "
        "certification. The scope is the set of items marked as supported (X / XX) in the BTL Functionality "
        "Checklist of the IUT. Each supported item is mapped to one or more automated test cases of the "
        f"{TOOL_REFERENCE}; supported items without an automated test case are listed as MANUAL and must be "
        "verified by hand.")
    _kv_table(doc, {
        "Product": " ".join(v for v in (info.get("Vendor Name"), info.get("Product Name")) if v) or "-",
        **{k: v for k, v in info.items() if v and k not in ("Vendor Name", "Product Name")},
        "IUT address / device": f"{summary['iut']['address']} / device {summary['iut'].get('device_id')}",
        "BTL Functionality Checklist": Path(summary.get("checklist_file") or "").name or "(not loaded)",
        "Checklist items (total / supported)": f"{len(coverage)} / {len(supported)}" if coverage else "-",
        "Automated test cases in scope": len(results),
        "Supported items verified manually": sum(1 for c in supported if c["verdict"] == "MANUAL"),
    })
    if checklist_copy:
        _para(doc, f"Attachment: {Path(checklist_copy).name} (copy of the BTL Functionality Checklist).", size=9)

    if supported:
        _heading(doc, "2. BTL Pre-Test Items", 1)
        doc.add_paragraph("Supported items of the BTL Functionality Checklist and the test case(s) that cover them.")
        rows = [(c["section"], c["option"], c.get("listing_runs") or c["listing"], c["support"],
                 ", ".join(c["tests"]) or ("MANUAL" if c["verdict"] == "MANUAL" else "-"))
                for c in supported]
        _table(doc, ["Section", "Option", "Listing", "Support", "Test case"], rows,
               (4.3, 6.4, 1.3, 1.2, 3.8), size=8, listing_col=2)
        unsupported = [c for c in coverage if not _supported(c)]
        if unsupported:
            _para(doc, f"Out of scope: {len(unsupported)} checklist item(s) not marked as supported.", size=9)

    _heading(doc, f"{3 if supported else 2}. Test Cases", 1)
    _table(doc, ["Test case", "Title", "BTL checklist item(s)", "Purpose"],
           [(r["test_id"], r["title"], _items_text(r), r["purpose"]) for r in results],
           (2.0, 4.0, 5.0, 6.0), size=8)
    _para(doc, "Pass criteria", bold=True)
    doc.add_paragraph(
        "A step passes when the decoded BACnet response matches the expected result AND the Wireshark capture "
        "confirms it on the wire (frames, application tags, presence / absence of responses). A test case "
        "passes when all its steps pass; a checklist item passes when all its test cases pass.")
    doc.save(path)
    return path


# --------------------------------------------------------------------------- #
# 2. Test Procedure
# --------------------------------------------------------------------------- #


def write_procedure(summary: Dict[str, Any], path: Path, template: Optional[str]) -> Path:
    doc = _new_document(template, SUBJECTS["procedure"])
    _para(doc, "Test Project / Test Procedure", bold=True, size=16)
    _report_versions(doc, summary)
    _heading(doc, "1. Purpose", 1)
    doc.add_paragraph(
        "This document describes the test environment, equipment configuration, and execution process used "
        "for BACnet pre-testing. The purpose of the testing is to verify BACnet communication functionality "
        "prior to formal BTL certification testing. The test cases are derived from the items marked as "
        "supported in the BTL Functionality Checklist (Test Specification) and are executed automatically by "
        f"the {TOOL_REFERENCE}; all traffic is captured with Wireshark (dumpcap) and every step is verified "
        "both from the decoded BACnet response and from the captured frames.")

    _heading(doc, "2. Test Environment", 1)
    env = dict(summary["environment"])
    env["Test date"] = summary["date"]
    _kv_table(doc, env)
    _para(doc, "Network setup", bold=True)
    doc.add_paragraph(
        f"Test PC ({env.get('Local BACnet address') or 'local address'})  ⇄  Ethernet (BACnet/IP, UDP "
        f"{summary['iut']['address'].rsplit(':', 1)[-1]})  ⇄  IUT ({summary['iut']['address']}). "
        "Wireshark captures on the interface that carries the IUT traffic; the capture filter is "
        f"'{summary.get('capture_filter') or 'udp portrange 47808-47823'}'.")

    _heading(doc, "3. Equipment Configuration (IUT)", 1)
    _kv_table(doc, _iut_rows(summary))
    if summary["iut"].get("objects"):
        _para(doc, "Object database of the IUT", bold=True)
        _table(doc, ["Object identifier", "Object name"], summary["iut"]["objects"], (7, 10))

    _heading(doc, "4. Test Configuration", 1)
    cfg = {k: (", ".join(v) if isinstance(v, list) else v) for k, v in summary["config"].items()}
    _kv_table(doc, cfg)

    _heading(doc, "5. Test Cases and Steps", 1)
    rows = [(r["test_id"], r["title"], _items_text(r)) for r in summary["results"]]
    _table(doc, ["Test case", "Title", "BTL checklist item(s)"], rows, (2.3, 6.2, 8.5))
    for r in summary["results"]:
        _heading(doc, f"{r['test_id']}  {r['title']}", 2)
        if r["items"]:
            _para(doc, "Checklist item(s): " + "; ".join(f"{s} / {o}" for s, o in r["items"]), size=9)
        _para(doc, "Purpose: " + r["purpose"], size=9)
        _para(doc, "Procedure:", bold=True, size=9)
        _bullets(doc, r["procedure"], numbered=True)
        if r["steps"]:
            _para(doc, "Detailed steps and pass criteria:", bold=True, size=9)
            _table(doc, ["#", "Action", "Expected result", "Wire (Wireshark) check"],
                   [(n, s["description"], s["expected"], "; ".join(w["description"] for w in s["wire"]))
                    for n, s in enumerate(r["steps"], 1)], (0.8, 6.5, 5, 4.7), size=8)
    _determine(doc, summary["overall"], summary.get("tester", ""))
    doc.save(path)
    return path


# --------------------------------------------------------------------------- #
# 3. Test Summary Report
# --------------------------------------------------------------------------- #


def write_summary(summary: Dict[str, Any], path: Path, template: Optional[str]) -> Path:
    doc = _new_document(template, SUBJECTS["summary"])
    _para(doc, "Test Summary Report", bold=True, size=16)
    results = summary["results"]
    counts = summary["counts"]
    color = "00B050" if summary["overall"] == "PASS" else "C00000"
    not_passed = sum(1 for r in results if r["verdict"] in ("FAIL", "ERROR"))
    _para(doc, f"Overall result: {summary['overall']} ({not_passed} failed / {len(results)} test cases)",
          bold=True, size=14, color=color)
    coverage = [c for c in summary.get("coverage", []) if _supported(c)]
    if summary.get("coverage"):
        executed_ids = {r["test_id"] for r in results if r["verdict"] != "SKIP"}
        untested = sum(1 for c in coverage if not executed_ids.intersection(c.get("tests", [])))
        _para(doc, f"Supported checklist items not tested: {untested} / {len(coverage)}", bold=True)
    else:
        _para(doc, "Supported checklist items not tested: unavailable (no checklist coverage)", bold=True)
    _report_versions(doc, summary)
    if summary.get("reruns"):
        _para(doc, "Result policy: PASS in any completed attempt is retained; this does not imply the latest "
              "attempt passed. Later failures remain in Re-runs. Safety restoration is evaluated separately.")
    if summary["overall"] == "INCOMPLETE":
        _para(doc, "INCOMPLETE: no test completed successfully or required test evidence is incomplete.",
              bold=True, color="C00000")
    if summary.get("legacy_completeness_unknown"):
        _para(doc, "Legacy results do not record the complete selected-test scope; completeness cannot be verified.",
              color="C00000")
    if summary.get("safety_warnings"):
        _para(doc, "SAFETY WARNING: restoration could not be verified; testing stopped. Inspect the device and safety backup.",
              bold=True, color="C00000")
        for warning in summary["safety_warnings"]:
            _para(doc, warning, color="C00000")
    if summary.get("prior_safety_warnings"):
        _para(doc, f"Earlier safety records still unresolved: {len(summary['prior_safety_warnings'])}. "
              "Verify device recovery; see Test Logs / Evidence for details.",
              bold=True, color="C00000")
    if summary.get("resolved_safety_records"):
        _para(doc, f"RECOVERED: {len(summary['resolved_safety_records'])} earlier safety records have matching "
              "successful restoration or DCC communication verification in a later run. See Test Logs / Evidence.",
              bold=True, color="00B050")
    if summary.get("missing_tests"):
        _para(doc, "Selected tests not run: " + ", ".join(summary["missing_tests"]), color="C00000")
    if summary.get("retry_warning"):
        _para(doc, "Retry warning: " + summary["retry_warning"], color="C00000")
    missing_wire = [r["test_id"] for r in results if r.get("wire_complete") is False]
    if missing_wire:
        _para(doc, "Packet evidence unavailable or unverified: " + ", ".join(missing_wire), color="C00000")

    _heading(doc, "1. Overview", 1)
    info = summary["iut"].get("checklist_info", {})
    _kv_table(doc, {
        "Product": " ".join(v for v in (info.get("Vendor Name"), info.get("Product Name")) if v) or "-",
        "IUT address / device": f"{summary['iut']['address']} / device {summary['iut'].get('device_id')}",
        "Test period": f"{_fmt_time(summary['start'])}  -  {_fmt_time(summary['end'])}",
        "Tool": TOOL_REFERENCE,
        "Test cases executed": sum(1 for r in results if r["verdict"] != "SKIP"),
        "Passed": counts.get("PASS", 0),
        "Failed": counts.get("FAIL", 0),
        "Error": counts.get("ERROR", 0),
        "Skipped": counts.get("SKIP", 0),
        "Incomplete": counts.get("INCOMPLETE", 0),
        "Tested by": summary.get("tester", ""),
    })
    if summary.get("wire_note"):
        _para(doc, "Note: " + summary["wire_note"], color="C00000")

    if coverage:
        _heading(doc, "2. BTL Checklist Results", 1)
        doc.add_paragraph("Every item marked as supported in the BTL Functionality Checklist with the result of "
                          "the test case(s) that verify it. MANUAL = no automated test, verify by hand.")
        rows = [(c["section"], c["option"], c.get("listing_runs") or c["listing"],
                 c["support"], ", ".join(c["tests"]) or "-", c["verdict"])
                for c in coverage]
        _table(doc, ["Section", "Option", "Listing", "Support", "Test case", "Result"], rows,
               (4.3, 6.4, 1.3, 1.2, 2.2, 1.6), verdict_col=5, size=8, listing_col=2)

    _heading(doc, "3. Test Case Results", 1)
    _table(doc, ["Test case", "Title", "Steps", "Duration", "Result", "Remarks"],
           [(r["test_id"], r["title"], len(r["steps"]), _duration(r), r["verdict"], _remarks(r))
            for r in results], (2.0, 5.5, 1.1, 1.5, 1.5, 5.4), verdict_col=4, size=8)
    _reruns_section(doc, summary, 4)

    failed = [r for r in results if r["verdict"] in ("FAIL", "ERROR")]
    if failed:
        _heading(doc, f"{5 if summary.get('reruns') else 4}. Failed Test Cases", 1)
        for r in failed:
            _para(doc, f"{r['test_id']}  {r['title']}", bold=True)
            for n, s in enumerate(r["steps"], 1):
                if s["final"] in ("FAIL", "ERROR"):
                    wire_fail = "; ".join(f"{w['description']}: {w['detail']}" for w in s["wire"] if w["verdict"] == "FAIL")
                    doc.add_paragraph(f"Step {n}: {s['description']} - expected: {s['expected']}; "
                                      f"actual: {s['actual']}" + (f"; wire: {wire_fail}" if wire_fail else ""))
            if r.get("reason") and not any(s["final"] in ("FAIL", "ERROR") for s in r["steps"]):
                doc.add_paragraph(r["reason"])
            if r.get("pcap"):
                _para(doc, f"Evidence: {r['pcap']}", size=8)
    incomplete = [r for r in results if r["verdict"] == "INCOMPLETE"]
    if incomplete:
        section = 4 + bool(summary.get("reruns")) + bool(failed)
        _heading(doc, f"{section}. Incomplete Test Cases", 1)
        for r in incomplete:
            _para(doc, f"{r['test_id']}  {r['title']}", bold=True)
            if r.get("reason"):
                doc.add_paragraph("Reason: " + r["reason"])
            details = False
            for n, s in enumerate(r.get("steps", []), 1):
                skipped_wire = [w for w in s.get("wire", []) if w.get("verdict") == "SKIP"]
                if s.get("final") in ("SKIP", "INCOMPLETE") or skipped_wire:
                    wire_detail = "; ".join(f"{w.get('description', 'Wire check')}: {w.get('detail') or 'not verified'}"
                                            for w in skipped_wire)
                    doc.add_paragraph(f"Step {n}: {s.get('description', '')} - "
                                      f"{s.get('actual') or 'not completed'}" +
                                      (f"; wire: {wire_detail}" if wire_detail else ""))
                    details = True
            if not r.get("reason") and not details:
                reason = ("Packet evidence unavailable or could not be saved"
                          if r.get("wire_complete") is False else "Reason not recorded")
                doc.add_paragraph("Reason: " + reason)
            if r.get("pcap"):
                _para(doc, f"Evidence: {r['pcap']}", size=8)
    _determine(doc, summary["overall"], summary.get("tester", ""))
    doc.save(path)
    return path


# --------------------------------------------------------------------------- #
# 4. Test Logs / Evidence
# --------------------------------------------------------------------------- #


def _picture(doc, path: Path) -> None:
    doc.add_picture(str(path), width=Cm(16.5))
    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER


def write_evidence(summary: Dict[str, Any], path: Path, template: Optional[str], run_dir: Path) -> Path:
    pictures = summary.get("include_screenshots", True)  # False: no screenshot pictures nor file entries
    doc = _new_document(template, SUBJECTS["evidence"])
    _para(doc, "Test Logs / Evidence", bold=True, size=16)
    _report_versions(doc, summary)

    _heading(doc, "1. Evidence Files", 1)
    files = []

    def add_file(rel: str, what: str, required: bool = True) -> None:
        file = run_dir / rel
        if file.is_file():
            files.append((rel, what, f"{file.stat().st_size / 1024:.1f} KB"))
        elif required:
            files.append((rel, what, "Missing"))

    for rel, what in (("pcap/session.pcapng", "Wireshark capture of the whole session"),
                      ("pcap/session_decoded.txt", "Decoded capture (tshark -V, BVLC/NPDU/APDU)"),
                      ("logs/tool_log.txt", "Tool execution log"),
                      ("results.json", "Machine-readable results")):
        add_file(rel, what, required=False)
    backups = [summary.get("safety_backup")] + [x.get("safety_backup") for x in summary.get("reruns", [])]
    for rel in dict.fromkeys(x for x in backups if x):
        add_file(rel, "Pre-write safety backup and restoration status", required=False)
    if summary.get("safety_warnings"):
        _para(doc, "SAFETY WARNING: restoration was not verified. Inspect the device and safety backup.",
              bold=True, color="C00000")
        for warning in summary["safety_warnings"]:
            _para(doc, warning, color="C00000")
    for warning in dict.fromkeys(summary.get("prior_safety_warnings", [])):
        _para(doc, "UNRESOLVED: " + warning, color="C00000")
    for recovery in summary.get("resolved_safety_records", []):
        _para(doc, f"RECOVERED: {recovery['record']}\n"
              f"Verified by: {recovery['verified_by']} ({recovery.get('test_id', '')})",
              color="00B050")
    if any("DCC" in recovery["record"] for recovery in summary.get("resolved_safety_records", [])):
        _para(doc, "DCC recovery verifies ENABLE and communication only; the original communication state is unknown.")
    for x in summary.get("reruns") or []:
        for rel, what in ((x.get("pcap"), f"Wireshark capture of the re-run {x['date']}"),
                          (x.get("pcap", "").replace(".pcapng", "_decoded.txt"), f"Decoded capture of the re-run {x['date']}")):
            if rel:
                add_file(rel, what, required=False)
    for r in summary["results"]:
        if r.get("pcap"):
            add_file(r["pcap"], f"Wireshark capture of {r['test_id']}")
        if pictures and r.get("screenshot"):
            add_file(r["screenshot"], f"Screenshot of {r['test_id']}")
    for x in summary.get("reruns") or []:
        for r in x.get("previous_results", []) + x.get("attempt_results", []):
            if r.get("pcap"):
                add_file(r["pcap"], f"Attempt capture of {r['test_id']} ({r['verdict']})")
            if pictures and r.get("screenshot"):
                add_file(r["screenshot"], f"Attempt screenshot of {r['test_id']} ({r['verdict']})")
    _table(doc, ["File (relative to the run folder)", "Content", "Size"], files, (7, 8, 2))
    doc.add_paragraph(f"Run folder: {run_dir}")

    _heading(doc, "2. Test Case Logs", 1)
    for r in summary["results"]:
        _heading(doc, f"{r['test_id']}  {r['title']}  -  {r['verdict']}", 2)
        _para(doc, ("Re-run. " if r.get("rerun") else "") + f"Start {_fmt_time(r['start'])}, duration {_duration(r)}"
                   + (f", capture: {r['pcap']}" if r.get("pcap") else "")
                   + (f". Remarks: {r['reason']}" if r.get("reason") else ""), size=8.5)
        if r["steps"]:
            rows = []
            for n, s in enumerate(r["steps"], 1):
                wire = "\n".join(f"[{w['verdict']}] {w['description']}: {w['detail']}" for w in s["wire"])
                actual = s["actual"] + ("\n" + "\n".join(s["notes"]) if s.get("notes") else "")
                rows.append((n, s["description"], s["expected"], actual, wire, s["final"]))
            _table(doc, ["#", "Step", "Expected", "Actual (tool)", "Wireshark evidence", "Result"], rows,
                   (0.7, 3.6, 3, 3.9, 4.6, 1.3), verdict_col=5, size=7.5)
        frames = [f for s in r["steps"] for f in s.get("frames", [])]
        unique = list(dict.fromkeys(tuple(f) for f in frames))
        if unique:
            _para(doc, f"Captured frames ({len(unique)}{', first 80 shown' if len(unique) > 80 else ''}):", bold=True, size=8.5)
            _table(doc, ["No.", "Time", "Source", "Destination", "Info"], unique[:80], (1.1, 2.2, 3.2, 3.2, 7.4), size=7)
        shot = r.get("screenshot")
        if pictures and shot and (run_dir / shot).is_file():
            _para(doc, "Screenshot:", bold=True, size=8.5)
            _picture(doc, run_dir / shot)

    linked = {r.get("screenshot") for r in summary["results"]}
    extra = [p for p in sorted((run_dir / "screenshots").glob("*.png"))
             if str(p.relative_to(run_dir)).replace("\\", "/") not in {str(s).replace("\\", "/") for s in linked if s}]
    if pictures and extra:
        _heading(doc, "3. Additional Screenshots", 1)
        for p in extra:
            _para(doc, p.name, bold=True, size=9)
            _picture(doc, p)

    log = run_dir / "logs" / "tool_log.txt"
    if log.is_file():
        _page_break(doc)
        _heading(doc, "Appendix: Tool Execution Log", 1)
        lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
        if len(lines) > 4000:
            lines = lines[:4000] + [f"... {len(lines) - 4000} more lines in logs/tool_log.txt"]
        p = doc.add_paragraph()
        run = p.add_run("\n".join(lines))
        run.font.name = "Consolas"
        run.font.size = Pt(7)
    _determine(doc, summary["overall"], summary.get("tester", ""))
    doc.save(path)
    return path


# --------------------------------------------------------------------------- #


TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"


def find_template(*folders: Optional[Path]) -> Optional[str]:
    """The Delta template: the bundled one first, then the given folders."""
    for folder in (TEMPLATE_DIR,) + folders:
        for name in DEFAULT_TEMPLATE_NAMES:
            if folder and Path(folder, name).is_file():
                return str(Path(folder, name))
    return None


def write_all(summary: Dict[str, Any], run_dir: Path, template: Optional[str] = None) -> Dict[str, str]:
    from .engine import overall_verdict

    summary = dict(summary)
    if "planned_tests" not in summary:
        summary["legacy_completeness_unknown"] = True
    results = [dict(r, wire_complete=r.get("wire_complete", False)) for r in summary.get("results", [])]
    original_overall = summary.get("overall")
    calculated = overall_verdict(results, summary.get("coverage", []), summary.get("wire_note", ""),
                                 summary.get("missing_tests", []), summary.get("safety_warnings", []))
    if original_overall in ("FAIL", "ERROR"):
        summary["overall"] = "FAIL"
    else:
        summary["overall"] = ("INCOMPLETE" if summary.get("legacy_completeness_unknown") and calculated == "PASS"
                              else calculated)
    summary["results"] = results
    run_dir = Path(run_dir)
    template = template or find_template()
    checklist = summary.get("checklist_file")
    if not checklist or not Path(checklist).is_file():
        archived_checklist = run_dir / "01a_BTL_Checklist.docx"
        checklist = str(archived_checklist) if archived_checklist.is_file() else None
    checklist_copy = None
    if checklist and Path(checklist).is_file():
        checklist_copy = run_dir / ("01a_BTL_Checklist" + Path(checklist).suffix)
        if Path(checklist).resolve() != checklist_copy.resolve():
            shutil.copyfile(checklist, checklist_copy)
    if checklist_copy and any(not c.get("listing_runs") for c in summary.get("coverage", [])):
        from .checklist import load_checklist

        items, _ = load_checklist(str(checklist_copy))
        formats = {(item.clause, item.section, item.option, item.listing): item.listing_runs for item in items}
        summary["coverage"] = [
            dict(c, listing_runs=c.get("listing_runs") or formats.get(
                (c.get("clause", ""), c["section"], c["option"], c["listing"]), []))
            for c in summary["coverage"]
        ]
    docs = {"specification": str(write_specification(summary, run_dir / "01_Test_Specification.docx", template,
                                                     str(checklist_copy) if checklist_copy else None))}
    if checklist_copy:
        docs["checklist"] = str(checklist_copy)
    docs["procedure"] = str(write_procedure(summary, run_dir / "02_Test_Procedure.docx", template))
    docs["summary"] = str(write_summary(summary, run_dir / "03_Test_Summary_Report.docx", template))
    docs["evidence"] = str(write_evidence(summary, run_dir / "04_Test_Logs_Evidence.docx", template, run_dir))
    return docs


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    data = json.loads((folder / "results.json").read_text(encoding="utf-8"))
    docs = write_all(data, folder, sys.argv[2] if len(sys.argv) > 2 else None)
    print(docs)
