import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from docx import Document

from bacnet_ui import BACnetUI
from . import __author__, __version__, docs_report
from .engine import Runner, TOOL_NAME, TOOL_VERSION
from .tab import ConformanceTab


def result(test_id, **extra):
    return {"test_id": test_id, "title": test_id, "items": [], "purpose": "",
            "procedure": [], "steps": [], "start": 1, "end": 2, "verdict": "PASS",
            "reason": "", **extra}


def summary(tool):
    return {"tool": tool, "date": "2026-01-01", "start": 1, "end": 2,
            "overall": "PASS", "counts": {"PASS": 1}, "environment": {}, "config": {},
            "iut": {"address": "127.0.0.1:47808"}, "results": [result("TC-00")]}


class VersioningTests(unittest.TestCase):
    def test_header_shows_version_beside_author(self):
        root = MagicMock()
        root.tk.call.return_value = 96 / 72
        ui = SimpleNamespace(root=root, _load_logo=lambda height: object())
        with patch("bacnet_ui.tk.Frame"), patch("bacnet_ui.tk.Label") as label, \
                patch("bacnet_ui.ttk.Separator"):
            BACnetUI._build_header(ui)
        texts = [call.kwargs.get("text", "") for call in label.call_args_list]
        self.assertIn(f"Author: {__author__}    Version: {__version__}", texts)

    def test_conformance_tester_defaults_to_author(self):
        tab = ConformanceTab.__new__(ConformanceTab)
        tab.frame = MagicMock()
        tab.selected = {}
        tab._refresh_row = MagicMock()
        tab.refresh_interfaces = MagicMock()
        with patch("conformance.tab.ttk"), patch("conformance.tab.scrolledtext"), \
                patch("conformance.tab.tk.StringVar") as string_var, \
                patch("conformance.tab.tk.BooleanVar"), \
                patch("conformance.tab.find_checklist", return_value=None):
            tab._build()
        self.assertIn(((), {"value": __author__}), string_var.call_args_list)
        tab.detail.tag_configure.assert_any_call("NOTE", background="#fff2cc")

    def test_summary_records_test_tool(self):
        runner = Runner.__new__(Runner)
        runner.ctx = SimpleNamespace(
            inv=SimpleNamespace(device=None, i_am=None, objects=[], names={}),
            checklist=[], cfg={}, iut="127.0.0.1:47808", device_id=None,
            safety_warnings=[], safety_path=None)
        runner.results = [SimpleNamespace(to_dict=lambda: result("TC-00"))]
        runner.interface_used = ""
        runner.local_address = ""
        runner.iut_info = {}
        with patch("conformance.engine.wire.tshark_version", return_value=""):
            data = runner._summary("")
        self.assertEqual(data["tool"], f"{TOOL_NAME} {__version__}")
        self.assertEqual(data["results"][0]["tool"], data["tool"])

    def test_merge_preserves_execution_versions(self):
        runner = Runner.__new__(Runner)
        runner.previous = summary("old tool 1.0")
        runner.previous["results"].extend([result("TC-BAS-01"), result("TC-BAS-02", rerun="earlier")])
        runner.ctx = SimpleNamespace(checklist=[])
        runner.out = Path(".")
        new = summary(f"{TOOL_NAME} {TOOL_VERSION}")
        merged = runner._merge(new, None)
        by_id = {r["test_id"]: r for r in merged["results"]}
        self.assertEqual(merged["tool"], "old tool 1.0")
        self.assertEqual(by_id["TC-00"]["tool"], new["tool"])
        self.assertEqual(by_id["TC-BAS-01"]["tool"], "old tool 1.0")
        self.assertEqual(by_id["TC-BAS-02"]["tool"], "Unknown")
        self.assertEqual(merged["reruns"][-1]["tool"], new["tool"])

    def test_reports_describe_tool_without_versions(self):
        data = summary("old tool 1.0")
        with tempfile.TemporaryDirectory() as folder:
            docs = docs_report.write_all(data, Path(folder))
            for name in ("specification", "procedure", "summary", "evidence"):
                document = Document(docs[name])
                text = "\n".join([p.text for p in document.paragraphs]
                                 + [c.text for t in document.tables for row in t.rows for c in row.cells])
                self.assertIn(docs_report.TOOL_DESCRIPTION, text, name)
                self.assertNotIn("Original test tool", text, name)
                self.assertNotIn("Report generator version", text, name)
                self.assertNotIn("old tool 1.0", text, name)

    def test_evidence_lists_size_for_every_existing_file(self):
        data = summary("old tool 1.0")
        data["results"][0].update(pcap="pcap\\TC-00.pcapng", screenshot="screenshots\\TC-00.png")
        with tempfile.TemporaryDirectory() as folder:
            run_dir = Path(folder)
            (run_dir / "pcap").mkdir()
            (run_dir / "pcap" / "TC-00.pcapng").write_bytes(b"x" * 2048)
            path = docs_report.write_evidence(data, run_dir / "evidence.docx", None, run_dir)
            rows = {r.cells[0].text: r.cells[2].text for r in Document(path).tables[0].rows[1:]}
        self.assertEqual(rows["pcap\\TC-00.pcapng"], "2.0 KB")
        self.assertEqual(rows["screenshots\\TC-00.png"], "Missing")

    def test_evidence_screenshots_can_be_left_out(self):
        from PIL import Image

        for include, pictures in ((True, 2), (False, 0)):
            data = summary("old tool 1.0")
            data["results"][0].update(screenshot="screenshots\\TC-00.png")
            data["include_screenshots"] = include
            with tempfile.TemporaryDirectory() as folder:
                run_dir = Path(folder)
                (run_dir / "screenshots").mkdir()
                for name in ("TC-00.png", "extra.png"):
                    Image.new("RGB", (8, 8)).save(run_dir / "screenshots" / name)
                path = docs_report.write_evidence(data, run_dir / "evidence.docx", None, run_dir)
                document = Document(path)
                rows = {r.cells[0].text for r in document.tables[0].rows[1:]}
                self.assertEqual(len(document.inline_shapes), pictures, include)
                self.assertEqual("screenshots\\TC-00.png" in rows, include)

    def test_version_is_shared(self):
        self.assertEqual(TOOL_VERSION, __version__)


if __name__ == "__main__":
    unittest.main()
