import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from docx import Document

from . import docs_report
from .checklist import load_checklist
from .engine import Runner, checklist_coverage


def make_checklist(path):
    doc = Document()
    doc.add_paragraph("Objects")
    table = doc.add_table(rows=1, cols=3)
    for cell, text in zip(table.rows[0].cells, ("Support", "Listing", "Option")):
        cell.text = text
    table.add_row().cells[0].merge(table.rows[-1].cells[2]).text = "Example Object"
    cells = table.add_row().cells
    cells[0].text, cells[2].text = "X", "Mixed formatting"
    paragraph = cells[1].paragraphs[0]
    paragraph.add_run("C")
    paragraph.add_run("1").font.subscript = True
    paragraph.add_run("2,3").font.superscript = True
    cells = table.add_row().cells
    cells[0].text, cells[1].text, cells[2].text = "XX", "C12", "Plain listing"
    doc.save(path)


def report_data(items):
    result = {"test_id": "TC-DEMO", "title": "Example", "items": [list(items[0].key)],
              "purpose": "", "procedure": [], "steps": [], "start": 1, "end": 2,
              "verdict": "PASS", "reason": "", "wire_complete": True}
    return {"tool": "test tool", "date": "2026-12-07", "start": 1, "end": 2,
            "overall": "PASS", "counts": {"PASS": 1}, "environment": {}, "config": {},
            "iut": {"address": "127.0.0.1:47808"}, "results": [result],
            "coverage": checklist_coverage(items, [result]), "planned_tests": ["TC-DEMO"]}


def listing_table(path):
    doc = Document(path)
    return next(table for table in doc.tables if "Listing" in [cell.text for cell in table.rows[0].cells])


def listing_runs(cell):
    return [(run.text, run.font.subscript is True, run.font.superscript is True)
            for paragraph in cell.paragraphs for run in paragraph.runs if run.text]


class ReportListingTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.checklist = self.root / "source.docx"
        make_checklist(self.checklist)
        self.items, _ = load_checklist(str(self.checklist))
        self.data = report_data(self.items)

    def assert_listing_format(self, path):
        table = listing_table(path)
        self.assertEqual(listing_runs(table.rows[1].cells[2]),
                         [("C", False, False), ("1", True, False), ("2,3", False, True)])
        self.assertEqual(listing_runs(table.rows[2].cells[2]), [("C12", False, False)])

    def test_checklist_keeps_plain_text_and_run_alignment(self):
        self.assertEqual(self.items[0].listing, "C12,3")
        self.assertEqual(self.items[0].listing_runs, [
            {"text": "C", "vertical_align": "baseline"},
            {"text": "1", "vertical_align": "subscript"},
            {"text": "2,3", "vertical_align": "superscript"},
        ])
        self.assertEqual(self.items[1].listing_runs, [{"text": "C12", "vertical_align": "baseline"}])

    def test_specification_removes_only_method_and_preserves_listing(self):
        path = self.root / "specification.docx"
        docs_report.write_specification(self.data, path, None)
        doc = Document(path)
        self.assertIn("2. BTL Pre-Test Items", [p.text for p in doc.paragraphs])
        self.assertIn("3. Test Cases", [p.text for p in doc.paragraphs])
        table = listing_table(path)
        self.assertEqual([c.text for c in table.rows[0].cells],
                         ["Section", "Option", "Listing", "Support", "Test case"])
        self.assertTrue(all(len(row.cells) == 5 for row in table.rows))
        self.assertEqual(table.rows[2].cells[4].text, "MANUAL")
        self.assert_listing_format(path)

    def test_summary_preserves_listing_and_result_column(self):
        path = self.root / "summary.docx"
        docs_report.write_summary(self.data, path, None)
        self.assert_listing_format(path)
        self.assertEqual(listing_table(path).rows[0].cells[-1].text, "Result")
        self.assertEqual(listing_table(path).rows[1].cells[-1].text, "PASS")

    def test_documents_omit_client_missed_response_recovery_explanations(self):
        for writer in (docs_report.write_specification, docs_report.write_procedure):
            with self.subTest(writer=writer.__name__):
                path = self.root / (writer.__name__ + ".docx")
                writer(self.data, path, None)
                text = "\n".join(p.text for p in Document(path).paragraphs)
                self.assertIn("Wireshark", text)
                self.assertNotIn("missed", text)
                self.assertNotIn("recovered", text)
                self.assertNotIn("[INFO] Wireshark verified", text)
                self.assertNotIn("alternative evidence source", text)

    def test_json_and_rerun_preserve_listing_without_loaded_checklist(self):
        runner = Runner.__new__(Runner)
        runner.previous = json.loads(json.dumps(self.data))
        runner.ctx = SimpleNamespace(checklist=[])
        runner.out = self.root
        fresh = report_data(self.items)
        fresh["coverage"] = []
        merged = runner._merge(fresh, None)
        self.assertEqual(merged["coverage"][0]["listing_runs"], self.items[0].listing_runs)

    def test_older_reports_recover_formatting_from_original_or_archive(self):
        for use_archive in (False, True):
            with self.subTest(use_archive=use_archive):
                run_dir = self.root / ("archived" if use_archive else "original")
                run_dir.mkdir()
                data = json.loads(json.dumps(self.data))
                for row in data["coverage"]:
                    row.pop("listing_runs")
                if use_archive:
                    make_checklist(run_dir / "01a_BTL_Checklist.docx")
                    data["checklist_file"] = str(self.root / "missing.docx")
                else:
                    data["checklist_file"] = str(self.checklist)
                paths = docs_report.write_all(data, run_dir)
                self.assert_listing_format(paths["specification"])
                self.assert_listing_format(paths["summary"])
                self.assertNotIn("listing_runs", data["coverage"][0])

    def test_older_reports_without_source_do_not_guess_alignment(self):
        for row in self.data["coverage"]:
            row.pop("listing_runs")
        path = self.root / "legacy.docx"
        docs_report.write_specification(self.data, path, None)
        self.assertEqual(listing_runs(listing_table(path).rows[1].cells[2]),
                         [("C12,3", False, False)])


class PdfExportTest(unittest.TestCase):
    def setUp(self):
        from unittest import mock
        from . import pdf_export

        self.pdf_export = pdf_export
        self.app_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.app_dir.cleanup)
        patcher = mock.patch.object(pdf_export, "_app_dir", return_value=Path(self.app_dir.name))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.calls = []

    def fake_soffice(self, cmd, timeout, on_file):
        self.calls.append(cmd)
        for arg in cmd:
            if arg.endswith(".docx"):
                Path(arg).with_suffix(".pdf").write_bytes(b"%PDF")
                on_file()
        return 0, ""

    def test_missing_libreoffice_reports_reason(self):
        from unittest import mock

        with mock.patch.object(self.pdf_export, "find_soffice", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "LibreOffice not found"):
                self.pdf_export.convert(["a.docx"])

    def test_export_maps_report_kinds_to_pdfs_and_skips_checklist(self):
        from unittest import mock

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            docs = {k: str(root / f"{k}.docx") for k in ("specification", "checklist", "summary")}
            for path in docs.values():
                Path(path).write_bytes(b"x")
            with mock.patch.object(self.pdf_export, "find_soffice", return_value="soffice"), \
                    mock.patch.object(self.pdf_export, "_soffice", side_effect=self.fake_soffice):
                pdfs = self.pdf_export.export_documents(docs)
        self.assertEqual(set(pdfs), {"specification", "summary"})
        self.assertTrue(pdfs["summary"].endswith("summary.pdf"))
        self.assertNotIn(docs["checklist"], self.calls[0])

    def test_convert_folder_batches_per_folder_and_reports_estimates(self):
        from unittest import mock

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "run1").mkdir()
            for name in ("run1/a.docx", "b.docx", "c.docx", "~$b.docx"):
                (root / name).write_bytes(b"x")
            steps = []
            with mock.patch.object(self.pdf_export, "find_soffice", return_value="soffice"), \
                    mock.patch.object(self.pdf_export, "_soffice", side_effect=self.fake_soffice):
                converted, current = self.pdf_export.convert_folder(root, lambda *a: steps.append(a))
        self.assertEqual(len(converted), 3)
        self.assertEqual(current, [])
        self.assertEqual(len(self.calls), 2)  # one LibreOffice run per folder
        # defaults: 8 s start-up per batch + 3.5 s per file
        self.assertEqual(steps, [(0, 3, "b.docx", 26.5), (1, 3, "c.docx", 15.0), (2, 3, "a.docx", 11.5),
                                 (2, 3, "a.docx", 11.5), (3, 3, "Done", 0.0)])


if __name__ == "__main__":
    unittest.main()
