import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from docx import Document

from bacnet_ui import BACnetUI
from .checklist import ChecklistItem
from .docs_report import write_all, write_summary, write_evidence
from .engine import (Context, Runner, SkipTest, TestDef, TestResult, _write_verify_restore,
                     checklist_coverage, make_oos, make_priority, make_rp_tag, overall_verdict,
                     t_rp_proprietary, t_wp_proprietary, unresolved_safety_backups, safety_backup_review)
from .test_versioning import result, summary


class FakeClient:
    def __init__(self):
        self.values = {"presentValue": 10.0, "outOfService": False, "priorityArray": [None] * 16,
                       "relinquishDefault": 0.0, "statusFlags": [0, 0, 0, 0], "objectName": "device"}
        self.writes = []
        self.fail_restore = False
        self.fail_oos = False
        self.dcc_ok = True

    async def read(self, address, oid, prop, index=None):
        value = self.values[prop]
        return list(value) if isinstance(value, list) else value

    async def write(self, address, oid, prop, value, priority=None, index=None, datatype=None):
        self.writes.append((prop, value, priority))
        if self.fail_restore and prop == "presentValue" and value == 10.0:
            raise RuntimeError("restore rejected")
        if self.fail_oos and prop == "outOfService" and value is True:
            raise RuntimeError("write rejected")
        if priority:
            self.values["priorityArray"][priority - 1] = value
        else:
            self.values[prop] = value

    async def safe_device_communication_control(self, *args):
        return self.dcc_ok


class SafetyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.client = FakeClient()
        self.ctx = Context(self.client, "127.0.0.1:47808", {}, [], None)
        self.ctx.result = TestResult("TC-X", "Test", [], "", [])
        self.ctx.safety_path = Path(self.tmp.name) / "safety_backup.json"
        self.oid = ("analogValue", 1)

    async def test_backup_before_write_and_verified_restoration(self):
        await _write_verify_restore(self.ctx, self.oid, "presentValue", 20.0, 4)
        self.assertEqual(self.client.values["presentValue"], 10.0)
        data = json.loads(self.ctx.safety_path.read_text(encoding="utf-8"))
        self.assertEqual(data["records"][0]["original"], 10.0)
        self.assertEqual(data["records"][0]["status"], "restored")
        self.assertFalse(self.ctx.safety_warnings)

    async def test_existing_priority_is_never_overwritten(self):
        self.client.values["priorityArray"][7] = 123.0
        with self.assertRaises(SkipTest):
            await _write_verify_restore(self.ctx, self.oid, "presentValue", 20.0, 4, priority=8)
        self.assertEqual(self.client.values["priorityArray"][7], 123.0)
        self.assertEqual(self.client.writes, [])

    async def test_priority_test_skips_active_commands(self):
        self.client.values["priorityArray"][1] = 12.0
        self.ctx.inv.objects = [self.oid]
        with self.assertRaises(SkipTest):
            await make_priority("analogValue")(self.ctx)
        self.assertEqual(self.client.writes, [])

    async def test_failed_out_of_service_does_not_write_present_value(self):
        self.client.fail_oos = True
        self.ctx.inv.objects = [self.oid]
        with self.assertRaises(RuntimeError):
            await make_oos("analogValue")(self.ctx)
        self.assertFalse(any(prop == "presentValue" for prop, _, _ in self.client.writes))
        self.assertFalse(self.ctx.safety_warnings)

    async def test_failed_present_value_restore_does_not_reconnect(self):
        self.client.fail_restore = True
        self.ctx.inv.objects = [self.oid]
        await make_oos("analogValue")(self.ctx)
        self.assertTrue(self.client.values["outOfService"])
        self.assertTrue(self.ctx.safety_warnings)
        records = json.loads(self.ctx.safety_path.read_text(encoding="utf-8"))["records"]
        self.assertEqual(records[0]["status"], "unverified")
        self.assertIn("not restored", records[1]["status"])

    async def test_dcc_enable_failure_is_reported(self):
        self.ctx.inv.device = ("device", 1)
        self.ctx.begin_dcc("disable")
        self.client.dcc_ok = False
        await self.ctx.restore_dcc()
        self.assertTrue(self.ctx.safety_warnings)
        records = json.loads(self.ctx.safety_path.read_text(encoding="utf-8"))["records"]
        self.assertEqual(records[0]["original"], "unknown")
        self.assertEqual(records[0]["status"], "unverified")

    async def test_previous_pending_backup_blocks_run_until_acknowledged(self):
        report_root = Path(self.tmp.name) / "reports"
        previous = report_root / "previous"
        previous.mkdir(parents=True)
        self.ctx.safety_path = previous / "safety_backup.json"
        await self.ctx.backup(self.oid, "presentValue")
        upcoming = report_root / "next"
        warnings = unresolved_safety_backups(upcoming, "127.0.0.1:47808")
        self.assertEqual(len(warnings), 1)
        self.assertIn("analogValue,1 presentValue", warnings[0])
        self.assertFalse(unresolved_safety_backups(upcoming, "127.0.0.2:47808"))
        runner = Runner(self.client, "127.0.0.1:47808", upcoming, interface="")
        with self.assertRaisesRegex(RuntimeError, "Unresolved safety backups"):
            await runner.run([])
        self.assertEqual(self.client.writes, [])

    async def test_timeout_triggers_explicit_restore_even_if_value_appears_unchanged(self):
        calls = []

        async def write(address, oid, prop, value, priority=None, index=None, datatype=None):
            calls.append(value)
            if len(calls) == 1:
                raise asyncio.TimeoutError()
            self.client.values[prop] = value

        self.client.write = write
        await _write_verify_restore(self.ctx, self.oid, "presentValue", 20.0, 4)
        self.assertEqual(calls, [20.0, 10.0])
        self.assertFalse(self.ctx.safety_warnings)

    async def test_wire_dependent_tests_skip_without_capture(self):
        for test in (make_rp_tag(4), t_rp_proprietary, t_wp_proprietary):
            with self.assertRaisesRegex(SkipTest, "packet evidence unavailable"):
                await test(self.ctx)
        self.assertEqual(self.client.writes, [])

    async def test_run_stops_after_unverified_restoration(self):
        self.client.fail_restore = True
        ran = []

        async def first(ctx):
            ran.append("first")
            await _write_verify_restore(ctx, self.oid, "presentValue", 20.0, 4)

        async def second(ctx):
            ran.append("second")

        tests = [TestDef("TC-00", "First", [], "", [], first),
                 TestDef("TC-TEST", "Second", [], "", [], second)]
        out = Path(self.tmp.name) / "reports" / "run"
        runner = Runner(self.client, "127.0.0.1:47808", out, interface="")
        runner.ctx.hook_requests = lambda: None
        runner.ctx.unhook_requests = lambda: None
        with patch("conformance.engine.wire.tshark_version", return_value=""):
            data = await runner.run(tests)
        self.assertEqual(ran, ["first"])
        self.assertEqual(data["overall"], "FAIL")
        self.assertEqual(data["missing_tests"], ["TC-TEST"])
        self.assertTrue(data["safety_warnings"])
        self.assertTrue((out / data["safety_backup"]).is_file())
        self.assertEqual(Path(data["safety_backup"]).parent, Path("safety_backups"))

    async def test_failed_automatic_retry_preserves_previous_result_in_history(self):
        out = Path(self.tmp.name) / "reports" / "run"
        out.mkdir(parents=True)
        previous = summary("old tool")
        previous["results"] = [result("TC-00", verdict="FAIL", reason="original failure")]
        previous["counts"] = {"FAIL": 1}
        previous["overall"] = "FAIL"
        (out / "results.json").write_text(json.dumps(previous), encoding="utf-8")

        async def fail_setup(ctx):
            async with ctx.step("Discovery") as step:
                step.verdict = "FAIL"
                step.actual = "retry failure"

        runner = Runner(self.client, "127.0.0.1:47808", out, interface="",
                        merge=True, record_aborted=True)
        runner.ctx.hook_requests = lambda: None
        runner.ctx.unhook_requests = lambda: None
        with patch("conformance.engine.wire.tshark_version", return_value=""):
            data = await runner.run([TestDef("TC-00", "Discovery", [], "", [], fail_setup)])
        saved = json.loads((out / "results.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["results"][0]["reason"], "Discovery: retry failure")
        self.assertFalse(saved["reruns"][-1]["aborted"])
        self.assertEqual(saved["reruns"][-1]["previous_results"][0]["reason"], "original failure")
        self.assertEqual(saved["reruns"][-1]["attempt_results"][0]["steps"][0]["actual"], "retry failure")
        self.assertEqual(data["overall"], "FAIL")


class ReportingTests(unittest.TestCase):
    def test_evidence_keeps_later_failed_attempt_files_when_pass_is_retained(self):
        data = summary("test tool")
        data["reruns"] = [{"date": "2026-12-04", "attempt_results": [
            result("TC-00", verdict="ERROR", pcap="later.pcapng", screenshot="later.png")]}]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            write_evidence(data, path / "evidence.docx", None, path)
            doc = Document(path / "evidence.docx")
            text = "\n".join(cell.text for table in doc.tables for row in table.rows for cell in row.cells)
        self.assertIn("later.pcapng", text)
        self.assertIn("later.png", text)
        self.assertIn("ERROR", text)

    def test_summary_marks_recovery_and_moves_deduplicated_details_to_evidence(self):
        data = summary("test tool")
        warning = r"C:\reports\old\safety_backup.json: analogOutput,0 presentValue priority 4 (unverified)"
        data.update(prior_safety_warnings=["still pending"],
                    resolved_safety_records=[{"record": warning, "verified_by": "later.json", "test_id": "TC-AO-03"}])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            write_summary(data, path / "summary.docx", None)
            write_evidence(data, path / "evidence.docx", None, path)
            summary_text = "\n".join(p.text for p in Document(path / "summary.docx").paragraphs)
            evidence_text = "\n".join(p.text for p in Document(path / "evidence.docx").paragraphs)
        self.assertIn("RECOVERED: 1", summary_text)
        self.assertNotIn(warning, summary_text)
        self.assertIn("Earlier safety records still unresolved: 1", summary_text)
        self.assertIn(warning, evidence_text)
        self.assertIn("Verified by: later.json", evidence_text)

    def test_disconnect_and_close_wait_for_test_restoration(self):
        runner = MagicMock()
        client = MagicMock()
        ui = SimpleNamespace(conformance=SimpleNamespace(runner=runner), client=client, trend=MagicMock())
        with patch("bacnet_ui.messagebox.showwarning"), patch("bacnet_ui.messagebox.askyesno", return_value=True):
            BACnetUI.on_stop(ui)
            BACnetUI.on_close(ui)
        self.assertEqual(runner.stop.call_count, 2)
        self.assertIs(ui.client, client)
        client.close.assert_not_called()

    def test_partial_mapping_is_not_pass(self):
        item = ChecklistItem("Objects", "Network Port Object", "Base Requirements", "R", "X")
        row = dict(result("TC-NP-01"), items=[list(item.key)])
        self.assertEqual(checklist_coverage([item], [row])[0]["verdict"], "NOT RUN")

    def test_overall_prioritizes_failure_and_incomplete(self):
        passed = [result("TC-00")]
        self.assertEqual(overall_verdict(passed, []), "PASS")
        self.assertEqual(overall_verdict(passed, [], "no capture"), "INCOMPLETE")
        self.assertEqual(overall_verdict(passed, [], missing_tests=["TC-X"]), "PASS")
        self.assertEqual(overall_verdict([result("TC-00", verdict="SKIP")], []), "INCOMPLETE")
        self.assertEqual(overall_verdict(passed + [result("TC-X", verdict="SKIP", wire_complete=False)], []), "PASS")
        self.assertEqual(overall_verdict(passed, [{"support": "X", "verdict": "MANUAL"}]), "PASS")
        self.assertEqual(overall_verdict(passed, [{"support": "N", "verdict": "N/A"}]), "PASS")
        self.assertEqual(overall_verdict([result("TC-00", verdict="FAIL")], [], "no capture"), "FAIL")
        self.assertEqual(overall_verdict(passed + [result("TC-X", verdict="INCOMPLETE")], []), "INCOMPLETE")
        self.assertEqual(overall_verdict(passed, [], safety_warnings=["unverified"]), "FAIL")

    def test_summary_counts_supported_items_without_executed_tests(self):
        data = summary("test tool")
        data["results"] = [result("TC-00"), result("TC-SKIP", verdict="SKIP")]
        data["coverage"] = [
            {"section": "S", "option": "tested", "listing": "R", "support": "X",
             "tests": ["TC-00"], "verdict": "PASS"},
            {"section": "S", "option": "skipped", "listing": "R", "support": "X",
             "tests": ["TC-SKIP"], "verdict": "INCOMPLETE"},
            {"section": "S", "option": "manual", "listing": "R", "support": "XX",
             "tests": [], "verdict": "MANUAL"},
            {"section": "S", "option": "unsupported", "listing": "R", "support": "",
             "tests": [], "verdict": "N/A"},
        ]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "summary.docx"
            write_summary(data, path, None)
            doc = Document(path)
            paragraphs = [p.text for p in doc.paragraphs]
        overall_index = next(i for i, text in enumerate(paragraphs) if text.startswith("Overall result:"))
        self.assertIn("PASS", paragraphs[overall_index])
        self.assertEqual(paragraphs[overall_index + 1], "Supported checklist items not tested: 2 / 3")

    def test_summary_displays_incomplete_and_safety_warnings(self):
        data = summary("test tool")
        data.update(overall="INCOMPLETE", missing_tests=["TC-X"], safety_warnings=["restore unverified"],
                    results=[result("TC-00", wire_complete=False)])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "summary.docx"
            write_summary(data, path, None)
            text = "\n".join(p.text for p in Document(path).paragraphs)
        self.assertIn("INCOMPLETE", text)
        self.assertIn("SAFETY WARNING", text)
        self.assertIn("TC-X", text)
        self.assertIn("Packet evidence unavailable", text)

    def test_summary_explains_incomplete_cases_and_legacy_missing_reasons(self):
        data = summary("test tool")
        step = {"description": "Compare I-Am", "expected": "matches", "actual": "I-Am unavailable",
                "verdict": "SKIP", "final": "SKIP", "wire": []}
        data["results"] = [
            result("TC-A", verdict="INCOMPLETE", reason="Packet capture unavailable"),
            result("TC-B", verdict="INCOMPLETE", reason="", steps=[step]),
            result("TC-C", verdict="INCOMPLETE", reason="", wire_complete=True),
        ]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "summary.docx"
            write_summary(data, path, None)
            text = "\n".join(p.text for p in Document(path).paragraphs)
        self.assertIn("Incomplete Test Cases", text)
        self.assertIn("Reason: Packet capture unavailable", text)
        self.assertIn("Step 1: Compare I-Am - I-Am unavailable", text)
        self.assertIn("Reason: Reason not recorded", text)

    def test_legacy_pass_is_not_represented_as_complete(self):
        data = summary("old tool")
        with tempfile.TemporaryDirectory() as folder:
            paths = write_all(data, Path(folder))
            doc = Document(paths["summary"])
            text = "\n".join(p.text for p in doc.paragraphs)
        self.assertIn("Overall result: INCOMPLETE", text)
        self.assertIn("Legacy results", text)


class SafetyRecoveryHistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.target = "127.0.0.1:47808"
        self.record = {"object": ["analogOutput", 0], "property": "presentValue",
                       "priority": 4, "original": None, "status": "unverified"}

    def backup(self, stamp, **changes):
        folder = self.root / stamp
        folder.mkdir(exist_ok=True)
        path = folder / "safety_backup.json"
        path.write_text(json.dumps({"iut": self.target, "records": [dict(self.record, **changes)]}),
                        encoding="utf-8")
        return path

    def test_later_verified_matching_original_resolves_old_warning_without_editing_backup(self):
        old = self.backup("20261204_100000")
        later = self.backup("20261204_110000", status="restored")
        warnings, recovered = safety_backup_review(self.root / "next", self.target)
        self.assertEqual(warnings, [])
        self.assertEqual(recovered[0]["verified_by"], str(later))
        self.assertEqual(json.loads(old.read_text())["records"][0]["status"], "unverified")

    def test_earlier_success_does_not_hide_new_pending_write(self):
        self.backup("20261204_100000", status="restored")
        self.backup("20261204_110000", status="pending")
        warnings, recovered = safety_backup_review(self.root / "next", self.target)
        self.assertEqual(len(warnings), 1)
        self.assertEqual(recovered, [])

    def test_recovery_does_not_hide_an_even_later_unverified_write(self):
        self.backup("20261204_100000")
        self.backup("20261204_110000", status="restored")
        self.backup("20261204_120000", status="pending")
        warnings, recovered = safety_backup_review(self.root / "next", self.target)
        self.assertEqual(len(warnings), 1)
        self.assertIn("20261204_120000", warnings[0])
        self.assertEqual(len(recovered), 1)

    def test_different_original_or_priority_cannot_resolve_old_warning(self):
        self.backup("20261204_100000")
        self.backup("20261204_110000", status="restored", original=42)
        self.backup("20261204_120000", status="restored", priority=8)
        self.assertEqual(len(unresolved_safety_backups(self.root / "next", self.target)), 1)

    def test_dcc_communication_verification_resolves_old_warning_but_not_unknown_original_state(self):
        self.record = {"operation": "DCC", "original": "unknown", "status": "unverified"}
        self.backup("20261204_100000")
        self.backup("20261204_110000", status="enabled (original state unknown)")
        warnings, recovered = safety_backup_review(self.root / "next", self.target)
        self.assertEqual(warnings, [])
        self.assertEqual(len(recovered), 1)

    def test_new_backup_subfolder_is_scanned_alongside_legacy_records(self):
        self.backup("20261204_100000")
        later = self.backup("20261204_110000", status="restored")
        subfolder = later.parent / "safety_backups"
        subfolder.mkdir()
        moved = later.rename(subfolder / later.name)
        warnings, recovered = safety_backup_review(self.root / "next", self.target)
        self.assertEqual(warnings, [])
        self.assertEqual(recovered[0]["verified_by"], str(moved))
        data = json.loads(moved.read_text())
        data["records"][0]["status"] = "pending"
        moved.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(len(unresolved_safety_backups(self.root / "next", self.target)), 2)


if __name__ == "__main__":
    unittest.main()
