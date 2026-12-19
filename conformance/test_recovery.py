import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from bacpypes3.primitivedata import ObjectIdentifier

from .engine import ALL_TESTS, Context, Runner, Step, TestDef, TestResult, t_setup
from .tab import ConformanceTab
from .test_versioning import result, summary


class ResultSelectionTests(unittest.TestCase):
    def setUp(self):
        self.tab = ConformanceTab.__new__(ConformanceTab)
        self.tab.runner = None
        self.tab.selected = {t.test_id: True for t in ALL_TESTS}
        self.tab.results = {}
        self.tab._refresh_row = MagicMock()
        self.tab.status = MagicMock()

    def test_selects_matching_results_and_keeps_setup(self):
        self.tab.results = {
            "TC-00": SimpleNamespace(verdict="PASS"),
            "TC-BAS-01": SimpleNamespace(verdict="FAIL"),
            "TC-BAS-02": SimpleNamespace(verdict="INCOMPLETE"),
            "TC-SEG-01": SimpleNamespace(verdict="SKIP"),
            "TC-DDB-01": SimpleNamespace(verdict="PASS"),
            "TC-DOB-01": SimpleNamespace(verdict="ERROR"),
        }
        self.tab.select_problem_results()
        self.assertEqual({k for k, v in self.tab.selected.items() if v},
                         {"TC-00", "TC-BAS-01", "TC-BAS-02", "TC-SEG-01", "TC-DOB-01"})

    def test_no_matching_results_preserves_existing_selection(self):
        before = self.tab.selected.copy()
        with patch("conformance.tab.messagebox.showinfo") as info:
            self.tab.select_problem_results()
        self.assertEqual(self.tab.selected, before)
        info.assert_called_once()

    def test_selection_does_not_change_during_run(self):
        self.tab.runner = object()
        before = self.tab.selected.copy()
        self.tab.select_problem_results()
        self.assertEqual(self.tab.selected, before)

    def test_note_label_is_highlighted_without_changing_pass(self):
        note = "[INFO] Wireshark verified: frame(s) 781"
        step = Step("Who-Is", verdict="PASS", notes=[note])
        self.tab.detail = MagicMock()
        self.tab.results["TC-DDB-01"] = SimpleNamespace(
            verdict="PASS", reason="", pcap="", steps=[step],
        )
        self.tab.show_steps("TC-DDB-01")
        self.tab.detail.insert.assert_any_call("end", "note:", "NOTE")
        self.tab.detail.insert.assert_any_call("end", f" {note}\n", ())
        self.assertEqual(step.final, "PASS")


class RecoveryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        out = Path(self.tmp.name) / "original"
        out.mkdir()
        (out / "results.json").write_text("original result", encoding="utf-8")
        self.client = MagicMock()
        self.runner = SimpleNamespace(
            ctx=SimpleNamespace(client=self.client, safety_records=[], safety_warnings=[], stop_requested=False,
                                iut="127.0.0.1:47808", checklist=[], cfg={}, device_id=100),
            out=out, iut_info={}, interface="", local_address="127.0.0.1/8:47808",
            template=None, checklist_path=None, on_progress=None, screenshot=None,
            results=[SimpleNamespace(test_id="TC-A", verdict="FAIL"),
                     SimpleNamespace(test_id="TC-B", verdict="PASS")],
            run=AsyncMock(return_value={"overall": "FAIL"}))
        self.tab = SimpleNamespace(runner=self.runner, run_dir=out)
        self.tests = [SimpleNamespace(test_id="TC-A"), SimpleNamespace(test_id="TC-B")]

    async def test_restart_once_and_retry_only_failed_cases_in_original_folder(self):
        new_client = MagicMock()
        retry = SimpleNamespace(run=AsyncMock(return_value={"overall": "PASS"}))
        with patch("conformance.tab.asyncio.sleep", new_callable=AsyncMock), \
                patch("conformance.tab.create_bacnet_app", new_callable=AsyncMock) as create, \
                patch("conformance.tab.BACnetClient", return_value=new_client), \
                patch("conformance.tab.Runner", return_value=retry) as make_runner:
            data, client = await ConformanceTab._run_with_recovery(
                self.tab, self.runner, self.tests, ("127.0.0.1/8:47808", 12))
        self.client.close.assert_called_once()
        create.assert_awaited_once_with(local_address="127.0.0.1/8:47808", device_id=12)
        retry.run.assert_awaited_once_with([self.tests[0]])
        self.assertIs(client, new_client)
        self.assertEqual(data["automatic_retry"]["failed_tests"], ["TC-A"])
        self.assertEqual((self.runner.out / "results.json").read_text(encoding="utf-8"), "original result")
        self.assertEqual(make_runner.call_args.args[2], self.runner.out)
        self.assertTrue(make_runner.call_args.kwargs["merge"])
        self.assertTrue(make_runner.call_args.kwargs["record_aborted"])
        self.assertEqual(list(self.runner.out.parent.iterdir()), [self.runner.out])

    async def test_retry_includes_tests_blocked_by_incomplete_scan(self):
        self.runner.results = [
            SimpleNamespace(test_id="TC-00", verdict="FAIL"),
            SimpleNamespace(test_id="TC-A", verdict="SKIP",
                            reason="TC-00 did not complete the property scan; required inventory unavailable"),
            SimpleNamespace(test_id="TC-B", verdict="PASS"),
        ]
        retry = SimpleNamespace(run=AsyncMock(return_value={"overall": "PASS"}))
        with patch("conformance.tab.asyncio.sleep", new_callable=AsyncMock), \
                patch("conformance.tab.create_bacnet_app", new_callable=AsyncMock), \
                patch("conformance.tab.BACnetClient"), \
                patch("conformance.tab.Runner", return_value=retry):
            await ConformanceTab._run_with_recovery(
                self.tab, self.runner, self.tests, ("127.0.0.1/8:47808", 12))
        retry.run.assert_awaited_once_with([self.tests[0]])

    async def test_no_retry_for_unverified_restoration_or_user_stop(self):
        for field in ("safety_warnings", "safety_records", "stop_requested"):
            self.runner.ctx.safety_warnings = ["unverified"] if field == "safety_warnings" else []
            self.runner.ctx.safety_records = [{"status": "pending"}] if field == "safety_records" else []
            self.runner.ctx.stop_requested = field == "stop_requested"
            with patch("conformance.tab.create_bacnet_app", new_callable=AsyncMock) as create:
                data, client = await ConformanceTab._run_with_recovery(
                    self.tab, self.runner, self.tests, ("127.0.0.1/8:47808", 12))
            self.assertEqual(data["overall"], "FAIL")
            self.assertIs(client, self.client)
            create.assert_not_awaited()
        self.client.close.assert_not_called()

    async def test_restart_failure_leaves_client_disconnected(self):
        with patch("conformance.tab.asyncio.sleep", new_callable=AsyncMock), \
                patch("conformance.tab.create_bacnet_app", new_callable=AsyncMock,
                      side_effect=OSError("cannot bind")):
            data, client = await ConformanceTab._run_with_recovery(
                self.tab, self.runner, self.tests, ("127.0.0.1/8:47808", 12))
        self.assertIsNone(client)
        self.assertIn("cannot bind", data["restart_error"])
        self.client.close.assert_called_once()

    async def test_stop_during_restart_prevents_retry_execution(self):
        new_client = MagicMock()
        retry = SimpleNamespace(run=AsyncMock(return_value={"overall": "INCOMPLETE"}), stop=MagicMock())

        async def restart(**kwargs):
            self.runner.ctx.stop_requested = True
            return object()

        with patch("conformance.tab.asyncio.sleep", new_callable=AsyncMock), \
                patch("conformance.tab.create_bacnet_app", side_effect=restart), \
                patch("conformance.tab.BACnetClient", return_value=new_client), \
                patch("conformance.tab.Runner", return_value=retry):
            data, client = await ConformanceTab._run_with_recovery(
                self.tab, self.runner, self.tests, ("127.0.0.1/8:47808", 12))
        retry.run.assert_not_awaited()
        self.assertIn("cancelled", data["restart_error"])
        self.assertIs(client, new_client)


class SetupPrerequisiteTests(unittest.IsolatedAsyncioTestCase):
    async def test_incomplete_reason_explains_skipped_step_and_packet_evidence(self):
        async def test_steps(ctx):
            async with ctx.step("Compare I-Am") as step:
                step.verdict = "SKIP"
                step.actual = "I-Am unavailable"
            async with ctx.step("Read property") as step:
                step.verdict = "PASS"
                ctx.wire_ack(step)

        with tempfile.TemporaryDirectory() as tmp:
            runner = Runner(MagicMock(), "127.0.0.1", Path(tmp), interface="")
            test = TestDef("TC-00", "Discovery", [], "", [], test_steps)
            actual = await runner._run_one(test, False, Path(tmp) / "none")
        self.assertEqual(actual.verdict, "INCOMPLETE")
        self.assertIn("Compare I-Am: I-Am unavailable", actual.reason)
        self.assertIn("Read property", actual.reason)
        self.assertIn("no capture", actual.reason)

    async def test_limited_test_is_marked_not_fully_tested_and_reset_per_test(self):
        async def limited(ctx):
            async with ctx.step("Fallback read") as step:
                step.verdict = "PASS"
                ctx.limit(step, "RPM not executed")

        async def full(ctx):
            async with ctx.step("Read") as step:
                step.verdict = "PASS"

        with tempfile.TemporaryDirectory() as tmp:
            runner = Runner(MagicMock(), "127.0.0.1", Path(tmp), interface="")
            first = await runner._run_one(TestDef("TC-00", "A", [], "", [], limited), False, Path(tmp) / "none")
            second = await runner._run_one(TestDef("TC-00", "B", [], "", [], full), False, Path(tmp) / "none")
        self.assertIn("Not fully tested: RPM not executed", first.reason)
        self.assertIn("[LIMITED] RPM not executed", first.steps[0].notes)
        self.assertNotIn("Not fully tested", second.reason)

    async def test_missing_iam_still_scans_configured_device(self):
        ctx = Context(MagicMock(), "127.0.0.1", {}, [], 0)
        ctx.result = TestResult("TC-00", "Discovery", [], "", [])
        ctx.who_is = AsyncMock(return_value=[])

        async def read(oid, prop, *args):
            return {"objectList": [ObjectIdentifier(("device", 0))], "propertyList": [],
                    "objectIdentifier": ObjectIdentifier(("device", 0)),
                    "objectName": "Device", "objectType": "device"}[prop]

        ctx.read = AsyncMock(side_effect=read)
        await t_setup(ctx)
        self.assertEqual(ctx.result.steps[0].verdict, "FAIL")
        self.assertTrue(ctx.scan_completed)
        self.assertEqual(ctx.inv.objects, [("device", 0)])

    async def test_incomplete_scan_skips_inventory_dependent_test(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = Runner(MagicMock(), "127.0.0.1", Path(tmp), interface="")
            runner.ctx.inv.device = ("device", 0)
            operation = AsyncMock()
            test = TestDef("TC-AO-01", "Object test", [], "", [], operation)
            result = await runner._run_one(test, False, Path(tmp) / "none")
            self.assertEqual(result.verdict, "SKIP")
            self.assertIn("inventory unavailable", result.reason)
            operation.assert_not_awaited()

    async def test_failed_setup_does_not_stop_later_tests(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = Runner(MagicMock(), "127.0.0.1", Path(tmp) / "report", interface="")
            setup = SimpleNamespace(test_id="TC-00")
            later = SimpleNamespace(test_id="TC-A")
            results = [TestResult("TC-00", "Discovery", [], "", [], verdict="FAIL", reason="no I-Am"),
                       TestResult("TC-A", "Later", [], "", [], verdict="PASS")]
            with patch.object(runner, "_run_one", new_callable=AsyncMock, side_effect=results) as run_one, \
                    patch("conformance.engine.wire.tshark_version", return_value="test"), \
                    patch("conformance.docs_report.write_all", return_value=[]):
                summary_data = await runner.run([setup, later])
            self.assertEqual(run_one.await_count, 2)
            self.assertEqual(summary_data["overall"], "FAIL")
            self.assertEqual(summary_data["missing_tests"], [])


class MergeHistoryTests(unittest.TestCase):
    def setUp(self):
        self.runner = Runner.__new__(Runner)
        self.runner.ctx = SimpleNamespace(checklist=[])
        self.runner.out = Path(".")
        previous = summary("old tool")
        previous["results"] = [result("TC-00"), result("TC-A", verdict="FAIL", reason="original failure")]
        previous["counts"] = {"PASS": 1, "FAIL": 1}
        previous["overall"] = "FAIL"
        self.runner.previous = previous
        self.new = summary("new tool")
        self.new["results"] = [result("TC-00"), result("TC-A", verdict="PASS")]

    def test_merge_retains_full_previous_failure(self):
        merged = self.runner._merge(self.new, None)
        current = next(r for r in merged["results"] if r["test_id"] == "TC-A")
        previous = next(r for r in merged["reruns"][-1]["previous_results"] if r["test_id"] == "TC-A")
        self.assertEqual(current["verdict"], "PASS")
        self.assertEqual(previous["verdict"], "FAIL")
        self.assertEqual(previous["reason"], "original failure")
        self.assertEqual(merged["reruns"][-1]["attempt_results"][1]["verdict"], "PASS")

    def test_aborted_retry_keeps_old_results_and_records_attempt(self):
        self.new["results"] = [result("TC-00", verdict="FAIL", reason="device not found")]
        merged = self.runner._merge(self.new, None, aborted=True)
        self.assertEqual(next(r for r in merged["results"] if r["test_id"] == "TC-A")["verdict"], "FAIL")
        self.assertEqual(merged["overall"], "FAIL")
        self.assertTrue(merged["reruns"][-1]["aborted"])
        self.assertEqual(merged["reruns"][-1]["attempt_results"][0]["reason"], "device not found")

    def test_initial_pass_survives_later_failure_with_its_original_evidence(self):
        self.runner.previous["results"][1] = result("TC-A", pcap="original.pcapng", wire_complete=True)
        self.new["results"][1] = result("TC-A", verdict="ERROR", reason="later timeout", pcap="later.pcapng")
        merged = self.runner._merge(self.new, None)
        current = next(r for r in merged["results"] if r["test_id"] == "TC-A")
        self.assertEqual(current["verdict"], "PASS")
        self.assertEqual(current["pcap"], "original.pcapng")
        self.assertEqual(current["latest_verdict"], "ERROR")
        self.assertEqual(merged["reruns"][-1]["attempt_results"][1]["reason"], "later timeout")

    def test_pass_from_older_rerun_is_recovered_from_history(self):
        self.runner.previous["reruns"] = [{
            "previous_results": [], "attempt_results": [result("TC-A", pcap="passed.pcapng")]}]
        self.new["results"][1] = result("TC-A", verdict="INCOMPLETE")
        merged = self.runner._merge(self.new, None)
        current = next(r for r in merged["results"] if r["test_id"] == "TC-A")
        self.assertEqual(current["verdict"], "PASS")
        self.assertEqual(current["pcap"], "passed.pcapng")

    def test_aborted_pass_is_not_accepted(self):
        self.runner.previous["reruns"] = [{
            "aborted": True, "previous_results": [], "attempt_results": [result("TC-A")]}]
        self.new["results"][1] = result("TC-A", verdict="ERROR")
        merged = self.runner._merge(self.new, None)
        self.assertEqual(next(r for r in merged["results"] if r["test_id"] == "TC-A")["verdict"], "ERROR")

    def test_successful_test_does_not_override_new_safety_failure(self):
        self.new["safety_warnings"] = ["new restoration unverified"]
        merged = self.runner._merge(self.new, None)
        self.assertEqual(merged["overall"], "FAIL")
        self.assertEqual(merged["safety_warnings"], ["new restoration unverified"])

    def test_resolved_safety_warning_is_not_carried_forward_as_active(self):
        self.runner.previous["safety_warnings"] = ["old restoration failed"]
        self.runner.previous["prior_safety_warnings"] = ["old warning", "old warning"]
        recovery = {"record": "old warning", "status": "RECOVERED", "verified_by": "later.json"}
        self.new.update(safety_warnings=[], prior_safety_warnings=[], resolved_safety_records=[recovery])
        merged = self.runner._merge(self.new, None)
        self.assertEqual(merged["safety_warnings"], [])
        self.assertEqual(merged["prior_safety_warnings"], [])
        self.assertEqual(merged["resolved_safety_records"], [recovery])

    def test_retained_pass_evidence_is_not_invalidated_by_latest_capture_failure(self):
        for row in self.runner.previous["results"]:
            row.update(verdict="PASS", wire_complete=True)
        for row in self.new["results"]:
            row.update(verdict="INCOMPLETE", wire_complete=False)
        self.new["wire_note"] = "capture unavailable"
        merged = self.runner._merge(self.new, None)
        self.assertEqual(merged["overall"], "PASS")
        self.assertEqual(merged["wire_note"], "")
        self.assertEqual(merged["reruns"][-1]["wire_note"], "capture unavailable")


if __name__ == "__main__":
    unittest.main()
