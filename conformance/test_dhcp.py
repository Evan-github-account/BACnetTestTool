import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from .checklist import ChecklistItem
from .engine import (ALL_TESTS, DL, Context, Runner, SkipTest, TestResult,
                     checklist_coverage, t_dl_dhcp, tests_for_checklist)


class DhcpTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.client = MagicMock()
        self.ctx = Context(self.client, "192.168.1.170:47808", {}, [], 0)
        self.oid = ("networkPort", 0)
        self.ctx.inv.objects = [self.oid]
        self.ctx.scan_completed = True
        self.values = {
            "networkType": "ipv4", "ipDHCPEnable": False,
            "ipAddress": bytes((192, 168, 1, 170)), "ipSubnetMask": bytes((255, 255, 255, 0)),
            "ipDefaultGateway": bytes(4), "ipDHCPServer": bytes(4),
            "ipDHCPLeaseTime": 0, "ipDHCPLeaseTimeRemaining": 0,
        }
        self.ctx.result = TestResult("TC-DL-05", "DHCP", [], "", [])

        async def read(oid, prop):
            return self.values[prop]

        self.ctx.read = AsyncMock(side_effect=read)

    async def run_case(self):
        with patch("conformance.engine.asyncio.sleep", new_callable=AsyncMock):
            await t_dl_dhcp(self.ctx)
        self.client.write.assert_not_called()
        self.client.app.request.assert_not_called()
        return self.ctx.result.steps

    async def test_disabled_and_enabled_dhcp_are_read_only_with_manual_lifecycle(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                self.ctx.result.steps = []
                self.values["ipDHCPEnable"] = enabled
                steps = await self.run_case()
                self.assertTrue(all(s.verdict == "PASS" for s in steps[:-1]))
                self.assertEqual(steps[-1].verdict, "SKIP")
                self.assertIn("MANUAL REQUIRED", steps[-1].actual)
                self.assertEqual(len(self.ctx._pending[-8:]), 8)

    async def test_missing_and_invalid_properties_fail(self):
        for prop, value in (("ipDHCPEnable", 1), ("ipDHCPServer", b"\x00"),
                            ("ipDHCPLeaseTime", -1), ("ipDHCPLeaseTimeRemaining", True)):
            with self.subTest(prop=prop):
                original = self.values[prop]
                self.values[prop] = value
                self.ctx.result.steps = []
                steps = await self.run_case()
                self.assertEqual(next(s for s in steps if s.description.endswith(" " + prop)).verdict, "FAIL")
                self.values[prop] = original
        del self.values["ipDHCPServer"]
        self.ctx.result.steps = []
        steps = await self.run_case()
        self.assertEqual(next(s for s in steps if s.description.endswith(" ipDHCPServer")).verdict, "FAIL")

    async def test_non_ipv4_ports_do_not_satisfy_ipv4_dhcp_claim(self):
        self.values["networkType"] = "ipv6"
        steps = await self.run_case()
        self.assertEqual(steps[-1].verdict, "FAIL")
        self.assertEqual(self.ctx.read.await_count, 1)

    async def test_stop_does_not_send_property_requests(self):
        self.ctx.stop_requested = True
        with self.assertRaises(SkipTest):
            await self.run_case()

    async def test_registry_selection_and_runner_keep_coverage_incomplete(self):
        item = ChecklistItem("Data Link Layer", DL, "Supports Network Port objects and DHCP", "O", "X")
        self.assertIn("TC-DL-05", [t.test_id for t in tests_for_checklist([item])])
        runner = Runner(self.client, self.ctx.iut, Path("."), interface="")
        runner.ctx = self.ctx
        definition = next(t for t in ALL_TESTS if t.test_id == "TC-DL-05")
        with patch("conformance.engine.asyncio.sleep", new_callable=AsyncMock):
            result = await runner._run_one(definition, False, Path("unused.pcapng"))
        self.assertEqual(result.verdict, "INCOMPLETE")
        coverage = checklist_coverage([item], [result.to_dict()])
        self.assertEqual(coverage[0]["verdict"], "INCOMPLETE")
        self.assertIn("MANUAL REQUIRED", result.reason)
