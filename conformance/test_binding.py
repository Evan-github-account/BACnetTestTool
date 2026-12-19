import json
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from bacpypes3.apdu import WhoHasRequest, WhoIsRequest
from bacpypes3.basetypes import WhoHasLimits, WhoHasObject
from bacpypes3.pdu import GlobalBroadcast
from bacpypes3.primitivedata import ObjectIdentifier

from . import wire
from .engine import Context, Runner, SkipTest, Step, TestResult, WILDCARD_DEVICE, t_ddb, t_dl_broadcast, t_dob, t_setup
from .test_client import I_AM, I_HAVE


class BindingDecodeTests(unittest.TestCase):
    def test_decodes_values_and_rejects_bad_bvlc_length(self):
        iam = wire._decode_binding_apdu(I_AM)
        self.assertEqual(str(iam.iAmDeviceIdentifier), "device,0")
        self.assertEqual(iam.maxAPDULengthAccepted, 1476)
        ihave = wire._decode_binding_apdu(I_HAVE)
        self.assertEqual(str(ihave.objectName), "BNETIP")
        for invalid in (I_AM[:-1], I_AM + b"\x00", I_AM[:1] + b"\x04" + I_AM[2:]):
            with self.subTest(payload=invalid), self.assertRaises(Exception):
                wire._decode_binding_apdu(invalid)

    def test_uses_udp_length_not_ethernet_padding_and_ignores_truncation(self):
        raw = bytes(42) + I_AM + bytes(12)
        layer = {
            "frame": {"frame.number": "2", "frame.time_epoch": "100.001"},
            "ip": {"ip.src": "192.168.1.170", "ip.dst": "255.255.255.255"},
            "udp": {"udp.srcport": "47808", "udp.dstport": "47808",
                    "udp.length": str(8 + len(I_AM))},
            "frame_raw": [raw.hex(), 0, len(raw)],
            "udp_raw": ["", 34, 8],
        }
        truncated = {**layer, "frame_raw": [raw[:45].hex(), 0, 45]}
        output = json.dumps([{"_source": {"layers": item}} for item in (layer, truncated)])
        with patch("conformance.wire.find_wireshark", return_value=("dumpcap", "tshark")), \
                patch("conformance.wire._run", return_value=output):
            frames = wire.read_binding_frames(Path("capture.pcapng"), 100, 103)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].number, 2)


class NonDefaultPortTests(unittest.TestCase):
    def tearDown(self):
        wire.set_bacnet_ports()

    def test_non_47808_ports_are_captured_and_decoded_as_bvlc(self):
        wire.set_bacnet_ports(47809, 50000, 47808, None)
        self.assertEqual(wire.capture_filter(), "udp portrange 47808-47823 or udp port 50000")
        self.assertEqual(wire.Capture("eth", Path("x.pcapng")).filter, wire.capture_filter())
        with patch("conformance.wire.find_wireshark", return_value=("dumpcap", "tshark")), \
                patch("conformance.wire._run", return_value="[]") as run:
            wire.read_binding_frames(Path(__file__), 100, 103)
        args = run.call_args[0][0]
        self.assertIn("udp.port==47809,bvlc", args)
        self.assertIn("udp.port==50000,bvlc", args)
        self.assertLess(args.index("udp.port==50000,bvlc"), args.index("-Y"))

    def test_default_port_needs_no_decode_as(self):
        wire.set_bacnet_ports(47808)
        self.assertEqual(wire.decode_args(), [])
        self.assertEqual(wire.capture_filter(), "udp portrange 47808-47823")


class BindingRecoveryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.client = MagicMock()
        self.client.safe_who_is = AsyncMock(return_value=[])
        self.client.safe_who_has = AsyncMock(return_value=[])
        self.ctx = Context(self.client, "192.168.1.170:47808", {}, [], 0)
        self.ctx.capture_path = Path("capture.pcapng")
        self.ctx.capture_local = ("192.168.1.150", 47808)
        self.ctx.capture_broadcasts = ["255.255.255.255", "192.168.1.255"]
        self.ctx.current_step = Step("discovery")
        self.request = wire.BindingFrame(
            1, 100, "192.168.1.150", "192.168.1.170", 47808, 47808,
            WhoIsRequest(deviceInstanceRangeLowLimit=0, deviceInstanceRangeHighLimit=0),
        )
        self.response = wire.BindingFrame(
            2, 100.001, "192.168.1.170", "255.255.255.255", 47808, 47808,
            wire._decode_binding_apdu(I_AM),
        )

    async def recover(self, frames, low=0, high=0, **kwargs):
        with patch("conformance.wire.read_binding_frames", return_value=frames):
            return await self.ctx._recover_binding(
                100, 103, "192.168.1.170:47808", low, high, **kwargs,
            )

    async def test_recovery_is_informational_and_preserves_pass(self):
        self.ctx.current_step.verdict = "PASS"
        with patch("conformance.wire.read_binding_frames",
                   return_value=[self.request, self.response]), \
                patch("conformance.engine.time.time", return_value=100.04), \
                self.assertLogs("bacnet_client", level="INFO") as messages:
            found = await self.ctx.who_is(0, 0)
        self.assertEqual(found[0]["device_id"], 0)
        self.assertEqual(found[0]["max_apdu"], 1476)
        self.assertEqual(found[0]["evidence_frame"], 2)
        self.assertIn("[INFO] Wireshark verified", self.ctx.current_step.notes[0])
        self.assertIn("frame(s) 2", self.ctx.current_step.notes[0])
        self.assertEqual(self.ctx.current_step.final, "PASS")
        self.assertTrue(all(record.levelname == "INFO" for record in messages.records))

    async def test_unrelated_or_wrong_parameters_cannot_recover(self):
        wrong_device = wire._decode_binding_apdu(I_AM)
        wrong_device.iAmDeviceIdentifier = ("device", 1)
        invalid_frames = [
            [self.response],
            [replace(self.request, src="192.168.1.151"), self.response],
            [replace(self.request, sport=47809), self.response],
            [replace(self.request, dst="192.168.1.171"), self.response],
            [replace(self.request, time=99), self.response],
            [replace(self.request, apdu=WhoIsRequest()), self.response],
            [self.request, replace(self.response, src="192.168.1.171")],
            [self.request, replace(self.response, sport=47809)],
            [self.request, replace(self.response, dst="192.168.1.151")],
            [self.request, replace(self.response, dport=47809)],
            [self.request, replace(self.response, time=104)],
            [self.request, replace(self.response, time=99.99)],
            [self.request, replace(self.response, number=0)],
            [self.request, replace(self.response, apdu=wrong_device)],
        ]
        for frames in invalid_frames:
            with self.subTest(frames=frames):
                self.assertEqual(await self.recover(frames), [])
        self.ctx.capture_path = None
        self.assertEqual(await self.recover([self.request, self.response]), [])

    async def test_excluded_range_reply_is_not_filtered_into_false_silence(self):
        request = replace(self.request, apdu=WhoIsRequest(
            deviceInstanceRangeLowLimit=1, deviceInstanceRangeHighLimit=4194302,
        ))
        found = await self.recover([request, self.response], 1, 4194302)
        self.assertEqual(found[0]["device_id"], 0)

    async def test_who_has_request_object_and_limits_must_match(self):
        request = replace(self.request, apdu=WhoHasRequest(
            limits=WhoHasLimits(deviceInstanceRangeLowLimit=0, deviceInstanceRangeHighLimit=0),
            object=WhoHasObject(objectName="BNETIP"),
        ))
        response = replace(self.response, apdu=wire._decode_binding_apdu(I_HAVE))
        found = await self.recover([request, response], who_has=True, obj_name="BNETIP")
        self.assertEqual(found[0]["object_name"], "BNETIP")
        self.assertEqual(await self.recover(
            [request, response], who_has=True, obj_name="different",
        ), [])
        self.assertEqual(await self.recover(
            [request, response], who_has=True, obj_id=("device", 0),
        ), [])

    async def test_setup_recovers_iam_before_property_scan(self):
        ctx = self.ctx
        ctx.result = TestResult("TC-00", "Discovery", [], "", [])

        async def read(oid, prop, *args):
            self.assertEqual(ctx.inv.i_am["evidence_frame"], 2)
            return {"objectList": [ObjectIdentifier(("device", 0))], "propertyList": [],
                    "objectIdentifier": ObjectIdentifier(("device", 0)),
                    "objectName": "BNETIP", "objectType": "device"}[prop]

        ctx.read = AsyncMock(side_effect=read)
        with patch("conformance.wire.read_binding_frames",
                   return_value=[self.request, self.response]), \
                patch("conformance.engine.time.time", return_value=100.04):
            await t_setup(ctx)
        self.assertEqual(ctx.result.steps[0].verdict, "PASS")
        self.assertTrue(ctx.scan_completed)
        self.assertIn("[INFO] Wireshark verified", ctx.result.steps[0].notes[0])

    async def test_dob_still_rejects_wrong_decoded_object_or_name(self):
        self.ctx.inv.device = ("device", 0)
        self.ctx.inv.names[("device", 0)] = "BNETIP"
        self.ctx.result = TestResult("TC-DOB-01", "Binding", [], "", [])
        self.ctx.read = AsyncMock(return_value="BNETIP")
        self.ctx.who_has = AsyncMock(return_value=[
            {"device_id": 0, "object_id": ("analogInput", 0), "object_name": "WRONG",
             "address": "192.168.1.170:47808"},
        ])
        await t_dob(self.ctx)
        self.assertEqual([s.verdict for s in self.ctx.result.steps[:2]], ["FAIL", "FAIL"])

    async def test_global_broadcast_recovery_uses_mask_and_broadcast_request(self):
        self.ctx.local_address = "192.168.1.150/26:47808"
        request = replace(self.request, dst="192.168.1.191", bvlc_function=0x0B)
        response = replace(self.response, dst="192.168.1.191")
        self.ctx.capture_broadcasts = ["255.255.255.255", "192.168.1.191"]
        with patch("conformance.wire.read_binding_frames", return_value=[request, response]), \
                patch("conformance.engine.time.time", return_value=100.04):
            found = await self.ctx.who_is(0, 0, GlobalBroadcast())
        self.assertEqual(found[0]["evidence_frame"], 2)
        with patch("conformance.wire.read_binding_frames",
                   return_value=[replace(request, bvlc_function=0x0A), response]), \
                patch("conformance.engine.time.time", return_value=100.04):
            self.assertEqual(await self.ctx.who_is(0, 0, GlobalBroadcast()), [])

    async def test_wrong_port_client_announcement_does_not_block_capture_recovery(self):
        self.client.safe_who_is.return_value = [{"device_id": 0, "address": "192.168.1.170:47809"}]
        with patch("conformance.wire.read_binding_frames", return_value=[self.request, self.response]), \
                patch("conformance.engine.time.time", return_value=100.04):
            found = await self.ctx.who_is(0, 0)
        mine = self.ctx.binding_from_iut(found)
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0]["evidence_frame"], 2)


class BindingCaseTests(unittest.IsolatedAsyncioTestCase):
    def context(self, device_id=7):
        ctx = Context(MagicMock(), "192.168.1.170:47808", {}, [], device_id)
        ctx.inv.device = ("device", device_id)
        ctx.inv.objects = [ctx.device, ("analogInput", 1), ("analogValue", WILDCARD_DEVICE - 1)]
        ctx.inv.names = dict(zip(ctx.inv.objects, ["BNETIP", "Input", "__no_such_object_BTL__"]))
        ctx.scan_completed = True
        ctx.result = TestResult("binding", "Binding", [], "", [])
        self.iam = {"device_id": device_id, "address": ctx.iut, "max_apdu": 1476,
                    "segmentation": "segmented-both", "vendor_id": 160}

        async def who_is(low=None, high=None, address=None, timeout=3):
            return [dict(self.iam)] if low is None or low <= device_id <= high else []

        async def who_has(**kwargs):
            low, high = kwargs.get("low_limit"), kwargs.get("high_limit")
            if low is not None and not low <= device_id <= high:
                return []
            oid, name = kwargs.get("obj_id"), kwargs.get("obj_name")
            if oid is None:
                oid = next((o for o, n in ctx.inv.names.items() if n == name), None)
            if oid not in ctx.inv.objects:
                return []
            return [{"device_id": device_id, "address": ctx.iut,
                     "object_id": oid, "object_name": ctx.inv.names[oid]}]

        async def read(oid, prop, *args):
            return {"objectName": "BNETIP", "maxApduLengthAccepted": 1476,
                    "segmentationSupported": "segmented-both", "vendorIdentifier": 160}[prop]

        ctx.who_is = AsyncMock(side_effect=who_is)
        ctx.who_has = AsyncMock(side_effect=who_has)
        ctx.read = AsyncMock(side_effect=read)
        return ctx

    async def test_ranges_cover_boundaries_and_exclusions_at_both_device_limits(self):
        for device_id in (0, 7, WILDCARD_DEVICE - 1):
            with self.subTest(device_id=device_id):
                ctx = self.context(device_id)
                await t_ddb(ctx)
                self.assertTrue(all(s.verdict == "PASS" for s in ctx.result.steps))
                ranges = [(a.args[0], a.args[1]) for a in ctx.who_is.await_args_list if a.args[0] is not None]
                self.assertTrue(all(0 <= low <= high <= WILDCARD_DEVICE for low, high in ranges))
                self.assertIn((device_id, device_id), ranges)
                self.assertIn((0, WILDCARD_DEVICE - 1), ranges)
                self.assertIn((0, WILDCARD_DEVICE), ranges)
                if device_id > 0:
                    self.assertIn((0, device_id - 1), ranges)
                    self.assertIn((device_id - 1, device_id), ranges)
                if device_id < WILDCARD_DEVICE - 1:
                    self.assertIn((device_id + 1, WILDCARD_DEVICE - 1), ranges)
                    self.assertIn((device_id, device_id + 1), ranges)

    async def test_ddb_does_not_use_cached_iam_or_another_devices_source(self):
        ctx = self.context()
        ctx.inv.i_am = dict(self.iam)
        original = ctx.who_is.side_effect

        async def corrupt_one(low=None, high=None, address=None, timeout=3):
            found = await original(low, high, address, timeout)
            if low is None:
                found[0]["vendor_id"] = 999
            return found

        ctx.who_is.side_effect = corrupt_one
        await t_ddb(ctx)
        compare = next(s for s in ctx.result.steps if "parameters match" in s.description)
        self.assertEqual(compare.verdict, "FAIL")
        for address in ("192.168.1.171:47808", "192.168.1.170:47809"):
            ctx = self.context()
            ctx.who_is = AsyncMock(return_value=[dict(self.iam, address=address)])
            await t_ddb(ctx)
            self.assertEqual(ctx.result.steps[0].verdict, "FAIL")

    async def test_excluded_range_response_and_lost_post_binding_reads_fail(self):
        ctx = self.context()
        ctx.who_is = AsyncMock(return_value=[dict(self.iam)])
        await t_ddb(ctx)
        self.assertTrue(any(s.verdict == "FAIL" and "0..6" in s.description for s in ctx.result.steps))
        ctx = self.context()
        original = ctx.read.side_effect

        async def lose_read(oid, prop, *args):
            if prop == "objectName":
                raise TimeoutError()
            return await original(oid, prop, *args)

        ctx.read.side_effect = lose_read
        await t_ddb(ctx)
        self.assertEqual(ctx.result.steps[-1].verdict, "FAIL")

    async def test_dob_both_forms_ranges_non_device_and_proven_absent_targets(self):
        for device_id in (0, 7, WILDCARD_DEVICE - 1):
            with self.subTest(device_id=device_id):
                ctx = self.context(device_id)
                await t_dob(ctx)
                self.assertTrue(all(s.verdict == "PASS" for s in ctx.result.steps))
                calls = [a.kwargs for a in ctx.who_has.await_args_list]
                for low, high in ((device_id, device_id), (0, WILDCARD_DEVICE - 1)):
                    for by_name in (False, True):
                        self.assertTrue(any(c["low_limit"] == low and c["high_limit"] == high and
                                            (c["obj_name"] is not None) == by_name for c in calls))
                self.assertTrue(any(c["obj_id"] == ("analogInput", 1) for c in calls))
                self.assertTrue(any(c["obj_name"] == "Input" for c in calls))
                self.assertTrue(any(c["obj_name"] == "__no_such_object_BTL___" for c in calls))
                self.assertTrue(any(c["obj_id"] == ("analogValue", WILDCARD_DEVICE - 2) for c in calls))

    async def test_dob_does_not_claim_absent_objects_without_inventory(self):
        ctx = self.context()
        ctx.scan_completed = False
        await t_dob(ctx)
        skipped = [s for s in ctx.result.steps if s.verdict == "SKIP"]
        self.assertEqual(len(skipped), 2)
        self.assertTrue(all("cannot prove" in s.actual for s in skipped))

    async def test_stopping_prevents_more_binding_requests(self):
        for operation, method in ((t_ddb, "who_is"), (t_dob, "who_has")):
            ctx = self.context()
            ctx.stop_requested = True
            with self.assertRaises(SkipTest):
                await operation(ctx)
            getattr(ctx, method).assert_not_awaited()


class StepTimingTests(unittest.IsolatedAsyncioTestCase):
    async def test_settling_time_is_included_in_evidence_before_next_step(self):
        ctx = Context(MagicMock(), "192.168.1.170:47808", {}, [], 0)
        ctx.result = TestResult("TC-DOB-01", "Binding", [], "", [])
        scope = ctx.step("Who-Has")
        with patch("conformance.engine.time.time", return_value=100) as clock:
            async def settle(_):
                self.assertEqual(scope.step.end, 0)
                clock.return_value = 100.1

            with patch("conformance.engine.asyncio.sleep", side_effect=settle) as sleep:
                async with scope:
                    pass
            sleep.assert_awaited_once_with(0.1)
            self.assertEqual(scope.step.start, 100)
            self.assertEqual(scope.step.end, 100.1)

    async def test_preserves_explicit_scan_window_and_does_not_delay_stop(self):
        for explicit_end, stopped in ((99, False), (0, True)):
            with self.subTest(explicit_end=explicit_end, stopped=stopped):
                ctx = Context(MagicMock(), "192.168.1.170:47808", {}, [], 0)
                ctx.result = TestResult("TC-DOB-01", "Binding", [], "", [])
                ctx.stop_requested = stopped
                with patch("conformance.engine.asyncio.sleep", new_callable=AsyncMock) as sleep:
                    async with ctx.step("Evidence") as step:
                        step.end = explicit_end
                sleep.assert_not_awaited()
                if explicit_end:
                    self.assertEqual(step.end, explicit_end)


class WireCaptureReadinessTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.runner = Runner(MagicMock(), "192.168.1.170:47808", Path("."), interface="")
        self.step = Step("Read Device Object_Name after binding requests",
                         actual="BNETIP", verdict="PASS", start=100, end=100.002,
                         invokes=[(111, 100)])
        self.result = TestResult("TC-DOB-01", "Binding", [], "", [],
                                 start=99, end=100.3, steps=[self.step])
        self.runner.ctx.wire_ack(self.step, service=12, tags=[7])
        self.request = wire.Packet(
            765, 100.0006, "192.168.1.150", "192.168.1.170", 47808, 47808,
            0x0A, 0, 111, 12, 8, 0, 77, None, None, None, None,
        )
        self.response = replace(
            self.request, number=766, time=100.0017, src=self.request.dst,
            dst=self.request.src, apdu_type=3, app_tags=[7],
        )

    async def test_reloads_capture_when_final_response_is_not_yet_visible(self):
        with patch("conformance.wire.read_packets",
                   side_effect=[[self.request], [self.request, self.response]]) as read, \
                patch("conformance.engine.asyncio.sleep", new_callable=AsyncMock) as sleep:
            await self.runner._evaluate_wire(self.result, Path("capture.pcapng"))
        self.assertEqual(read.call_count, 2)
        sleep.assert_awaited_once_with(0.4)
        self.assertEqual(self.step.final, "PASS")
        self.assertIn("frame #766", self.step.wire[0].detail)
        self.assertEqual([row[0] for row in self.step.frames], ["765", "766"])

    async def test_missing_or_invalid_responses_still_fail_after_bounded_wait(self):
        for packets in (
            [self.request],
            [self.request, replace(self.response, app_tags=[2])],
            [self.request, replace(self.response, invoke_id=112)],
        ):
            with self.subTest(packets=packets), \
                    patch("conformance.wire.read_packets", return_value=packets) as read, \
                    patch("conformance.engine.asyncio.sleep", new_callable=AsyncMock) as sleep:
                await self.runner._evaluate_wire(self.result, Path("capture.pcapng"))
                self.assertEqual(read.call_count, 4)
                self.assertEqual(sleep.await_count, 3)
                self.assertEqual(self.step.final, "FAIL")

    async def test_complete_capture_needs_no_retry(self):
        with patch("conformance.wire.read_packets",
                   return_value=[self.request, self.response]) as read, \
                patch("conformance.engine.asyncio.sleep", new_callable=AsyncMock) as sleep:
            await self.runner._evaluate_wire(self.result, Path("capture.pcapng"))
        read.assert_called_once()
        sleep.assert_not_awaited()
        self.assertEqual(self.step.final, "PASS")

    async def test_next_step_ihave_cannot_fail_excluded_range(self):
        for offset in (0, 0.0006):
            for gap in (0, 0.001):
                with self.subTest(offset=offset, gap=gap):
                    runner = Runner(MagicMock(), "192.168.1.170:47808", Path("."), interface="")
                    silent = Step("Who-Has BNETIP, range 1..4194302",
                                  actual="no I-Have", verdict="PASS", start=99, end=100)
                    following = Step("Who-Has network-port,0", verdict="PASS",
                                     start=100 + gap, end=103)
                    clock = replace(self.step, wire=[], frames=[])
                    clock.start = 104
                    clock.end = 104.002
                    clock.invokes = [(111, 104)]
                    result = replace(self.result, start=99, end=105,
                                     steps=[silent, following, clock])
                    runner.ctx.wire_unconfirmed(silent, 1, False)
                    runner.ctx.wire_unconfirmed(following, 1, True)
                    request = replace(self.request, number=759, apdu_type=1,
                                      invoke_id=None, service=7, time=following.start + offset)
                    response = replace(self.response, number=760, apdu_type=1,
                                       invoke_id=None, service=1, time=request.time + 0.00082)
                    packets = [request, response,
                               replace(self.request, time=104 + offset),
                               replace(self.response, time=104.001 + offset)]
                    with patch("conformance.wire.read_packets", return_value=packets):
                        await runner._evaluate_wire_snapshot(result, Path("capture.pcapng"))
                    self.assertEqual(silent.final, "PASS")
                    self.assertEqual(silent.frames, [])
                    self.assertEqual(following.final, "PASS")
                    self.assertIn("frame #760", following.wire[0].detail)

                    illegal = replace(response, number=758, time=99.5 + offset)
                    with patch("conformance.wire.read_packets", return_value=[illegal] + packets):
                        await runner._evaluate_wire_snapshot(result, Path("capture.pcapng"))
                    self.assertEqual(silent.final, "FAIL")
                    self.assertIn("frame #758", silent.wire[0].detail)


class SegmentationWireTests(unittest.TestCase):
    def setUp(self):
        self.ctx = Context(MagicMock(), "192.168.1.170:47808", {}, [], 0)
        self.step = Step("Segmented read", invokes=[(5, 100)])
        req = wire.Packet(1, 100.0, "192.168.1.150", "192.168.1.170", 47808, 47808,
                          0x0A, 0, 5, 12, 8, 0, 76, None, None, None, None)
        seg = replace(req, src=req.dst, dst=req.src, apdu_type=3, segmented=True, window=2, apdu_length=50)
        self.frames = [req] + [replace(seg, number=2 + i, sequence=i, more_follows=i < 3) for i in range(4)]
        self.frames.append(replace(req, number=9, apdu_type=4, sequence=3, window=2))

    def check(self, packets):
        self.ctx.wire_segmented_response(self.step, 50, 64)
        return self.ctx._pending[-1][2](packets)

    def test_valid_segment_stream_passes(self):
        ok, detail = self.check(self.frames)
        self.assertTrue(ok, detail)
        self.assertIn("4 segments", detail)

    def test_gap_or_oversized_or_wrong_last_flag_fails(self):
        cases = {
            "not contiguous": [f for f in self.frames if f.sequence != 1 or f.apdu_type != 3],
            "longer than 50": [replace(f, apdu_length=51) if f.number == 3 else f for f in self.frames],
            "has MOR=1": [replace(f, more_follows=True) if f.number == 5 else f for f in self.frames],
        }
        for problem, packets in cases.items():
            with self.subTest(problem=problem):
                ok, detail = self.check(packets)
                self.assertFalse(ok)
                self.assertIn(problem, detail)

    def test_unsegmented_response_that_fits_is_not_judged(self):
        single = replace(self.frames[1], segmented=False, more_follows=False, sequence=None, apdu_length=40)
        ok, _detail = self.check([self.frames[0], single])
        self.assertIsNone(ok)

    def test_iut_segment_ack_required_for_segmented_request(self):
        req = replace(self.frames[0], segmented=True, more_follows=True, sequence=0)
        last = replace(req, number=2, sequence=1, more_follows=False)
        ack = replace(req, number=3, src=req.dst, dst=req.src, apdu_type=4, segmented=False,
                      sequence=1, window=2, server=True)
        self.ctx.wire_segment_acks(self.step)
        check = self.ctx._pending[-1][2]
        self.assertTrue(check([req, last, ack])[0])
        ok, detail = check([req, last])
        self.assertFalse(ok)
        self.assertIn("no Segment-ACK", detail)


class LocalLimitTests(unittest.TestCase):
    def test_limits_apply_inside_and_are_restored_after_errors(self):
        from types import SimpleNamespace
        from bacnet_client import BACnetClient
        device = SimpleNamespace(maxApduLengthAccepted=1024, segmentationSupported="segmented-both",
                                 maxSegmentsAccepted=16)
        client = BACnetClient(SimpleNamespace(asap=SimpleNamespace(device_object=device)))
        with self.assertRaises(RuntimeError):
            with client.local_limits(50, "no-segmentation", 2):
                self.assertEqual((device.maxApduLengthAccepted, str(device.segmentationSupported),
                                  device.maxSegmentsAccepted), (50, "no-segmentation", 2))
                raise RuntimeError("abort")
        self.assertEqual((device.maxApduLengthAccepted, device.segmentationSupported,
                          device.maxSegmentsAccepted), (1024, "segmented-both", 16))


class BroadcastCaseTests(unittest.IsolatedAsyncioTestCase):
    async def setup_case(self, mask="/26"):
        ctx = Context(MagicMock(), "192.168.1.170:47808", {}, [], 0)
        ctx.inv.device = ("device", 0)
        ctx.local_address = "192.168.1.150" + mask
        ctx.capture_local = ("192.168.1.150", 47808)
        ctx.capture_broadcasts = ["255.255.255.255", "192.168.1.191"]
        ctx.result = TestResult("TC-DL-04", "Broadcast", [], "", [])
        ctx.who_is = AsyncMock(return_value=[{"device_id": 0, "address": ctx.iut}])
        await t_dl_broadcast(ctx)
        return ctx

    def packet(self, number, src, dst, service, *, bvlc=0x0B, sport=47808, dport=47808):
        return wire.Packet(
            number, 100 + number * .001, src, dst, sport, dport, bvlc, 1, None,
            service, 8 if service == 0 else None, 0 if service == 0 else None,
            None, None, None, None, None,
        )

    async def test_accepts_limited_and_mask_derived_broadcast_but_not_255_suffix(self):
        ctx = await self.setup_case()
        self.assertTrue(ctx.who_is.await_args.args[2].is_globalbroadcast)
        check = ctx._pending[0][2]
        request = self.packet(1, "192.168.1.150", "192.168.1.191", 8)
        response = self.packet(2, "192.168.1.170", "192.168.1.191", 0)
        for destination in ("192.168.1.191", "255.255.255.255"):
            self.assertTrue(check([request, replace(response, dst=destination)])[0])
        for bad in (
            replace(response, dst="192.168.1.255"),
            replace(response, dst="192.168.1.150"),
            replace(response, bvlc_function=0x0A),
            replace(response, dport=47809),
            replace(response, src="192.168.1.171"),
            replace(response, instance=1),
        ):
            self.assertFalse(check([request, bad])[0])
        self.assertFalse(check([response])[0])
        self.assertFalse(check([replace(request, src="192.168.1.151"), response])[0])

    async def test_network_port_mask_takes_precedence_over_pc_mask(self):
        ctx = await self.setup_case("/24")
        oid = ("networkPort", 1)
        ctx.inv.objects = [ctx.device, oid]
        ctx.inv.values[(oid, "ipAddress")] = bytes((192, 168, 1, 170))
        ctx.inv.values[(oid, "ipSubnetMask")] = bytes((255, 255, 255, 192))
        self.assertEqual(ctx.broadcast_addresses(), {"255.255.255.255", "192.168.1.191"})
        ctx.result = TestResult("TC-DL-04", "Broadcast", [], "", [])
        ctx.who_is.reset_mock()
        await t_dl_broadcast(ctx)
        ctx.who_is.assert_not_awaited()
        self.assertEqual(ctx.result.steps[0].verdict, "SKIP")

    async def test_unknown_mask_is_incomplete_not_a_false_pass_or_device_failure(self):
        ctx = await self.setup_case("")
        request = self.packet(1, "192.168.1.150", "192.168.1.191", 8)
        response = self.packet(2, "192.168.1.170", "192.168.1.191", 0)
        ctx.result.start = ctx.result.steps[0].start = 100
        ctx.result.end = ctx.result.steps[0].end = 103
        runner = Runner(MagicMock(), ctx.iut, Path("."), interface="")
        runner.ctx = ctx
        with patch("conformance.wire.read_packets", return_value=[request, response]):
            await runner._evaluate_wire(ctx.result, Path("capture.pcapng"))
        self.assertEqual(ctx.result.steps[0].wire[0].verdict, "SKIP")
        self.assertEqual(ctx.result.steps[0].final, "SKIP")

    async def test_dl04_recovers_a_client_missed_broadcast_iam(self):
        ctx = await self.setup_case()
        ctx.capture_path = Path("capture.pcapng")
        ctx.client.safe_who_is = AsyncMock(return_value=[])
        del ctx.who_is
        ctx.result = TestResult("TC-DL-04", "Broadcast", [], "", [])
        ctx._pending = []
        request = wire.BindingFrame(1, 100, "192.168.1.150", "192.168.1.191", 47808, 47808,
                                   WhoIsRequest(deviceInstanceRangeLowLimit=0, deviceInstanceRangeHighLimit=0),
                                   0x0B)
        response = wire.BindingFrame(2, 100.001, "192.168.1.170", "192.168.1.191", 47808, 47808,
                                    wire._decode_binding_apdu(I_AM), 0x0B)
        with patch("conformance.wire.read_binding_frames", return_value=[request, response]), \
                patch("conformance.engine.time.time", return_value=100.04):
            await t_dl_broadcast(ctx)
        self.assertEqual(ctx.result.steps[0].verdict, "PASS")
        self.assertIn("[INFO] Wireshark verified", ctx.result.steps[0].notes[0])

    async def test_invalid_configured_broadcast_is_not_sent(self):
        ctx = await self.setup_case()
        ctx.cfg["broadcast"] = "192.168.1.255"
        ctx.result = TestResult("TC-DL-04", "Broadcast", [], "", [])
        ctx.who_is.reset_mock()
        await t_dl_broadcast(ctx)
        ctx.who_is.assert_not_awaited()
        self.assertEqual(ctx.result.steps[0].verdict, "FAIL")


if __name__ == "__main__":
    unittest.main()
