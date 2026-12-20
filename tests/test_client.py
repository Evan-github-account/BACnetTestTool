import asyncio
import os
import socket
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from bacpypes3.apdu import IAmRequest
from bacpypes3.local.device import DeviceObject
from bacpypes3.pdu import Address

from bacnet_tool.client import BACnetClient, CustomBACnetApp, create_bacnet_app


I_AM = bytes.fromhex("810b001401001000c4020000002205c4910021a0")
I_HAVE = bytes.fromhex("810b001b01001001c402000000c402000000750700424e45544950")


class ReplyProtocol(asyncio.DatagramProtocol):
    def __init__(self):
        self.reply = I_AM

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(self.reply, addr)


class ClientReceiveTests(unittest.IsolatedAsyncioTestCase):
    def _setupAsyncioRunner(self):
        self._asyncioRunner = asyncio.Runner(debug=True, loop_factory=asyncio.SelectorEventLoop)

    async def test_empty_collectors_are_removed_by_identity(self):
        app = await create_bacnet_app(local_address="127.0.0.1:0")
        self.addCleanup(app.close)
        first = app.start_i_am_collector()
        second = app.start_i_am_collector()
        app.stop_i_am_collector(second)
        self.assertEqual(len(app._i_am_collectors), 1)
        self.assertIs(app._i_am_collectors[0], first)
        app.stop_i_am_collector(second)
        self.assertIs(app._i_am_collectors[0], first)

    async def test_close_before_bind_does_not_leave_an_endpoint(self):
        app = CustomBACnetApp(
            DeviceObject(objectIdentifier=("device", 599), objectName="test"),
            Address("127.0.0.1:0"),
        )
        self.addCleanup(app.close)
        server = app.normal.server
        tasks = list(server._transport_tasks)
        app.close()
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.sleep(0)
        self.assertTrue(all(task.cancelled() for task in tasks))
        self.assertIsNone(server.local_transport)

    async def test_endpoint_finishing_during_close_is_closed(self):
        entered = asyncio.Event()
        transport = MagicMock()

        async def late_endpoint(*args, **kwargs):
            entered.set()
            try:
                await asyncio.Future()
            except asyncio.CancelledError:
                return transport, MagicMock()

        with patch("bacnet_tool.client._ClientDatagramServer.retrying_create_datagram_endpoint",
                   new=late_endpoint):
            app = CustomBACnetApp(
                DeviceObject(objectIdentifier=("device", 599), objectName="test"),
                Address("127.0.0.1:0"),
            )
            self.addCleanup(app.close)
            await entered.wait()
            app.close()
            await asyncio.gather(*app.normal.server._transport_tasks)
            await asyncio.sleep(0)
        transport.close.assert_called_once()
        self.assertIsNone(app.normal.server.local_transport)

    async def test_create_reports_bind_failure_instead_of_retrying_forever(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as occupied:
            if os.name == "nt":
                occupied.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            occupied.bind(("127.0.0.1", 0))
            address = "127.0.0.1:%d" % occupied.getsockname()[1]
            with self.assertLogs("bacnet_client", level="ERROR"):
                with self.assertRaises(OSError):
                    await asyncio.wait_for(create_bacnet_app(local_address=address), .5)

    async def test_cancelled_startup_cancels_pending_endpoint(self):
        entered = asyncio.Event()

        async def hold(*args, **kwargs):
            entered.set()
            await asyncio.Future()

        with patch("bacnet_tool.client._ClientDatagramServer.retrying_create_datagram_endpoint",
                   new=hold):
            creation = asyncio.create_task(create_bacnet_app(local_address="127.0.0.1:0"))
            await entered.wait()
            creation.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await creation
        await asyncio.sleep(0)

    async def test_actual_udp_announcements_are_received_across_restarts(self):
        loop = asyncio.get_running_loop()
        transport, peer = await loop.create_datagram_endpoint(
            ReplyProtocol, local_addr=("127.0.0.1", 0),
        )
        self.addCleanup(transport.close)
        target = "%s:%d" % transport.get_extra_info("sockname")
        address = "127.0.0.1:0"
        for _ in range(3):
            app = await create_bacnet_app(local_address=address)
            self.addCleanup(app.close)
            server = app.normal.server
            self.assertIsNotNone(server.local_transport)
            address = "%s:%d" % server.local_transport.get_extra_info("sockname")
            client = BACnetClient(app)
            peer.reply = I_AM
            devices = await client.safe_who_is(0, 0, target, timeout=.3)
            self.assertEqual([d["device_id"] for d in devices], [0])
            self.assertEqual(devices[0]["max_apdu"], 1476)
            self.assertTrue(0 <= devices[0]["response_ms"] < 1000)
            self.assertNotIn("rx_time", devices[0])
            peer.reply = I_HAVE
            objects = await client.safe_who_has(
                obj_id=("device", 0), address=target, timeout=.3,
            )
            self.assertEqual([o["object_name"] for o in objects], ["BNETIP"])
            self.assertTrue(0 <= objects[0]["response_ms"] < 1000)
            self.assertGreaterEqual(server.rx_count, 2)
            self.assertEqual(server.dispatch_errors, 0)
            client.close()
            await asyncio.sleep(0)

    async def test_discovery_reports_each_reply_before_the_wait_ends(self):
        loop = asyncio.get_running_loop()
        transport, peer = await loop.create_datagram_endpoint(
            ReplyProtocol, local_addr=("127.0.0.1", 0),
        )
        self.addCleanup(transport.close)
        target = "%s:%d" % transport.get_extra_info("sockname")
        app = await create_bacnet_app(local_address="127.0.0.1:0")
        self.addCleanup(app.close)
        client = BACnetClient(app)

        for reply, call in (
            (I_AM, lambda found: client.safe_who_is(0, 0, target, timeout=1, on_found=found)),
            (I_HAVE, lambda found: client.safe_who_has(
                obj_id=("device", 0), address=target, timeout=1, on_found=found)),
        ):
            peer.reply = reply
            arrived = asyncio.Event()
            seen = []
            task = asyncio.create_task(call(lambda info: (seen.append(info), arrived.set())))
            await asyncio.wait_for(arrived.wait(), .5)
            self.assertFalse(task.done())
            result = await task
            self.assertEqual([i["device_id"] for i in seen], [i["device_id"] for i in result])
            self.assertIsNotNone(seen[0]["response_ms"])
        self.assertEqual(app._i_have_listeners, [])

    async def test_parent_handler_error_does_not_hide_iam_from_collector(self):
        app = await create_bacnet_app(local_address="127.0.0.1:0")
        self.addCleanup(app.close)
        collector = app.start_i_am_collector()
        server = app.normal.server
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            asyncio.DatagramProtocol, local_addr=("127.0.0.1", 0),
        )
        self.addCleanup(transport.close)
        with patch("bacpypes3.ipv4.app.NormalApplication.do_IAmRequest",
                   new=AsyncMock(side_effect=RuntimeError("stale future"))):
            with self.assertLogs("bacnet_client", level="ERROR") as messages:
                transport.sendto(I_AM, server.local_transport.get_extra_info("sockname"))
                for _ in range(100):
                    if server.dispatch_errors:
                        break
                    await asyncio.sleep(.001)
        self.assertIn(0, collector)
        self.assertEqual(server.dispatch_errors, 1)
        self.assertIn("I-Am handling failed", messages.output[0])

    async def test_incomplete_iam_is_not_collected(self):
        app = await create_bacnet_app(local_address="127.0.0.1:0")
        self.addCleanup(app.close)
        collector = app.start_i_am_collector()
        with self.assertRaises(ValueError):
            await app.do_IAmRequest(IAmRequest(
                iAmDeviceIdentifier=("device", 0), maxAPDULengthAccepted=1476, vendorID=160,
            ))
        self.assertEqual(collector, {})


if __name__ == "__main__":
    unittest.main()
