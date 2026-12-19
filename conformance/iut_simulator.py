"""Simulated IUT (implementation under test) for trying the conformance tool
without real hardware.

It mirrors the BTL checklist of the real product: Device, AI, AO, AV, BI, BO,
BV, Positive Integer Value and Network Port objects; ReadProperty,
WriteProperty, Who-Is/I-Am, Who-Has/I-Have and DeviceCommunicationControl.

Run:   python -m conformance.iut_simulator --address 127.0.0.1/8:47809 --device-id 1234

then point the tool at 127.0.0.1:47809 (capture interface: loopback).
"""

import argparse
import asyncio
import logging

from bacpypes3.argparse import SimpleArgumentParser  # noqa: F401  (registers vendor info)
from bacpypes3.ipv4.app import NormalApplication
from bacpypes3.local.analog import AnalogInputObject, AnalogOutputObject, AnalogValueObject
from bacpypes3.local.binary import BinaryInputObject, BinaryOutputObject, BinaryValueObject
from bacpypes3.local.device import DeviceObject
from bacpypes3.local.networkport import NetworkPortObject
from bacpypes3.local.object import Object as _LocalObject
from bacpypes3.object import PositiveIntegerValueObject as _PIV
from bacpypes3.pdu import Address
from bacpypes3.service.device import DeviceCommunicationControlServices


class PositiveIntegerValueObject(_LocalObject, _PIV):
    pass


WILDCARD_DEVICE = 4194303


class SimApplication(NormalApplication, DeviceCommunicationControlServices):
    @property
    def smap(self):
        # bacpypes3's DCC service expects "smap"; the DCC state lives in the ASAP
        return self.asap

    async def indication(self, apdu) -> None:
        # DCC DISABLE: drop everything except DCC, ReinitializeDevice, Who-Has, Who-Is
        # (bacpypes3 0.1.0 tests the raw PDU there, so its own filter never triggers)
        if str(self.asap.dccEnableDisable) == "disable":
            name = type(apdu).__name__
            if name not in (
                "DeviceCommunicationControlRequest",
                "ReinitializeDeviceRequest",
                "WhoHasRequest",
                "WhoIsRequest",
            ):
                return
        await super().indication(apdu)

    def _resolve_wildcard(self, apdu) -> None:
        oid = apdu.objectIdentifier
        if oid[1] == WILDCARD_DEVICE and str(oid[0]) == "device":
            apdu.objectIdentifier = self.device_object.objectIdentifier

    async def do_ReadPropertyRequest(self, apdu) -> None:
        self._resolve_wildcard(apdu)
        await super().do_ReadPropertyRequest(apdu)

    async def do_WritePropertyRequest(self, apdu) -> None:
        self._resolve_wildcard(apdu)
        await super().do_WritePropertyRequest(apdu)


def build(address: str, device_id: int) -> SimApplication:
    device = DeviceObject(
        objectIdentifier=("device", device_id),
        objectName="SIM-IUT",
        vendorIdentifier=999,
        vendorName="Simulated Vendor",
        modelName="IUT-Simulator",
        description="Simulated BACnet IUT",
        utcOffset=-480,
    )
    app = SimApplication(device, Address(address))
    common = dict(statusFlags=[0, 0, 0, 0], eventState="normal", outOfService=False)
    objects = [
        AnalogInputObject(objectIdentifier=("analogInput", 0), objectName="AI0",
                          presentValue=21.5, units="degreesCelsius", description="AI zero", **common),
        AnalogOutputObject(objectIdentifier=("analogOutput", 0), objectName="AO0",
                           presentValue=0.0, relinquishDefault=0.0, units="percent", **common),
        AnalogValueObject(objectIdentifier=("analogValue", 0), objectName="AV0",
                          presentValue=5.0, units="noUnits", description="AV zero", **common),
        BinaryInputObject(objectIdentifier=("binaryInput", 0), objectName="BI0",
                          presentValue="inactive", polarity="normal", **common),
        BinaryOutputObject(objectIdentifier=("binaryOutput", 0), objectName="BO0",
                           presentValue="inactive", relinquishDefault="inactive", polarity="normal", **common),
        BinaryValueObject(objectIdentifier=("binaryValue", 0), objectName="BV0",
                          presentValue="inactive", **common),
        PositiveIntegerValueObject(objectIdentifier=("positiveIntegerValue", 0), objectName="PIV0",
                                   presentValue=7, units="noUnits", outOfService=False,
                                   statusFlags=[0, 0, 0, 0]),
        NetworkPortObject(address, objectIdentifier=("networkPort", 1), objectName="NP1"),
    ]
    for obj in objects:
        if isinstance(obj, NetworkPortObject):
            # describe the existing link only; add_object() would bind a second one
            app.objectName[obj.objectName] = obj
            app.objectIdentifier[obj.objectIdentifier] = obj
            obj._app = app
        else:
            app.add_object(obj)
    return app


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--address", default="127.0.0.1/8:47809")
    parser.add_argument("--device-id", type=int, default=1234)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    app = build(args.address, args.device_id)
    logging.info("Simulated IUT device %s listening on %s (Ctrl+C to stop)", args.device_id, args.address)
    try:
        await asyncio.Future()
    finally:
        app.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
