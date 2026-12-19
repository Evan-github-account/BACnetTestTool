"""BACnet/IP client wrapper built on bacpypes3.

Supported services
------------------
* Who-Is / I-Am                      -> BACnetClient.safe_who_is
* Who-Has / I-Have                   -> BACnetClient.safe_who_has
* ReadProperty                       -> BACnetClient.safe_read
* WriteProperty                      -> BACnetClient.safe_write
* DeviceCommunicationControl (DCC)   -> BACnetClient.safe_device_communication_control

Proprietary properties
----------------------
``property_name`` may be a standard name ("presentValue"), a name with an
array index ("priorityArray[8]"), a property number (512) or a numeric
string ("512").  When bacpypes3 does not know the datatype of the property
(e.g. vendor proprietary properties >= 512), the value is read and written
as a raw BACnet ``Any``:

* read  -> application-tagged values are decoded automatically
           (one value -> scalar, several -> list).
* write -> the datatype is taken from ``datatype`` ("real", "unsigned",
           "integer", "boolean", "enumerated", "string", "octetstring",
           "double", "null", "date", "time", "objectidentifier",
           "bitstring") or inferred from the Python value
           (bool->Boolean, int>=0->Unsigned, int<0->Integer, float->Real,
           str->CharacterString, bytes->OctetString, None->Null).
"""

import asyncio
import contextlib
import ipaddress
import os
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Type, Union

from bacpypes3.app import Application, DeviceInfo
from bacpypes3.appservice import ApplicationServiceAccessPoint
from bacpypes3.apdu import (
    AbortPDU,
    DeviceCommunicationControlRequest,
    Error,
    ErrorRejectAbortNack,
    ReadPropertyACK,
    ReadPropertyRequest,
    RejectPDU,
    SimpleAckPDU,
    WritePropertyRequest,
)
from bacpypes3.basetypes import ErrorType, ObjectType, PropertyIdentifier, Segmentation
from bacpypes3.vendor import get_vendor_info
from bacpypes3.constructeddata import Any as BACnetAny
from bacpypes3.constructeddata import Array
from bacpypes3.comm import bind
from bacpypes3.ipv4 import IPv4DatagramProtocol, IPv4DatagramServer
from bacpypes3.ipv4.app import NormalApplication
from bacpypes3.ipv4.bvll import BVLLCodec
from bacpypes3.ipv4.link import NormalLinkLayer
from bacpypes3.ipv4.service import BIPNormal, UDPMultiplexer
from bacpypes3.local.device import DeviceObject
from bacpypes3.netservice import NetworkServiceAccessPoint, NetworkServiceElement
from bacpypes3.pdu import Address, IPv4Address
from bacpypes3.primitivedata import (
    Atomic,
    BitString,
    Boolean,
    CharacterString,
    Date,
    Double,
    Enumerated,
    Integer,
    Null,
    ObjectIdentifier,
    OctetString,
    Real,
    TagClass,
    Time,
    Unsigned,
)

try:
    from config import LOCAL_ADDRESS, LOCAL_DEVICE_ID, LOCAL_DEVICE_NAME, VENDOR_ID
except ImportError:  # config.py is optional, the UI passes its own settings
    LOCAL_ADDRESS = "0.0.0.0"
    LOCAL_DEVICE_ID = 599
    LOCAL_DEVICE_NAME = "BACnetTestTool"
    VENDOR_ID = 999

try:
    from logger import logger
except ImportError:
    import logging

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logger = logging.getLogger("bacnet_client")


BACnetAddress = Union[Address, str]
ObjectID = Union[ObjectIdentifier, Tuple[Union[str, int], int], str]
PropertyRef = Union[PropertyIdentifier, str, int]
DataType = Union[str, Type[Atomic], None]
WriteItem = Union[
    Tuple[ObjectID, PropertyRef, Any],
    Tuple[ObjectID, PropertyRef, Any, Optional[int]],
]
WriteList = Sequence[WriteItem]
ReadResult = Dict[str, Any]

DEFAULT_BACNET_PORT = 47808

DCC_ENABLE_VALUES = ("enable", "disable", "disableInitiation")

_DATATYPES: Dict[str, Type[Atomic]] = {
    "null": Null,
    "boolean": Boolean,
    "bool": Boolean,
    "unsigned": Unsigned,
    "uint": Unsigned,
    "integer": Integer,
    "int": Integer,
    "real": Real,
    "float": Real,
    "double": Double,
    "octetstring": OctetString,
    "octets": OctetString,
    "characterstring": CharacterString,
    "string": CharacterString,
    "str": CharacterString,
    "bitstring": BitString,
    "enumerated": Enumerated,
    "enum": Enumerated,
    "date": Date,
    "time": Time,
    "objectidentifier": ObjectIdentifier,
    "objectid": ObjectIdentifier,
}


# --------------------------------------------------------------------------- #
# Application
# --------------------------------------------------------------------------- #


class _ClientDatagramProtocol(IPv4DatagramProtocol):
    def datagram_received(self, data, addr):
        self.server.rx_count += 1
        super().datagram_received(data, addr)

    def error_received(self, exc):
        logger.warning("BACnet UDP socket error on %s: %s", self.server.local_address, exc)

    def connection_lost(self, exc):
        if not self.server.closed:
            logger.error("BACnet UDP receive endpoint lost on %s: %s",
                         self.server.local_address, exc)


class _ClientDatagramServer(IPv4DatagramServer):
    """Keep endpoint fixes in exported source, rather than in site-packages."""

    def __init__(self, *args, **kwargs):
        self.closed = False
        self.rx_count = 0
        self.dispatch_errors = 0
        self._local_transport_ready = asyncio.Event()
        super().__init__(*args, **kwargs)

    async def retrying_create_datagram_endpoint(self, loop, addrTuple, bind_socket=None):
        def protocol_factory():
            protocol = _ClientDatagramProtocol()
            # The endpoint can receive before the transport's done callback runs.
            protocol.server = self
            return protocol

        if bind_socket is not None:
            return await loop.create_datagram_endpoint(protocol_factory, sock=bind_socket)
        return await loop.create_datagram_endpoint(
            protocol_factory, local_addr=addrTuple, allow_broadcast=True,
            reuse_port=os.name != "nt",
        )

    def _accept_endpoint(self, task):
        if task.cancelled() or task.exception() is not None:
            return False
        if self.closed:
            task.result()[0].close()
            return False
        return True

    def set_local_transport_protocol(self, address, task):
        if self._accept_endpoint(task):
            super().set_local_transport_protocol(address, task)
            self._local_transport_ready.set()

    def set_broadcast_transport_protocol(self, address, task):
        if self._accept_endpoint(task):
            super().set_broadcast_transport_protocol(address, task)

    async def wait_ready(self):
        if self.closed:
            raise RuntimeError("BACnet UDP endpoint is closed")
        await asyncio.gather(*self._transport_tasks)
        await self._local_transport_ready.wait()
        if self.closed:
            raise RuntimeError("BACnet UDP endpoint is closed")

    async def confirmation(self, pdu):
        if self.closed or pdu.pduSource.addrTuple == self.local_address:
            return
        try:
            await self.response(pdu)
        except Exception:
            self.dispatch_errors += 1
            logger.exception("BACnet incoming UDP decode/dispatch failed from %s", pdu.pduSource)

    def close(self):
        self.closed = True
        for task in self._transport_tasks:
            if not task.done():
                task.cancel()
            elif not task.cancelled() and task.exception() is None:
                task.result()[0].close()
        super().close()


class _ClientLinkLayer(NormalLinkLayer):
    def __init__(self, local_address, bind_socket=None):
        # bacpypes3 0.1.0 has no datagram-server factory hook.
        BIPNormal.__init__(self)
        self.codec = BVLLCodec()
        self.multiplexer = UDPMultiplexer()
        self.server = _ClientDatagramServer(local_address, bind_socket=bind_socket)
        bind(self, self.codec, self.multiplexer.annexJ)
        bind(self.multiplexer, self.server)


class _IAmCollector(dict):
    """device_id -> I-Am info; ``on_new(info)`` is called for each new device."""

    def __init__(self, on_new: Optional[Callable[[Dict[str, Any]], None]] = None):
        super().__init__()
        self.on_new = on_new


class CustomBACnetApp(NormalApplication):
    """NormalApplication that lets callers collect every incoming I-Am.

    bacpypes3's own ``who_is()`` future only matches I-Am replies whose source
    equals the destination address, so a Who-Is sent to a directed broadcast
    (e.g. 192.168.1.255) would never collect anything.  Collectors registered
    here receive every I-Am while they are active.
    """

    def __init__(self, device_object, local_address, device_info_cache=None, bind_socket=None):
        if not isinstance(device_object, DeviceObject):
            raise TypeError(f"device_object: {type(device_object)}")
        if not isinstance(local_address, IPv4Address):
            raise TypeError(f"local_address: {type(local_address)}")
        Application.__init__(self, device_info_cache=device_info_cache)
        self._i_am_collectors: List[_IAmCollector] = []
        self._i_have_listeners: List[Callable[[Any], None]] = []
        self.i_am_count = 0
        self.i_have_count = 0
        self.asap = ApplicationServiceAccessPoint(device_object, self.device_info_cache)
        self.nsap = NetworkServiceAccessPoint()
        self.nse = NetworkServiceElement()
        bind(self.nse, self.nsap)
        bind(self, self.asap, self.nsap)
        self.normal = _ClientLinkLayer(local_address, bind_socket=bind_socket)
        self.nsap.bind(self.normal, address=local_address)
        self.add_object(device_object)

    async def do_IAmRequest(self, apdu) -> None:
        rx_time = time.perf_counter()
        if any(getattr(apdu, field, None) is None for field in (
            "iAmDeviceIdentifier", "maxAPDULengthAccepted", "segmentationSupported", "vendorID",
        )):
            raise ValueError("I-Am is missing required parameters")
        device_info = {
            "device_id": apdu.iAmDeviceIdentifier[1],
            "address": str(apdu.pduSource),
            "vendor_id": int(apdu.vendorID),
            "max_apdu": int(apdu.maxAPDULengthAccepted),
            "segmentation": str(apdu.segmentationSupported),
            "rx_time": rx_time,
        }
        self.i_am_count += 1
        for collector in list(self._i_am_collectors):
            if device_info["device_id"] in collector:
                continue
            collector[device_info["device_id"]] = dict(device_info)
            if collector.on_new is not None:
                try:
                    collector.on_new(dict(device_info))
                except Exception:
                    logger.exception("I-Am listener failed")
        # A stale library future must not prevent our collectors seeing the I-Am.
        try:
            await super().do_IAmRequest(apdu)
        except Exception:
            self.normal.server.dispatch_errors += 1
            logger.exception("BACnet I-Am handling failed after collector notification")
            raise

    async def do_IHaveRequest(self, apdu) -> None:
        apdu._rx_time = time.perf_counter()
        self.i_have_count += 1
        for listener in list(self._i_have_listeners):
            try:
                listener(apdu)
            except Exception:
                logger.exception("I-Have listener failed")
        try:
            await super().do_IHaveRequest(apdu)
        except Exception:
            self.normal.server.dispatch_errors += 1
            logger.exception("BACnet I-Have handling failed")
            raise

    async def wait_ready(self):
        await self.normal.server.wait_ready()

    def receive_counts(self):
        server = self.normal.server
        return (server.rx_count, self.i_am_count, self.i_have_count, server.dispatch_errors)

    def close(self):
        super().close()
        for name in ("_who_is_futures", "_who_has_futures"):
            for pending in list(getattr(self, name, [])):
                pending.future.cancel()

    def start_i_am_collector(self, on_new: Optional[Callable[[Dict[str, Any]], None]] = None) -> _IAmCollector:
        collector = _IAmCollector(on_new)
        self._i_am_collectors.append(collector)
        return collector

    def stop_i_am_collector(self, collector: Dict[int, Dict[str, Any]]) -> None:
        for index, active in enumerate(self._i_am_collectors):
            if active is collector:
                del self._i_am_collectors[index]
                break


def _with_response(info: Dict[str, Any], sent_at: List[float]) -> Dict[str, Any]:
    info = dict(info)
    info["response_ms"] = _response_ms(sent_at, info.pop("rx_time", None))
    return info


def _i_have_info(apdu: Any, sent_at: List[float]) -> Dict[str, Any]:
    return {
        "device_id": apdu.deviceIdentifier[1],
        "object_id": apdu.objectIdentifier,
        "object_name": str(apdu.objectName),
        "address": str(apdu.pduSource),
        "response_ms": _response_ms(sent_at, getattr(apdu, "_rx_time", None)),
    }


def _response_ms(sent_at: List[float], rx_time: Optional[float]) -> Optional[float]:
    """ms from the latest request sent before ``rx_time`` until it arrived."""
    if rx_time is None:
        return None
    earlier = [t for t in sent_at if t <= rx_time]
    return (rx_time - max(earlier)) * 1000 if earlier else None


async def create_bacnet_app(
    local_address: Optional[str] = None,
    device_id: Optional[int] = None,
    device_name: Optional[str] = None,
    vendor_id: Optional[int] = None,
) -> CustomBACnetApp:
    """Create a local BACnet application; arguments default to config.py."""
    try:
        local_device = DeviceObject(
            objectIdentifier=("device", LOCAL_DEVICE_ID if device_id is None else device_id),
            objectName=device_name or LOCAL_DEVICE_NAME,
            vendorIdentifier=VENDOR_ID if vendor_id is None else vendor_id,
        )
        app = CustomBACnetApp(local_device, Address(local_address or LOCAL_ADDRESS))
        try:
            await asyncio.wait_for(app.wait_ready(), timeout=5.0)
        except BaseException:
            app.close()
            raise
        logger.info("BACnet UDP ready: local=%s, broadcast=%s",
                    app.normal.server.local_transport.get_extra_info("sockname"),
                    app.normal.server.broadcast_address)
        return app
    except Exception:
        logger.exception("Failed to create BACnet application")
        raise


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _normalize_address(address: BACnetAddress) -> Address:
    if isinstance(address, Address):
        return address
    return Address(address)


def _to_who_is_address(address: str) -> str:
    """Turn "192.168.1.0/24[:port]" into its directed broadcast address.

    Plain addresses ("192.168.1.255:47808", "192.168.1.170") are returned as
    they are, so a Who-Is can also be sent unicast to a single device.
    """
    if "/" not in address:
        return address
    try:
        host, _, port = address.partition(":")
        network = ipaddress.ip_network(host, strict=False)
        return f"{network.broadcast_address}:{port or DEFAULT_BACNET_PORT}"
    except ValueError:
        return address


def _normalize_object_identifier(obj_id: ObjectID) -> ObjectIdentifier:
    if isinstance(obj_id, ObjectIdentifier):
        return obj_id
    return ObjectIdentifier(obj_id)


def _split_property(prop: PropertyRef) -> Tuple[PropertyIdentifier, Optional[int]]:
    """Return (PropertyIdentifier, array_index) for a name, number or "name[idx]"."""
    if isinstance(prop, PropertyIdentifier):
        return prop, None
    if isinstance(prop, int):
        return PropertyIdentifier(prop), None

    text = str(prop).strip()
    array_index: Optional[int] = None
    if text.endswith("]") and "[" in text:
        text, _, index_text = text[:-1].partition("[")
        array_index = int(index_text)
    if text.isdigit():
        return PropertyIdentifier(int(text)), array_index
    return PropertyIdentifier(text), array_index


_ALWAYS_PRESENT = ["objectIdentifier", "objectName", "objectType", "propertyList"]


def _property_name(prop: Any) -> str:
    """PropertyIdentifier -> camelCase name ("presentValue") or number ("512")."""
    prop = prop if isinstance(prop, PropertyIdentifier) else PropertyIdentifier(prop)
    return getattr(prop, "attr", None) or str(int(prop))


def standard_properties(object_type: Any) -> List[str]:
    """Properties bacpypes3 defines for a standard object type ([] if unknown)."""
    try:
        object_class = get_vendor_info(0).get_object_class(ObjectType(object_type))
    except Exception:
        return []
    if object_class is None:
        return []
    return list(getattr(object_class, "_elements", {}).keys())


def _describe_error(response: Any) -> str:
    if isinstance(response, Error):
        return f"Error {response.errorClass}/{response.errorCode}"
    if isinstance(response, RejectPDU):
        return f"Reject {response.reason}"
    if isinstance(response, AbortPDU):
        return f"Abort {response.reason}"
    return repr(response)


def _decode_any(value: BACnetAny) -> Any:
    """Decode a raw BACnet Any (unknown datatype) into bacpypes3 primitives."""
    tags = list(value.tagList)
    # a decoded propertyValue keeps its [3] opening/closing wrapper tags
    if (
        len(tags) >= 2
        and tags[0].tag_class == TagClass.opening
        and tags[-1].tag_class == TagClass.closing
        and tags[0].tag_number == tags[-1].tag_number
    ):
        tags = tags[1:-1]
    if not tags:
        return None
    if all(tag.tag_class == TagClass.application for tag in tags):
        objects = [tag.app_to_object() for tag in tags]
        return objects[0] if len(objects) == 1 else objects
    # constructed / context tagged data: give the raw value back to the caller
    logger.warning("Constructed value with context tags, returning raw Any")
    return value


def _to_atomic(value: Any, datatype: DataType = None) -> Atomic:
    """Build a primitive BACnet value for writing a property of unknown type."""
    if datatype is not None:
        if isinstance(datatype, str):
            try:
                datatype = _DATATYPES[datatype.lower()]
            except KeyError:
                raise ValueError(
                    f"Unknown datatype {datatype!r}, use one of {sorted(_DATATYPES)}"
                ) from None
        if isinstance(value, datatype):
            return value
        if datatype is Null:
            return Null(())
        if datatype is OctetString and isinstance(value, str):
            return OctetString(bytes.fromhex(value))
        if datatype is Boolean and isinstance(value, str):
            return Boolean(value.strip().lower() in {"1", "true", "on", "active"})
        return datatype(value)

    if isinstance(value, Atomic):
        return value
    if value is None:
        return Null(())
    if isinstance(value, bool):
        return Boolean(value)
    if isinstance(value, int):
        return Unsigned(value) if value >= 0 else Integer(value)
    if isinstance(value, float):
        return Real(value)
    if isinstance(value, str):
        return CharacterString(value)
    if isinstance(value, (bytes, bytearray)):
        return OctetString(bytes(value))
    raise TypeError(f"Cannot infer BACnet datatype for {value!r}, pass datatype=")


# --------------------------------------------------------------------------- #
# Client
# --------------------------------------------------------------------------- #


class BACnetClient:
    """Wrapper for BACnet application operations.

    All ``safe_*`` methods log failures and return None / False / [] instead
    of raising, so they can be used directly from test scripts and the CLI.
    """

    def __init__(self, app: NormalApplication):
        self._app = app

    @classmethod
    async def create_from_local_config(cls) -> "BACnetClient":
        return cls(await create_bacnet_app())

    @property
    def app(self) -> NormalApplication:
        return self._app

    def close(self) -> None:
        self._app.close()

    # ------------------------------------------------------------------ #
    # internal
    # ------------------------------------------------------------------ #

    async def _send_confirmed(self, request: Any, timing: Optional[List[float]] = None) -> Any:
        """Send a confirmed request, raising RuntimeError on Error/Reject/Abort.

        ``timing`` (optional list) receives the request -> reply time in ms,
        measured with the high-resolution performance counter.
        """
        started = time.perf_counter()
        try:
            response = await self._app.request(request)
            if timing is not None:
                timing.append((time.perf_counter() - started) * 1000)
        except ErrorRejectAbortNack as err:
            if timing is not None:
                timing.append((time.perf_counter() - started) * 1000)
            raise RuntimeError(_describe_error(err)) from None
        if isinstance(response, ErrorRejectAbortNack):
            raise RuntimeError(_describe_error(response))
        return response

    def _log_discovery_miss(self, service, before):
        if before is None:
            return
        after = self._app.receive_counts()
        delta = tuple(end - start for start, end in zip(before, after))
        logger.info(
            "%s: no matching response; receive counters during discovery: "
            "UDP=%d, I-Am=%d, I-Have=%d, dispatch errors=%d. "
            "UDP=0 means no datagram reached this client's receive callback, "
            "not that the IUT sent nothing.",
            service, *delta,
        )

    async def _property_type(
        self,
        address: Address,
        obj_id: ObjectIdentifier,
        prop: PropertyIdentifier,
        array_index: Optional[int],
    ) -> Optional[type]:
        """Datatype of the property as known by bacpypes3, None when unknown."""
        # vendor info comes from the I-Am cache; registered vendor-specific
        # classes can define proprietary property types, otherwise None
        vendor_info = await self._app.get_vendor_info(device_address=address)
        object_class = vendor_info.get_object_class(obj_id[0])
        if object_class is None:
            return None
        property_type = object_class.get_property_type(prop)
        if property_type is None:
            return None
        if issubclass(property_type, Array) and array_index is not None:
            property_type = Unsigned if array_index == 0 else property_type._subtype
        return property_type

    async def _read(
        self,
        address: BACnetAddress,
        obj_id: ObjectID,
        property_name: PropertyRef,
        array_index: Optional[int] = None,
        timing: Optional[List[float]] = None,
    ) -> Any:
        addr = _normalize_address(address)
        objid = _normalize_object_identifier(obj_id)
        prop, parsed_index = _split_property(property_name)
        if parsed_index is not None:
            if array_index is not None and array_index != parsed_index:
                raise ValueError("array index conflict")
            array_index = parsed_index

        request = ReadPropertyRequest(
            objectIdentifier=objid,
            propertyIdentifier=prop,
            destination=addr,
        )
        if array_index is not None:
            request.propertyArrayIndex = array_index

        response = await self._send_confirmed(request, timing)
        if not isinstance(response, ReadPropertyACK):
            raise RuntimeError(f"Unexpected response {response!r}")

        property_type = await self._property_type(addr, objid, prop, array_index)
        if property_type is None:
            # proprietary / unknown property: decode by application tags
            return _decode_any(response.propertyValue)
        return response.propertyValue.cast_out(
            property_type, null=issubclass(property_type, Atomic)
        )

    async def _write(
        self,
        address: BACnetAddress,
        obj_id: ObjectID,
        property_name: PropertyRef,
        value: Any,
        priority: Optional[int] = None,
        array_index: Optional[int] = None,
        datatype: DataType = None,
    ) -> None:
        addr = _normalize_address(address)
        objid = _normalize_object_identifier(obj_id)
        prop, parsed_index = _split_property(property_name)
        if parsed_index is not None:
            if array_index is not None and array_index != parsed_index:
                raise ValueError("array index conflict")
            array_index = parsed_index
        if priority is not None and not 1 <= priority <= 16:
            raise ValueError("priority must be 1..16")

        property_type = None
        if datatype is None:
            property_type = await self._property_type(addr, objid, prop, array_index)

        if property_type is not None:
            # standard property: cast to the type defined by the standard
            if value is None and priority is not None:
                encoded = Null(())  # relinquish a commandable priority slot
            elif isinstance(value, (property_type, Null)):
                encoded = value
            else:
                encoded = property_type(value)
        else:
            # proprietary / unknown property or forced datatype
            encoded = _to_atomic(value, datatype)

        request = WritePropertyRequest(
            objectIdentifier=objid,
            propertyIdentifier=prop,
            propertyValue=BACnetAny(encoded),
            destination=addr,
        )
        if array_index is not None:
            request.propertyArrayIndex = array_index
        if priority is not None:
            request.priority = priority

        response = await self._send_confirmed(request)
        if not isinstance(response, SimpleAckPDU):
            raise RuntimeError(f"Unexpected response {response!r}")

    # ------------------------------------------------------------------ #
    # segmentation test helpers
    # ------------------------------------------------------------------ #

    @contextlib.contextmanager
    def local_limits(
        self,
        max_apdu: Optional[int] = None,
        segmentation: Optional[str] = None,
        max_segments: Optional[int] = None,
    ):
        """Temporarily change what our requests declare to the peer.

        bacpypes3 copies these from the local Device object into every new
        transaction, so they set the max-APDU, segmented-response-accepted
        and max-segments fields of requests sent inside the ``with`` block.
        """
        device = self._app.asap.device_object
        wanted = {
            "maxApduLengthAccepted": max_apdu,
            "segmentationSupported": Segmentation(segmentation) if segmentation is not None else None,
            "maxSegmentsAccepted": max_segments,
        }
        saved = {name: getattr(device, name) for name, value in wanted.items() if value is not None}
        try:
            for name, value in wanted.items():
                if value is not None:
                    setattr(device, name, value)
            yield
        finally:
            for name, value in saved.items():
                setattr(device, name, value)

    @contextlib.asynccontextmanager
    async def peer_limits(
        self,
        address: BACnetAddress,
        segmentation: Optional[str] = None,
        max_apdu: Optional[int] = None,
    ):
        """Temporarily assume the peer declared other limits in its I-Am, e.g. to send
        a segmented request it says it cannot receive, or to split a short request
        into ``max_apdu``-byte segments."""
        cache = self._app.device_info_cache
        addr = _normalize_address(address)
        info = await cache.get_device_info(addr)
        temporary = info is None
        if temporary:  # no I-Am seen from the peer: assume what the caller asks for
            info = DeviceInfo(-1, addr)
            info.segmentation_supported = Segmentation(segmentation or "segmented-both")
            cache.address_cache[addr] = info
        saved = (info.segmentation_supported, info.max_apdu_length_accepted)
        if segmentation is not None:
            info.segmentation_supported = Segmentation(segmentation)
        if max_apdu is not None:
            info.max_apdu_length_accepted = max_apdu
        try:
            yield
        finally:
            if temporary:
                if cache.address_cache.get(addr) is info:
                    del cache.address_cache[addr]
            else:
                info.segmentation_supported, info.max_apdu_length_accepted = saved

    async def read_multiple(
        self,
        address: BACnetAddress,
        obj_id: ObjectID,
        properties: Sequence[PropertyRef],
    ) -> List[Tuple[str, Any]]:
        """One ReadPropertyMultiple request: [(property name, value or "Error c/c"), ...].

        Duplicate references are kept; raises RuntimeError on Error/Reject/Abort.
        """
        addr = _normalize_address(address)
        objid = _normalize_object_identifier(obj_id)
        try:
            response = await self._app.read_property_multiple(addr, [objid, [str(p) for p in properties]])
        except ErrorRejectAbortNack as err:
            raise RuntimeError(_describe_error(err)) from None
        if isinstance(response, ErrorRejectAbortNack) or response is None:
            raise RuntimeError(_describe_error(response))
        results = []
        for _oid, prop, _index, value in response:
            if isinstance(value, ErrorType):
                value = f"Error {value.errorClass}/{value.errorCode}"
            results.append((_property_name(prop), value))
        return results

    # ------------------------------------------------------------------ #
    # raising API (for UIs that show the device's error reason)
    # ------------------------------------------------------------------ #

    async def read(
        self,
        address: BACnetAddress,
        obj_id: ObjectID,
        property_name: PropertyRef,
        array_index: Optional[int] = None,
    ) -> Any:
        """ReadProperty; raises RuntimeError("Error property/unknown-property") etc."""
        return await self._read(address, obj_id, property_name, array_index)

    async def write(
        self,
        address: BACnetAddress,
        obj_id: ObjectID,
        property_name: PropertyRef,
        value: Any,
        priority: Optional[int] = None,
        array_index: Optional[int] = None,
        datatype: DataType = None,
    ) -> None:
        """WriteProperty; raises RuntimeError with the device's error/reject/abort."""
        await self._write(address, obj_id, property_name, value, priority, array_index, datatype)

    async def read_properties(
        self,
        address: BACnetAddress,
        obj_id: ObjectID,
        properties: Sequence[PropertyRef],
        chunk_size: int = 20,
    ) -> List[Tuple[str, Any, Optional[str]]]:
        """Read many properties of one object: [(name, value, error), ...].

        Properties whose datatype bacpypes3 knows are read with
        ReadPropertyMultiple in chunks; proprietary / unknown ones (which RPM
        would return as None) and chunks whose RPM fails are read one by one
        with ReadProperty. ``error`` is None on success, otherwise a text such
        as "Error property/unknown-property".
        """
        addr = _normalize_address(address)
        objid = _normalize_object_identifier(obj_id)
        names = [str(p) if not isinstance(p, PropertyIdentifier) else _property_name(p) for p in properties]
        results: Dict[str, Tuple[Any, Optional[str]]] = {}

        vendor_info = await self._app.get_vendor_info(device_address=addr)
        object_class = vendor_info.get_object_class(objid[0])
        batch: List[str] = []
        single: List[str] = []
        for name in names:
            prop, index = _split_property(name)
            known = object_class is not None and object_class.get_property_type(prop) is not None
            (batch if known and index is None else single).append(name)

        use_rpm = True
        for start in range(0, len(batch), chunk_size):
            chunk = batch[start : start + chunk_size]
            if use_rpm:
                try:
                    try:
                        response = await self._app.read_property_multiple(addr, [objid, list(chunk)])
                    except ErrorRejectAbortNack as err:
                        raise RuntimeError(_describe_error(err)) from None
                    if isinstance(response, ErrorRejectAbortNack) or response is None:
                        raise RuntimeError(_describe_error(response))
                    for _oid, prop, _index, value in response:
                        name = _property_name(prop)
                        if isinstance(value, ErrorType):
                            results[name] = (None, f"Error {value.errorClass}/{value.errorCode}")
                        elif value is None:  # bacpypes3 could not decode it
                            single.append(name)
                        else:
                            results[name] = (value, None)
                    single.extend(n for n in chunk if n not in results and n not in single)
                    continue
                except Exception as exc:
                    logger.warning("ReadPropertyMultiple failed (%s), using ReadProperty", exc)
                    use_rpm = False
            single.extend(chunk)

        limit = asyncio.Semaphore(5)

        async def one(name: str) -> None:
            async with limit:
                try:
                    results[name] = (await self._read(addr, objid, name), None)
                except Exception as exc:
                    results[name] = (None, str(exc))

        await asyncio.gather(*(one(n) for n in dict.fromkeys(single)))
        return [(n, *results.get(n, (None, "no result"))) for n in names]

    # ------------------------------------------------------------------ #
    # ReadProperty
    # ------------------------------------------------------------------ #

    async def safe_read(
        self,
        address: BACnetAddress,
        obj_id: ObjectID,
        property_name: PropertyRef,
        array_index: Optional[int] = None,
    ) -> Any:
        """Read one property (standard or proprietary). Returns None on failure.

        Examples::

            await client.safe_read(ip, ("analogValue", 1), "presentValue")
            await client.safe_read(ip, ("analogValue", 1), "priorityArray[8]")
            await client.safe_read(ip, ("device", 1234), 512)       # proprietary
            await client.safe_read(ip, ("device", 1234), "512")     # proprietary
        """
        try:
            return await self._read(address, obj_id, property_name, array_index)
        except Exception as exc:
            logger.error("Read failed for %s %s: %s", obj_id, property_name, exc)
            return None

    async def safe_read_property_list(
        self,
        address: BACnetAddress,
        obj_id: ObjectID,
    ) -> Tuple[List[str], str]:
        """Return (property names, source) for an object.

        source is "device" when the object's propertyList was read from the
        device, or "standard" when the device does not support propertyList
        and the standard property set of the object type is used instead.
        Proprietary properties are returned as numeric strings ("512").
        """
        objid = _normalize_object_identifier(obj_id)
        try:
            values = await self._read(address, objid, "propertyList")
            if not isinstance(values, (list, tuple)):
                raise RuntimeError(f"unexpected propertyList value {values!r}")
            # propertyList excludes these four by definition (Clause 12.1.1.4.1)
            names = [_property_name(p) for p in values]
            head = [p for p in _ALWAYS_PRESENT if p not in names]
            logger.info("propertyList of %s: %d properties", objid, len(names))
            return head + names, "device"
        except Exception as exc:
            logger.warning(
                "propertyList not available for %s (%s), using standard properties", objid, exc
            )
            return standard_properties(objid[0]), "standard"

    async def safe_read_object_names(
        self,
        address: BACnetAddress,
        obj_ids: Sequence[ObjectID],
        chunk_size: int = 16,
        on_chunk: Optional[Callable[[Dict[ObjectIdentifier, str]], None]] = None,
    ) -> Dict[ObjectIdentifier, str]:
        """Read objectName of many objects; returns {ObjectIdentifier: name}.

        Uses ReadPropertyMultiple in chunks of ``chunk_size`` objects. A chunk
        that fails (RPM not supported, APDU too long, proprietary object type
        bacpypes3 cannot decode, ...) is retried with single ReadProperty
        requests, and RPM is not used again for the remaining chunks.
        ``on_chunk`` is called with the names of every finished chunk so a UI
        can fill in names progressively. Objects whose name cannot be read
        are left out of the result.
        """
        addr = _normalize_address(address)
        objids = [_normalize_object_identifier(o) for o in obj_ids]
        names: Dict[ObjectIdentifier, str] = {}
        use_rpm = True
        limit = asyncio.Semaphore(5)

        async def single(oid: ObjectIdentifier) -> None:
            async with limit:
                try:
                    names[oid] = str(await self._read(addr, oid, "objectName"))
                except Exception as exc:
                    logger.debug("objectName of %s failed: %s", oid, exc)

        for start in range(0, len(objids), chunk_size):
            chunk = objids[start : start + chunk_size]
            got: Dict[ObjectIdentifier, str] = {}
            if use_rpm:
                try:
                    params: List[Any] = []
                    for oid in chunk:
                        params += [oid, ["objectName"]]
                    try:
                        result = await self._app.read_property_multiple(addr, params)
                    except ErrorRejectAbortNack as err:
                        raise RuntimeError(_describe_error(err)) from None
                    if isinstance(result, ErrorRejectAbortNack) or result is None:
                        raise RuntimeError(_describe_error(result))
                    for objid, _prop, _index, value in result:
                        if not isinstance(value, (ErrorType, ErrorRejectAbortNack)):
                            got[ObjectIdentifier(objid)] = str(value)
                except Exception as exc:
                    logger.warning("ReadPropertyMultiple for names failed (%s), using ReadProperty", exc)
                    use_rpm = False
            if not use_rpm:
                before = set(names)
                await asyncio.gather(*(single(oid) for oid in chunk if oid not in got))
                got.update({k: v for k, v in names.items() if k not in before})
            names.update(got)
            if on_chunk is not None:
                on_chunk(got)

        logger.info("objectName: %d/%d objects named", len(names), len(objids))
        return names

    async def safe_read_multiple(
        self,
        address: BACnetAddress,
        obj_id: ObjectID,
        properties: Sequence[str],
    ) -> Optional[ReadResult]:
        """Read multiple properties from a BACnet object (ReadPropertyMultiple).

        Each value in the returned dict is the bacpypes3 result tuple
        (objectIdentifier, propertyIdentifier, arrayIndex, value).
        """
        try:
            values = await self._app.read_property_multiple(
                address=_normalize_address(address),
                parameter_list=[_normalize_object_identifier(obj_id), list(properties)],
            )
            return {prop: value for prop, value in zip(properties, values)}
        except Exception:
            logger.exception("Read multiple failed for %s %s", obj_id, properties)
            return None

    # ------------------------------------------------------------------ #
    # WriteProperty
    # ------------------------------------------------------------------ #

    async def safe_write(
        self,
        address: BACnetAddress,
        obj_id: ObjectID,
        property_name: PropertyRef,
        value: Any,
        priority: Optional[int] = None,
        array_index: Optional[int] = None,
        datatype: DataType = None,
    ) -> bool:
        """Write one property (standard or proprietary). Returns True on SimpleAck.

        ``datatype`` forces the encoding (needed for proprietary properties
        whose type cannot be inferred from the Python value), e.g.::

            await client.safe_write(ip, ("analogValue", 1), "presentValue", 12.5, priority=8)
            await client.safe_write(ip, ("analogValue", 1), "presentValue", None, priority=8)  # relinquish
            await client.safe_write(ip, ("device", 1234), 512, 10, datatype="unsigned")
            await client.safe_write(ip, ("device", 1234), 513, 1.5, datatype="real")
        """
        try:
            await self._write(
                address, obj_id, property_name, value, priority, array_index, datatype
            )
            return True
        except Exception as exc:
            logger.error("Write failed for %s %s: %s", obj_id, property_name, exc)
            return False

    async def safe_write_multiple(
        self,
        address: BACnetAddress,
        write_items: WriteList,
    ) -> bool:
        """Write several properties, one WriteProperty request per item.

        Items are (obj_id, property, value) or (obj_id, property, value, priority).
        Returns True only if every write succeeded.
        """
        all_ok = True
        for item in write_items:
            if len(item) not in {3, 4}:
                logger.error("Each write item must be a 3-tuple or 4-tuple: %r", item)
                all_ok = False
                continue
            priority = item[3] if len(item) == 4 else None
            ok = await self.safe_write(address, item[0], item[1], item[2], priority)
            all_ok = all_ok and ok
        return all_ok

    # ------------------------------------------------------------------ #
    # Who-Is / Who-Has
    # ------------------------------------------------------------------ #

    async def safe_who_is(
        self,
        low_limit: Optional[int] = None,
        high_limit: Optional[int] = None,
        address: Optional[BACnetAddress] = None,
        timeout: float = 5,
        retries: int = 0,
        on_found: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> List[Dict[str, Any]]:
        """Send Who-Is and collect I-Am replies for ``timeout`` seconds.

        ``address`` may be None (global broadcast), a directed broadcast
        ("192.168.1.255:47808"), a network ("192.168.1.0/24") or a single
        device address for a unicast Who-Is.

        If no device answers within ``timeout``, the Who-Is is re-sent up to
        ``retries`` more times (each attempt waits ``timeout`` seconds).
        ``on_found(device)`` is called as soon as each new device answers.
        """
        collector = None
        pending = None
        try:
            if isinstance(self._app, CustomBACnetApp):
                await asyncio.wait_for(self._app.wait_ready(), timeout=5.0)
                before = self._app.receive_counts()
            else:
                before = None
            addr_obj = None
            if address is not None:
                if isinstance(address, Address):
                    addr_obj = address
                else:
                    addr_obj = _normalize_address(_to_who_is_address(address))

            sent_at: List[float] = []
            collector = self._app.start_i_am_collector(
                (lambda info: on_found(_with_response(info, sent_at))) if on_found else None
            )
            attempts = max(0, int(retries)) + 1
            for attempt in range(1, attempts + 1):
                logger.info(
                    "Sending Who-Is (low=%s, high=%s, address=%s) [attempt %d/%d]...",
                    low_limit,
                    high_limit,
                    addr_obj or "global broadcast",
                    attempt,
                    attempts,
                )
                # the returned future only matches unicast replies; the collector
                # catches everything, so just wait for the timeout
                sent_at.append(time.perf_counter())
                pending = self._app.who_is(
                    low_limit=low_limit,
                    high_limit=high_limit,
                    address=addr_obj,
                    timeout=timeout,
                )
                await asyncio.sleep(timeout)
                if not pending.done():
                    pending.cancel()
                if collector:
                    break
                if attempt < attempts:
                    logger.info("No I-Am received, retrying Who-Is...")

            devices = sorted(
                (_with_response(info, sent_at) for info in collector.values()), key=lambda d: d["device_id"]
            )
            if not devices:
                logger.info("No devices found during Who-Is discovery.")
                self._log_discovery_miss("Who-Is", before)
            for dev in devices:
                logger.info(
                    "Found Device -> ID: %s, Address: %s, Vendor: %s",
                    dev["device_id"],
                    dev["address"],
                    dev["vendor_id"],
                )
            return devices
        except Exception as exc:
            logger.error("Who-Is error: %s", exc)
            return []
        finally:
            if pending is not None and not pending.done():
                pending.cancel()
            if collector is not None:
                self._app.stop_i_am_collector(collector)

    async def safe_who_has(
        self,
        obj_id: Optional[ObjectID] = None,
        obj_name: Optional[str] = None,
        low_limit: Optional[int] = None,
        high_limit: Optional[int] = None,
        address: Optional[BACnetAddress] = None,
        timeout: float = 5,
        on_found: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> List[Dict[str, Any]]:
        """Send Who-Has (by object identifier OR object name) and collect I-Have.

        ``on_found(info)`` is called as soon as each matching I-Have arrives.

        Examples::

            await client.safe_who_has(obj_id=("analogValue", 1))
            await client.safe_who_has(obj_name="Room Temp", address="192.168.1.255")
        """
        listener = None
        try:
            if (obj_id is None) == (obj_name is None):
                raise ValueError("specify exactly one of obj_id or obj_name")
            if isinstance(self._app, CustomBACnetApp):
                await asyncio.wait_for(self._app.wait_ready(), timeout=5.0)
                before = self._app.receive_counts()
            else:
                before = None

            addr_obj = None
            if address is not None:
                if isinstance(address, Address):
                    addr_obj = address
                else:
                    addr_obj = _normalize_address(_to_who_is_address(address))

            logger.info(
                "Sending Who-Has (obj_id=%s, obj_name=%s, address=%s)...",
                obj_id,
                obj_name,
                addr_obj or "global broadcast",
            )
            object_identifier = _normalize_object_identifier(obj_id) if obj_id is not None else None
            object_name = CharacterString(obj_name) if obj_name is not None else None
            sent_at = [time.perf_counter()]

            if on_found is not None and isinstance(self._app, CustomBACnetApp):
                # same filter as bacpypes3's WhoHasFuture.match
                def listener(apdu) -> None:
                    instance = apdu.deviceIdentifier[1]
                    if low_limit is not None and instance < low_limit:
                        return
                    if high_limit is not None and instance > high_limit:
                        return
                    if object_identifier is not None and apdu.objectIdentifier != object_identifier:
                        return
                    if object_name is not None and apdu.objectName != object_name:
                        return
                    on_found(_i_have_info(apdu, sent_at))

                self._app._i_have_listeners.append(listener)

            results = await self._app.who_has(
                low_limit=low_limit,
                high_limit=high_limit,
                object_identifier=object_identifier,
                object_name=object_name,
                address=addr_obj,
                timeout=timeout,
            )

            found: List[Dict[str, Any]] = []
            for result in results or []:
                info = _i_have_info(result, sent_at)
                found.append(info)
                logger.info(
                    "Found Object -> Device: %s, Object: %s, Name: %s, Address: %s",
                    info["device_id"],
                    info["object_id"],
                    info["object_name"],
                    info["address"],
                )
            if not found:
                logger.info("No matching objects found.")
                self._log_discovery_miss("Who-Has", before)
            return found
        except Exception as exc:
            logger.error("Who-Has error: %s", exc)
            return []
        finally:
            if listener is not None and listener in self._app._i_have_listeners:
                self._app._i_have_listeners.remove(listener)

    # ------------------------------------------------------------------ #
    # DeviceCommunicationControl
    # ------------------------------------------------------------------ #

    async def device_communication_control(
        self,
        address: BACnetAddress,
        enable_disable: str,
        duration: Optional[int] = None,
        password: Optional[str] = None,
    ) -> None:
        """Send DeviceCommunicationControl; raises on Error/Reject/Abort/timeout.

        enable_disable : "enable", "disable" or "disableInitiation"
        duration       : minutes (0..65535), None = indefinite
        password       : up to 20 characters, None = no password
        """
        if enable_disable not in DCC_ENABLE_VALUES:
            raise ValueError(f"enable_disable must be one of {DCC_ENABLE_VALUES}")
        if duration is not None and not 0 <= duration <= 65535:
            raise ValueError("duration must be 0..65535 minutes")
        if password is not None and len(password) > 20:
            raise ValueError("password must be at most 20 characters")

        request = DeviceCommunicationControlRequest(
            enableDisable=enable_disable,
            destination=_normalize_address(address),
        )
        if duration is not None:
            request.timeDuration = duration
        if password:
            request.password = CharacterString(password)

        logger.info(
            "Sending DCC %s (duration=%s min, password=%s) to %s",
            enable_disable,
            duration,
            "***" if password else None,
            address,
        )
        response = await self._send_confirmed(request)
        if not isinstance(response, SimpleAckPDU):
            raise RuntimeError(f"Unexpected response {response!r}")
        logger.info(">>> DCC %s accepted by %s", enable_disable, address)

    async def safe_device_communication_control(
        self,
        address: BACnetAddress,
        enable_disable: str,
        duration: Optional[int] = None,
        password: Optional[str] = None,
    ) -> bool:
        """Send DeviceCommunicationControl. Returns True on SimpleAck."""
        try:
            await self.device_communication_control(address, enable_disable, duration, password)
            return True
        except Exception as exc:
            logger.error("DCC failed for %s: %s", address, exc)
            return False


__all__ = ["create_bacnet_app", "BACnetClient", "CustomBACnetApp"]
