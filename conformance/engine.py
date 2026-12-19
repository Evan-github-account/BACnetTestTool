"""BTL conformance pre-test engine.

Every test case is mapped to one or more rows of the BTL Functionality
Checklist.  A test case is a list of steps; each step

* stimulates the IUT through ``BACnetClient`` (bacpypes3) and checks the
  decoded answer (client verdict), and
* attaches wire checks that are evaluated on the Wireshark capture of exactly
  that step's time window (wire verdict): APDU type, error class/code,
  application tags, BVLC function, silence while DCC is disabled, ...

A step passes only when both verdicts pass.  For binding discovery, a missing
client response may be recovered from a fully decoded, correlated capture;
the evidence source remains visible as an informational step note.  The runner keeps one dumpcap
capture for the whole session, cuts one .pcapng per test case and hands the
results to ``docs_report`` which writes the Test Procedure, Test Summary
Report and Test Logs / Evidence documents.
"""

import asyncio
import ipaddress
import json
import logging
import platform
import re
import time
import traceback
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Tuple

from bacpypes3.basetypes import ObjectType, PropertyIdentifier
from bacpypes3.apdu import IAmRequest, IHaveRequest, WhoHasRequest, WhoIsRequest
from bacpypes3.constructeddata import Choice
from bacpypes3.pdu import Address, GlobalBroadcast
from bacpypes3.primitivedata import (
    BitString, Boolean, CharacterString, Double, Enumerated, Integer, Null,
    ObjectIdentifier, OctetString, Real, Unsigned,
)
from bacpypes3.vendor import get_vendor_info

from bacnet_client import BACnetClient, logger

from . import __version__, wire
from .checklist import ChecklistItem

TOOL_NAME = "BACnet Conformance Pre-Test Tool"
TOOL_VERSION = __version__

PASS, FAIL, ERROR, SKIP, MANUAL, NA = "PASS", "FAIL", "ERROR", "SKIP", "MANUAL", "N/A"
INCOMPLETE = "INCOMPLETE"

WILDCARD_DEVICE = 4194303
# Allow capture timing tolerance, but never extend into the next step.
STEP_MARGIN = 0.001
STEP_SETTLE = 0.1
CAPTURE_SETTLE = 0.5
REPORT_STEPS = 5  # post-run stages reported to the GUI progress dialog
UNKNOWN_PROPERTY = "fileAccessMethod"  # property 41, only defined for File objects

# checklist section -> object type
SECTION_TYPES = {
    "Analog Input Object": "analogInput",
    "Analog Output Object": "analogOutput",
    "Analog Value Object": "analogValue",
    "Binary Input Object": "binaryInput",
    "Binary Output Object": "binaryOutput",
    "Binary Value Object": "binaryValue",
    "Multi-state Input Object": "multiStateInput",
    "Multi-state Output Object": "multiStateOutput",
    "Multi-state Value Object": "multiStateValue",
    "Positive Integer Value Object": "positiveIntegerValue",
    "Integer Value Object": "integerValue",
    "Device Object": "device",
    "Network Port Object": "networkPort",
}
TYPE_SHORT = {"analogInput": "AI", "analogOutput": "AO", "analogValue": "AV", "binaryInput": "BI",
              "binaryOutput": "BO", "binaryValue": "BV", "positiveIntegerValue": "PIV",
              "device": "DEV", "networkPort": "NP", "multiStateInput": "MSI",
              "multiStateOutput": "MSO", "multiStateValue": "MSV", "integerValue": "IV"}

# BACnetServicesSupported bit positions (Clause 21)
SERVICE_BITS = {"readProperty": 12, "readPropertyMultiple": 14, "writeProperty": 15,
                "writePropertyMultiple": 16, "deviceCommunicationControl": 17,
                "reinitializeDevice": 20, "i-Am": 26, "i-Have": 27, "who-Has": 33, "who-Is": 34}

RP = "Data Sharing - ReadProperty - B"
WP = "Data Sharing - WriteProperty - B"
DCC = "Device Management - Device Communication Control - B"
DL = "Data Link Layer - IPv4"
BASIC = "Basic Functionality (applies to all BACnet devices)"

DEFAULT_CONFIG: Dict[str, Any] = {
    "timeout": 6.0,            # seconds for one confirmed request
    "silent_timeout": 4.0,     # seconds to wait for "no answer" while DCC is disabled
    "dcc_modes": ["disable", "disableInitiation"],
    "dcc_duration_min": 1,
    "dcc_extra_wait_s": 15,    # waited after the DCC duration expired
    "priority_low": 8,
    "priority_high": 4,
    "broadcast": "",           # e.g. 192.168.1.255 ; empty = global broadcast
    "tester": "",
}


class SkipTest(Exception):
    pass


# --------------------------------------------------------------------------- #
# value helpers
# --------------------------------------------------------------------------- #


def plain(value: Any) -> Any:
    """bacpypes3 value -> plain Python (None for NULL / empty choice)."""
    if value is None or isinstance(value, Null):
        return None
    if isinstance(value, Choice):
        chosen = getattr(value, "_choice", None)
        if chosen is None or chosen == "null":
            return None
        return plain(getattr(value, chosen))
    if isinstance(value, Boolean):
        return bool(value)
    if isinstance(value, ObjectType):
        return type_name(value)
    if isinstance(value, PropertyIdentifier):
        return prop_name(value)
    if isinstance(value, Enumerated):
        return str(value)
    if isinstance(value, ObjectIdentifier):
        return (type_name(value[0]), int(value[1]))
    if isinstance(value, BitString):
        return [int(b) for b in value]
    if isinstance(value, (Real, Double, float)):
        return float(value)
    if isinstance(value, (Unsigned, Integer)):
        return int(value)
    if isinstance(value, CharacterString):
        return str(value)
    if isinstance(value, (OctetString, bytes)):
        return bytes(value)
    if isinstance(value, tuple) and len(value) == 2 and isinstance(value[0], (ObjectType, str))             and isinstance(value[1], int):
        return (type_name(value[0]), int(value[1]))  # (type, instance) tuples from bacpypes3
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    return value


def show(value: Any, limit: int = 160) -> str:
    v = plain(value)
    if isinstance(v, bytes):
        text = v.hex(" ")
    elif isinstance(v, tuple) and len(v) == 2:
        text = f"{v[0]},{v[1]}"
    else:
        text = str(v)
    return text if len(text) <= limit else text[: limit - 3] + "..."


BINARY_PV = {"inactive": 0, "active": 1}


def same(a: Any, b: Any) -> bool:
    a, b = plain(a), plain(b)
    # binary values inside a PriorityValue arrive as bare enumerations ("0" / "1")
    a, b = (x if not isinstance(x, str) else BINARY_PV.get(x, int(x) if x.isdigit() else x) for x in (a, b))
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    if isinstance(a, float) or isinstance(b, float):
        try:
            return abs(float(a) - float(b)) < 1e-3
        except (TypeError, ValueError):
            return False
    return a == b


def norm(text: str) -> str:
    return str(text).replace("-", "").replace("_", "").lower()


def type_num(name: Any) -> int:
    return int(name) if isinstance(name, int) else int(ObjectType(name))


def type_name(value: Any) -> str:
    """Object type in bacpypes3 attribute form ('analogInput'); proprietary types as digits."""
    try:
        n = type_num(value)
    except Exception:
        return str(value)
    return ObjectType._attr_map.get(n, str(n))


def prop_num(name: Any) -> int:
    return int(name) if isinstance(name, int) else int(PropertyIdentifier(name))


def prop_name(value: Any) -> str:
    """Property in attribute form ('objectName', 'bacnetIPUDPPort'); proprietary ones as digits."""
    try:
        n = int(value) if not isinstance(value, str) or value.isdigit() else int(PropertyIdentifier(value))
    except Exception:
        return str(value)
    return PropertyIdentifier._attr_map.get(n, str(n))


def oid_text(oid: Tuple[str, int]) -> str:
    return f"{oid[0]},{oid[1]}"


def required_properties(object_type: str) -> List[str]:
    cls = get_vendor_info(0).get_object_class(ObjectType(object_type))
    result: List[str] = []
    for klass in getattr(cls, "__mro__", ()):
        for name in getattr(klass, "_required", ()):
            if name not in result:
                result.append(name)
    return result


# --------------------------------------------------------------------------- #
# results
# --------------------------------------------------------------------------- #


@dataclass
class WireCheck:
    description: str
    verdict: str = ""
    detail: str = ""


@dataclass
class Step:
    description: str
    expected: str = ""
    actual: str = ""
    verdict: str = ""            # client verdict (may stay "" for wire-only steps)
    start: float = 0.0
    end: float = 0.0
    wire: List[WireCheck] = field(default_factory=list)
    frames: List[Tuple[str, str, str, str, str]] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    invokes: List[Tuple[int, float]] = field(default_factory=list)  # (invoke id, local send time)
    all_frames: bool = False  # wire checks see every frame of the window, not only this step's transactions

    @property
    def final(self) -> str:
        verdicts = [self.verdict] + [w.verdict for w in self.wire]
        if ERROR in verdicts:
            return ERROR
        if FAIL in verdicts:
            return FAIL
        if SKIP in verdicts:
            return SKIP
        if PASS in verdicts:
            return PASS
        return self.verdict or SKIP


@dataclass
class TestResult:
    test_id: str
    title: str
    items: List[Tuple[str, str]]
    purpose: str
    procedure: List[str]
    verdict: str = ""
    reason: str = ""
    start: float = 0.0
    end: float = 0.0
    steps: List[Step] = field(default_factory=list)
    pcap: str = ""
    screenshot: str = ""
    wire_complete: Optional[bool] = None

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        for step, raw in zip(self.steps, data["steps"]):
            raw["final"] = step.final
        return data


@dataclass
class TestDef:
    test_id: str
    title: str
    items: List[Tuple[str, str]]
    purpose: str
    procedure: List[str]
    func: Callable[["Context"], Awaitable[None]]
    duration_hint: float = 5.0


# --------------------------------------------------------------------------- #
# context given to every test
# --------------------------------------------------------------------------- #


class StepScope:
    def __init__(self, ctx: "Context", step: Step, critical: bool = False) -> None:
        self.ctx, self.step, self.critical = ctx, step, critical

    async def __aenter__(self) -> Step:
        self.step.start = time.time()
        self.ctx.current_step = self.step
        return self.step

    async def __aexit__(self, exc_type, exc, tb) -> bool:
        self.ctx.current_step = None
        if not self.step.end:  # a test may point the evidence window elsewhere
            if exc is None and not self.ctx.stop_requested:
                # Keep settling responses in this step's evidence, before sending the next request.
                await asyncio.sleep(STEP_SETTLE)
            self.step.end = time.time()
        if exc is None:
            if self.critical and self.step.verdict == FAIL:
                raise RuntimeError(f"precondition failed: {self.step.description}: {self.step.actual}")
            if not self.step.verdict and not self.step.wire:
                self.step.verdict = PASS
            return False
        if isinstance(exc, (SkipTest, asyncio.CancelledError)):
            return False
        self.step.verdict = FAIL
        self.step.actual = (self.step.actual + "; " if self.step.actual else "") + _exc_text(exc)
        if self.critical:
            raise RuntimeError(f"precondition failed: {self.step.description}: {_exc_text(exc)}") from None
        return True  # the test continues with the next step


def _exc_text(exc: BaseException) -> str:
    if isinstance(exc, asyncio.TimeoutError):
        return "no response (timeout)"
    return f"{type(exc).__name__}: {exc}" if not isinstance(exc, RuntimeError) else str(exc)


class Inventory:
    def __init__(self) -> None:
        self.device: Optional[Tuple[str, int]] = None
        self.i_am: Dict[str, Any] = {}
        self.objects: List[Tuple[str, int]] = []
        self.names: Dict[Tuple[str, int], str] = {}
        self.property_lists: Dict[Tuple[str, int], Optional[List[str]]] = {}
        self.values: Dict[Tuple[Tuple[str, int], str], Any] = {}
        self.errors: Dict[Tuple[Tuple[str, int], str], str] = {}
        # (object type no, instance, property no) -> {application tag numbers seen on the wire}
        self.wire_tags: Dict[Tuple[int, int, int], List[int]] = {}
        self.wire_frames: Dict[Tuple[int, int, int], int] = {}
        self.scan_window: Tuple[float, float] = (0.0, 0.0)

    def of_type(self, object_type: str) -> List[Tuple[str, int]]:
        return [o for o in self.objects if o[0] == type_name(object_type)]

    def props(self, oid: Tuple[str, int]) -> List[str]:
        return self.property_lists.get(oid) or []

    def has(self, oid: Tuple[str, int], prop: str) -> bool:
        return prop in self.props(oid) or (oid, prop) in self.values

    def value(self, oid: Tuple[str, int], prop: str) -> Any:
        return self.values.get((oid, prop))


class Context:
    def __init__(self, client: BACnetClient, iut: str, config: Dict[str, Any],
                 checklist: Sequence[ChecklistItem], device_id: Optional[int]) -> None:
        self.client = client
        self.iut = iut if ":" in iut else f"{iut}:47808"
        self.iut_ip, port = self.iut.rsplit(":", 1)
        self.iut_port = int(port)
        self.cfg = {**DEFAULT_CONFIG, **(config or {})}
        self.checklist = list(checklist)
        self.device_id = device_id
        self.inv = Inventory()
        self.result: Optional[TestResult] = None
        self.stop_requested = False
        self.session_start = time.time()
        self._pending: List[Tuple[Step, int, Callable]] = []
        self.current_step: Optional[Step] = None
        self._orig_request = None
        self.safety_path: Optional[Path] = None
        self.safety_records: List[Dict[str, Any]] = []
        self.safety_warnings: List[str] = []
        self.scan_completed = False
        self.scan_wire_verified = False
        self.capture_path: Optional[Path] = None
        self.capture_local: Optional[Tuple[str, int]] = None
        self.capture_broadcasts: List[str] = []
        self.local_address = ""
        self.limitations: List[str] = []  # reasons the current test could not be run in full

    def limit(self, st: Step, text: str) -> None:
        """Record that the current test passes on reduced evidence only."""
        st.notes.append(f"[LIMITED] {text}")
        self.limitations.append(text)

    def hook_requests(self) -> None:
        """Record the invoke ID of every confirmed request sent inside a step.

        Frames are matched to steps by invoke ID like Wireshark pairs
        transactions; time windows alone are unreliable because the capture
        clock (Npcap) and the Python clock differ by a few milliseconds.
        """
        app = self.client.app
        original = app.request
        self._orig_request = original

        def recording(apdu):
            future = original(apdu)
            step = self.current_step
            invoke = getattr(apdu, "apduInvokeID", None)
            if step is not None and invoke is not None:
                step.invokes.append((invoke, time.time()))
            return future

        app.request = recording

    def unhook_requests(self) -> None:
        if self._orig_request is not None:
            try:
                del self.client.app.request  # back to the class method
            except AttributeError:
                pass
            self._orig_request = None

    # --- checklist ---------------------------------------------------------
    def claims(self, section: str, option: str = "Base Requirements") -> bool:
        return any(i.supported and i.section == section and i.option == option for i in self.checklist)

    def claimed_types(self) -> List[str]:
        return [t for s, t in SECTION_TYPES.items() if self.claims(s)]

    # --- steps -------------------------------------------------------------
    def step(self, description: str, expected: str = "", critical: bool = False) -> StepScope:
        """``critical``: a failure aborts the test (later steps depend on it)."""
        step = Step(description, expected)
        self.result.steps.append(step)
        logger.info("  - %s", description)
        return StepScope(self, step, critical)

    @property
    def device(self) -> Tuple[str, int]:
        if self.inv.device is None:
            raise SkipTest("device instance unknown (Who-Is failed)")
        return self.inv.device

    # --- services ----------------------------------------------------------
    async def read(self, oid, prop, index: Optional[int] = None, timeout: Optional[float] = None) -> Any:
        return await asyncio.wait_for(self.client.read(self.iut, oid, prop, index),
                                      timeout or self.cfg["timeout"])

    async def write(self, oid, prop, value, priority: Optional[int] = None,
                    index: Optional[int] = None, datatype: Optional[str] = None) -> None:
        try:
            await asyncio.wait_for(self.client.write(self.iut, oid, prop, value, priority, index, datatype),
                                   self.cfg["timeout"])
        except Exception as exc:
            explicit_rejection = isinstance(exc, RuntimeError) and str(exc).startswith(("Error ", "Reject "))
            if not explicit_rejection:
                for record in self.safety_records:
                    if (record.get("status") == "pending" and record.get("object") == list(oid)
                            and record.get("property") == prop and record.get("priority") == priority):
                        record["write_uncertain"] = True
            raise

    def _save_safety(self) -> None:
        if self.safety_path is None:
            raise RuntimeError("safety backup path is not configured; no write was attempted")
        temp = self.safety_path.with_suffix(".tmp")
        temp.write_text(json.dumps({"iut": self.iut, "records": self.safety_records},
                                   indent=2, default=str), encoding="utf-8")
        temp.replace(self.safety_path)

    async def backup(self, oid, prop, priority=None, datatype=None) -> Dict[str, Any]:
        value = plain(await self.read(oid, prop))
        observed = value
        if priority is not None:
            array = plain(await self.read(oid, "priorityArray"))
            if not isinstance(array, list) or len(array) != 16:
                raise SkipTest(f"{oid_text(oid)} Priority_Array could not be verified")
            value = array[priority - 1]
            if value is not None:
                raise SkipTest(f"{oid_text(oid)} priority {priority} is in use; no write attempted")
        record = {"test_id": self.result.test_id, "object": list(oid), "property": prop,
                  "priority": priority, "original": value, "observed": observed,
                  "datatype": datatype, "status": "pending", "recorded_at": time.time()}
        self.safety_records.append(record)
        try:
            self._save_safety()
        except Exception:
            self.safety_records.pop()
            raise
        return record

    async def restore(self, record: Dict[str, Any]) -> None:
        oid, prop, priority = tuple(record["object"]), record["property"], record["priority"]
        async with self.step(f"Restore {oid_text(oid)} {prop}" +
                             (f" at priority {priority}" if priority else ""), "original value verified") as st:
            try:
                if priority is not None:
                    array = plain(await self.read(oid, "priorityArray"))
                    actual = array[priority - 1] if isinstance(array, list) and len(array) == 16 else "invalid array"
                else:
                    actual = await self.read(oid, prop)
                if record.get("write_uncertain") or not same(actual, record["original"]):
                    await self.write(oid, prop, record["original"], priority, datatype=record["datatype"])
                    if priority is not None:
                        array = plain(await self.read(oid, "priorityArray"))
                        actual = array[priority - 1] if isinstance(array, list) and len(array) == 16 else "invalid array"
                    else:
                        actual = await self.read(oid, prop)
                if not same(actual, record["original"]):
                    raise RuntimeError(f"read back {show(actual)}, expected {show(record['original'])}")
                record["status"] = "restored"
                record["verified_at"] = time.time()
                self._save_safety()
                st.actual, st.verdict = f"verified {show(actual)}", PASS
            except Exception as exc:
                record["status"] = "unverified"
                message = f"{oid_text(oid)} {prop}" + (f" priority {priority}" if priority else "") + f": {_exc_text(exc)}"
                self.safety_warnings.append(message)
                st.actual, st.verdict = message, FAIL
                try:
                    self._save_safety()
                except Exception as save_exc:
                    self.safety_warnings.append(f"Could not update safety backup: {_exc_text(save_exc)}")

    def begin_dcc(self, mode: str) -> None:
        record = {"test_id": self.result.test_id, "operation": "DCC", "mode": mode,
                  "original": "unknown", "status": "pending", "recorded_at": time.time()}
        self.safety_records.append(record)
        try:
            self._save_safety()
        except Exception:
            self.safety_records.pop()
            raise

    async def restore_dcc(self) -> None:
        pending = [r for r in self.safety_records if r.get("operation") == "DCC" and r["status"] == "pending"]
        if not pending:
            return
        async with self.step("DCC enable and verify communication", "Simple-ACK and readable Device Object_Name") as st:
            try:
                ok = await asyncio.wait_for(self.client.safe_device_communication_control(self.iut, "enable"),
                                            self.cfg["timeout"])
                if not ok:
                    raise RuntimeError("DCC enable was rejected or not acknowledged")
                await self.read(self.device, "objectName")
                for record in pending:
                    record["status"] = "enabled (original state unknown)"
                    record["verified_at"] = time.time()
                self._save_safety()
                st.actual, st.verdict = "DCC enable acknowledged; Device Object_Name readable", PASS
                self.wire_ack(st, 2, 17)
            except Exception as exc:
                message = f"DCC enable / communication: {_exc_text(exc)}"
                for record in pending:
                    record["status"] = "unverified"
                self.safety_warnings.append(message)
                st.actual, st.verdict = message, FAIL
                try:
                    self._save_safety()
                except Exception as save_exc:
                    self.safety_warnings.append(f"Could not update safety backup: {_exc_text(save_exc)}")

    async def expect_error(self, st: Step, coro: Awaitable, errors: Sequence[str]) -> None:
        """Run a request that must be answered with Error (any of ``errors`` 'class/code')."""
        try:
            await coro
        except asyncio.TimeoutError:
            st.verdict, st.actual = FAIL, "no response (timeout)"
        except Exception as exc:
            text = str(exc)
            ok = any(norm(e.split("/")[-1]) in norm(text) for e in errors)
            st.verdict, st.actual = (PASS if ok else FAIL), text
        else:
            st.verdict, st.actual = FAIL, "request was accepted (Simple-ACK / ACK)"
        self.wire_error(st, errors)

    async def expect_silence(self, st: Step, oid, prop) -> None:
        """A ReadProperty that must not be answered (DCC disabled)."""
        dev = self.client.app.device_object
        saved = dev.numberOfApduRetries
        try:
            dev.numberOfApduRetries = 0  # one request on the wire, no retries
        except Exception:
            saved = None
        try:
            await self.read(oid, prop, timeout=self.cfg["silent_timeout"])
            st.verdict, st.actual = FAIL, "IUT answered although communication is disabled"
        except asyncio.TimeoutError:
            st.verdict, st.actual = PASS, f"no answer within {self.cfg['silent_timeout']} s"
        except Exception as exc:
            ok = "noresponse" in norm(str(exc))
            st.verdict, st.actual = (PASS if ok else FAIL), str(exc)
        finally:
            if saved is not None:
                try:
                    dev.numberOfApduRetries = saved
                except Exception:
                    pass
        self.wire_silent(st)

    async def who_is(self, low=None, high=None, address=None, timeout=3.0) -> List[Dict[str, Any]]:
        target = address or self.iut
        start = time.time()
        found = await self.client.safe_who_is(low, high, target, timeout)
        if not self.binding_from_iut(found):
            found = found + await self._recover_binding(start, time.time(), target, low, high)
        return found

    def binding_from_iut(self, results):
        hits = []
        for result in results:
            try:
                if Address(result["address"]).addrTuple == (self.iut_ip, self.iut_port):
                    hits.append(result)
            except (KeyError, TypeError, ValueError):
                continue
        return hits

    def broadcast_network(self):
        for oid in self.inv.of_type("networkPort"):
            try:
                address = str(ipaddress.IPv4Address(plain(self.inv.value(oid, "ipAddress"))))
                mask = str(ipaddress.IPv4Address(plain(self.inv.value(oid, "ipSubnetMask"))))
                interface = ipaddress.IPv4Interface(f"{address}/{mask}")
                if address == self.iut_ip and interface.network.prefixlen < 31:
                    return interface.network
            except (TypeError, ValueError):
                continue
        if "/" in self.local_address:
            interface = ipaddress.IPv4Interface(self.local_address.split(":")[0])
            if (ipaddress.IPv4Address(self.iut_ip) in interface.network and
                    interface.network.prefixlen < 31):
                return interface.network
        return None

    def broadcast_addresses(self):
        network = self.broadcast_network()
        return {"255.255.255.255"} | ({str(network.broadcast_address)} if network is not None else set())

    async def who_has(self, *, obj_id=None, obj_name=None, low_limit=None, high_limit=None,
                      address=None, timeout=3.0) -> List[Dict[str, Any]]:
        target = address or self.iut
        start = time.time()
        found = await self.client.safe_who_has(
            obj_id=obj_id, obj_name=obj_name, low_limit=low_limit, high_limit=high_limit,
            address=target, timeout=timeout,
        )
        if not self.binding_from_iut(found):
            found = found + await self._recover_binding(
                start, time.time(), target, low_limit, high_limit,
                who_has=True, obj_id=obj_id, obj_name=obj_name,
            )
        return found

    async def _recover_binding(self, start, end, target, low, high, *,
                               who_has=False, obj_id=None, obj_name=None):
        if self.capture_path is None or self.capture_local is None:
            return []
        try:
            destination = target if isinstance(target, Address) else Address(target)
            broadcast_request = destination.is_globalbroadcast or destination.is_localbroadcast
            if broadcast_request:
                target_ips = set(self.capture_broadcasts) | {"255.255.255.255"}
                target_port = self.iut_port
            else:
                target_ip, target_port = destination.addrTuple
                target_ips = {target_ip}
            frames = await asyncio.to_thread(wire.read_binding_frames, self.capture_path, start, end)
        except Exception as exc:
            logger.warning("Binding capture recovery unavailable: %s", exc)
            return []

        def matches_request(frame):
            if ((frame.src, frame.sport) != self.capture_local or
                    frame.dst not in target_ips or frame.dport != target_port or
                    (broadcast_request and frame.bvlc_function != 0x0B) or
                    not start - 0.05 <= frame.time <= end):
                return False
            request = frame.apdu
            if not isinstance(request, WhoHasRequest if who_has else WhoIsRequest):
                return False
            limits = request.limits if who_has else request
            if (getattr(limits, "deviceInstanceRangeLowLimit", None) != low or
                    getattr(limits, "deviceInstanceRangeHighLimit", None) != high):
                return False
            if who_has:
                obj = request.object
                return ((obj.objectIdentifier is not None and obj_id is not None and
                         same(obj.objectIdentifier, obj_id) and obj.objectName is None) or
                        (obj.objectName is not None and obj_name is not None and
                         str(obj.objectName) == obj_name and obj.objectIdentifier is None))
            return True

        requests = [f for f in frames if matches_request(f)]
        recovered = []
        destinations = {self.capture_local[0], *self.broadcast_addresses()}
        for frame in frames:
            if ((frame.src, frame.sport) != (self.iut_ip, self.iut_port) or
                    frame.dst not in destinations or frame.dport != self.capture_local[1] or
                    not start - 0.05 <= frame.time <= end + 0.003):
                continue
            preceding = [r for r in requests if r.number < frame.number and r.time <= frame.time]
            response = frame.apdu
            if not preceding or not isinstance(response, IHaveRequest if who_has else IAmRequest):
                continue
            device = response.deviceIdentifier if who_has else response.iAmDeviceIdentifier
            if str(device[0]) != "device" or not 0 <= device[1] < WILDCARD_DEVICE:
                continue
            if self.device_id is not None and device[1] != self.device_id:
                continue
            info = {"device_id": device[1], "address": str(Address(f"{frame.src}:{frame.sport}")),
                    "evidence_source": "Wireshark", "evidence_frame": frame.number,
                    "evidence_request": preceding[-1].number}
            if who_has:
                info.update(object_id=response.objectIdentifier, object_name=str(response.objectName))
            else:
                if (int(response.maxAPDULengthAccepted) not in (50, 128, 206, 480, 1024, 1476) or
                        not 0 <= int(response.vendorID) <= 65535 or
                        int(response.segmentationSupported) not in (0, 1, 2, 3)):
                    continue
                info.update(max_apdu=int(response.maxAPDULengthAccepted),
                            segmentation=str(response.segmentationSupported), vendor_id=int(response.vendorID))
            recovered.append(info)
        if recovered:
            note = ("[INFO] Wireshark verified: client did not receive a matching response; "
                    "using fully decoded captured response(s), frame(s) " +
                    ", ".join(str(d["evidence_frame"]) for d in recovered) +
                    ". Request endpoints, parameters and response ordering verified; "
                    "this is an evidence-source annotation, not an error. "
                    "Test expectations are still evaluated on decoded values.")
            if self.current_step is not None:
                self.current_step.notes.append(note)
            logger.info(note)
        return recovered

    # --- wire checks -------------------------------------------------------
    def from_iut(self, pkts: Sequence[wire.Packet]) -> List[wire.Packet]:
        return [p for p in pkts if p.src == self.iut_ip and p.sport == self.iut_port]

    def to_iut(self, pkts: Sequence[wire.Packet]) -> List[wire.Packet]:
        return [p for p in pkts if p.dst == self.iut_ip and p.dport == self.iut_port]

    def add_wire(self, st: Step, description: str,
                 fn: Callable[[List[wire.Packet]], Tuple[Optional[bool], str]]) -> None:
        st.wire.append(WireCheck(description))
        self._pending.append((st, len(st.wire) - 1, fn))

    def wire_ack(self, st: Step, apdu_type: int = 3, service: Optional[int] = None,
                 tags: Optional[Sequence[int]] = None) -> None:
        name = wire.APDU_TYPES[apdu_type]
        want = f" with {'/'.join(wire.APP_TAGS[t] for t in tags)}" if tags else ""

        def check(pkts):
            hits = [p for p in self.from_iut(pkts) if p.apdu_type == apdu_type
                    and (service is None or p.service == service)]
            if not hits:
                others = [f"#{p.number} {p.info}" for p in self.from_iut(pkts)]
                return False, f"no {name} from IUT" + (f" (got {', '.join(others)})" if others else "")
            tagged = [h for h in hits if not tags or any(t in h.app_tags for t in tags)]
            if not tagged:
                p = hits[0]
                return False, f"frame #{p.number} {p.info}: tags {self._tag_names(p.app_tags)}"
            p = tagged[0]
            return True, f"frame #{p.number} {p.info}" + (f" [{self._tag_names(p.app_tags)}]" if p.app_tags else "")

        self.add_wire(st, f"IUT answers {name}{want}", check)

    def wire_request_tag(self, st: Step, tag: int) -> None:
        def check(pkts):
            reqs = [p for p in self.to_iut(pkts) if p.apdu_type == 0 and p.service == 15]
            if not reqs:
                return False, "no WriteProperty request on the wire"
            p = reqs[0]
            return tag in p.app_tags, f"frame #{p.number} value tags [{self._tag_names(p.app_tags)}]"

        self.add_wire(st, f"WriteProperty request carries a {wire.APP_TAGS[tag]} value", check)

    def wire_error(self, st: Step, errors: Sequence[str]) -> None:
        def check(pkts):
            hits = [p for p in self.from_iut(pkts) if p.apdu_type in (5, 6, 7)]
            if not hits:
                return False, "no Error/Reject/Abort from IUT"
            p = hits[0]
            text = p.error_text or wire.APDU_TYPES.get(p.apdu_type, "")
            ok = p.apdu_type == 5 and any(norm(e) == norm(text) for e in errors)
            return ok, f"frame #{p.number} {wire.APDU_TYPES[p.apdu_type]} {text}"

        self.add_wire(st, f"IUT answers Error {' or '.join(errors)}", check)

    def wire_silent(self, st: Step) -> None:
        def check(pkts):
            answers = [p for p in self.from_iut(pkts) if p.apdu_type in (2, 3, 5, 6, 7) and p.service != 17]
            if answers:
                return False, "; ".join(f"#{p.number} {p.info}" for p in answers)
            sent = [p for p in self.to_iut(pkts) if p.apdu_type == 0]
            return bool(sent), (f"request frame #{sent[0].number} sent, no answer from IUT"
                                if sent else "request not seen on the wire")

        self.add_wire(st, "No answer from IUT on the wire", check)

    def wire_unconfirmed(self, st: Step, service: int, present: bool) -> None:
        name = wire.UNCONFIRMED_SERVICES[service]

        def check(pkts):
            hits = [p for p in self.from_iut(pkts) if p.apdu_type == 1 and p.service == service]
            if present:
                if not hits:
                    return False, f"no {name} from IUT"
                p = hits[0]
                fn = wire.BVLC_FUNCTIONS.get(p.bvlc_function, p.bvlc_function)
                return True, f"frame #{p.number} {p.info} -> {p.dst} ({fn})"
            return (not hits), ("none sent" if not hits else f"frame #{hits[0].number} {hits[0].info}")

        self.add_wire(st, f"IUT {'sends' if present else 'does not send'} {name}", check)

    @staticmethod
    def _step_invokes(st: Step) -> set:
        return {invoke for invoke, _sent in st.invokes}

    def wire_segmented_response(self, st: Step, max_apdu: int, max_segments: Optional[int]) -> None:
        """The IUT's Complex-ACK is segmented within the limits our request declared."""
        def check(pkts):
            ids = self._step_invokes(st)
            acks = [p for p in self.from_iut(pkts) if p.apdu_type == 3 and p.invoke_id in ids]
            if not acks:
                other = [f"#{p.number} {p.info}" for p in self.from_iut(pkts) if p.invoke_id in ids]
                return False, "no Complex-ACK from IUT" + (f" (got {', '.join(other)})" if other else "")
            if len(acks) == 1 and not acks[0].segmented:
                p = acks[0]
                if p.apdu_length is not None and p.apdu_length <= max_apdu:
                    return None, f"frame #{p.number}: response fits one {max_apdu}-byte APDU ({p.apdu_length} bytes)"
                return False, f"frame #{p.number}: unsegmented Complex-ACK of {p.apdu_length} bytes > {max_apdu}"
            problems = []
            unsegmented = [p.number for p in acks if not p.segmented]
            if unsegmented:
                problems.append(f"SEG=0 in frame(s) {unsegmented}")
            first = {}
            for p in acks:
                first.setdefault(p.sequence, p)
            seqs = sorted(k for k in first if k is not None)
            if seqs != list(range(len(seqs))):
                problems.append(f"sequence numbers {seqs} not contiguous from 0")
            if len(first) != len(acks):
                problems.append(f"{len(acks) - len(first)} retransmitted segment(s)")
            ordered = [first[k] for k in seqs]
            if ordered and ordered[-1].more_follows:
                problems.append(f"last segment #{ordered[-1].number} has MOR=1")
            early = [p.number for p in ordered[:-1] if not p.more_follows]
            if early:
                problems.append(f"MOR=0 before the last segment in frame(s) {early}")
            long = [f"#{p.number}={p.apdu_length}" for p in acks if p.apdu_length and p.apdu_length > max_apdu]
            if long:
                problems.append(f"segment(s) longer than {max_apdu} bytes: {', '.join(long)}")
            if max_segments and len(seqs) > max_segments:
                problems.append(f"{len(seqs)} segments > {max_segments} accepted")
            bad_window = [p.number for p in acks if not (p.window and 1 <= p.window <= 127)]
            if bad_window:
                problems.append(f"window size outside 1..127 in frame(s) {bad_window}")
            seg_acks = [p for p in self.to_iut(pkts) if p.apdu_type == 4 and p.invoke_id in ids]
            aborts = [f"#{p.number} {p.info}" for p in pkts if p.apdu_type == 7 and p.invoke_id in ids]
            if aborts:
                problems.append("abort: " + ", ".join(aborts))
            sizes = ", ".join(str(p.apdu_length) for p in ordered)
            detail = (f"{len(seqs)} segments in frames #{ordered[0].number}-#{ordered[-1].number} "
                      f"(APDU bytes {sizes}; window {ordered[0].window}); {len(seg_acks)} Segment-ACK(s) sent")
            return not problems, detail + ("; " + "; ".join(problems) if problems else "")

        limit = f", at most {max_segments} segments" if max_segments else ""
        self.add_wire(st, f"IUT sends a segmented Complex-ACK (SEG/MOR/sequence, <= {max_apdu} bytes{limit})", check)

    def wire_segment_acks(self, st: Step) -> None:
        """The IUT acknowledges our segmented request with Segment-ACK (SRV=1)."""
        def check(pkts):
            ids = self._step_invokes(st)
            segs = [p for p in self.to_iut(pkts) if p.apdu_type == 0 and p.invoke_id in ids and p.segmented]
            if not segs:
                return False, "the request was not sent segmented"
            last = max(p.sequence or 0 for p in segs)
            sent = f"{last + 1} request segment(s), frames #{segs[0].number}-#{segs[-1].number}"
            acks = [p for p in self.from_iut(pkts) if p.apdu_type == 4 and p.invoke_id in ids]
            if not acks:
                other = [f"#{p.number} {p.info}" for p in self.from_iut(pkts) if p.invoke_id in ids]
                return False, f"{sent}; no Segment-ACK from IUT" + (f" (got {', '.join(other)})" if other else "")
            problems = []
            if any(not p.server for p in acks):
                problems.append("SRV=0 in a Segment-ACK")
            naks = [p.number for p in acks if p.nak]
            if naks:
                problems.append(f"NAK in frame(s) {naks}")
            if max(p.sequence or 0 for p in acks) != last:
                problems.append(f"last segment {last} never acknowledged")
            detail = f"{sent}; Segment-ACK frame(s) " + ", ".join(
                f"#{p.number} seq={p.sequence} win={p.window}" for p in acks)
            return not problems, detail + ("; " + "; ".join(problems) if problems else "")

        self.add_wire(st, "IUT returns Segment-ACK (SRV=1) for the segmented request", check)

    def wire_abort(self, st: Step, reasons: Sequence[int]) -> None:
        names = " or ".join(wire.ABORT_REASONS.get(r, str(r)) for r in reasons)

        def check(pkts):
            ids = self._step_invokes(st)
            hits = [p for p in self.from_iut(pkts) if p.apdu_type == 7 and (not ids or p.invoke_id in ids)]
            if not hits:
                other = [f"#{p.number} {p.info}" for p in self.from_iut(pkts) if p.invoke_id in ids]
                return False, "no Abort from IUT" + (f" (got {', '.join(other)})" if other else "")
            p = hits[0]
            reason = wire.ABORT_REASONS.get(p.abort_reason, p.abort_reason)
            ok = p.abort_reason in reasons and p.server
            return ok, f"frame #{p.number} Abort {reason}, SRV={int(p.server)}"

        self.add_wire(st, f"IUT answers Abort {names} (SRV=1)", check)

    @staticmethod
    def _tag_names(tags: Sequence[int]) -> str:
        return ", ".join(dict.fromkeys(wire.APP_TAGS.get(t, str(t)) for t in tags))


# --------------------------------------------------------------------------- #
# setup: discovery + full property scan
# --------------------------------------------------------------------------- #


async def t_setup(ctx: Context) -> None:
    inv = ctx.inv
    async with ctx.step("Who-Is (unicast) -> I-Am from the IUT", "I-Am with the device instance",
                        ctx.device_id is None) as st:
        devices = await ctx.who_is(ctx.device_id, ctx.device_id) if ctx.device_id is not None else await ctx.who_is()
        mine = [d for d in devices if d["address"].split(":")[0] == ctx.iut_ip] or devices
        if not mine and ctx.device_id is None:
            raise RuntimeError("no I-Am received - check address / cabling")
        if mine:
            inv.i_am = mine[0]
            ctx.device_id = mine[0]["device_id"]
        inv.device = ("device", ctx.device_id)
        st.actual = f"device {ctx.device_id}, I-Am {inv.i_am}" if inv.i_am else f"device {ctx.device_id} (configured)"
        st.verdict = PASS if inv.i_am else FAIL
        ctx.wire_unconfirmed(st, 0, True)

    async with ctx.step("Read Object_List", "list of object identifiers", True) as st:
        try:
            objects = await ctx.read(inv.device, "objectList")
        except Exception as exc:
            st.notes.append(f"whole array failed ({exc}), reading element by element")
            count = int(await ctx.read(inv.device, "objectList", 0))
            objects = [await ctx.read(inv.device, "objectList", i) for i in range(1, count + 1)]
        inv.objects = [plain(o) for o in objects]
        st.actual = f"{len(inv.objects)} objects: " + ", ".join(oid_text(o) for o in inv.objects)
        st.verdict = PASS if inv.objects else FAIL

    async with ctx.step("Read Property_List of every object", "Property_List readable") as st:
        missing = []
        for oid in inv.objects:
            try:
                plist_value = await ctx.read(oid, "propertyList")
                inv.values[(oid, "propertyList")] = plist_value
                inv.property_lists[oid] = [prop_name(p) for p in plain(plist_value)]
            except Exception as exc:
                inv.property_lists[oid] = None
                missing.append(f"{oid_text(oid)}: {exc}")
        st.actual = "all read" if not missing else "not readable: " + "; ".join(missing)
        st.verdict = PASS if not missing else FAIL

    async with ctx.step("Read every property of every object (ReadProperty)",
                        "every listed property answered with Complex-ACK") as st:
        t0 = time.time()
        total = 0
        for oid in inv.objects:
            names = ["objectIdentifier", "objectName", "objectType"] + (inv.property_lists.get(oid) or
                                                                       required_properties(oid[0]))
            for prop in dict.fromkeys(names):
                if ctx.stop_requested:
                    raise asyncio.CancelledError()
                total += 1
                try:
                    inv.values[(oid, prop)] = await ctx.read(oid, prop)
                except Exception as exc:
                    inv.errors[(oid, prop)] = _exc_text(exc)
            inv.names[oid] = str(plain(inv.values.get((oid, "objectName"), "")))
        inv.scan_window = (t0, time.time())
        ctx.scan_completed = True
        st.actual = f"{total} properties read, {len(inv.errors)} errors"
        if inv.errors:
            st.notes.append("; ".join(f"{oid_text(o)} {p}: {e}" for (o, p), e in list(inv.errors.items())[:20]))
        st.verdict = PASS if not inv.errors else FAIL

        def collect(pkts):
            for p in ctx.from_iut(pkts):
                if p.apdu_type == 3 and p.service == 12 and p.object_type is not None:
                    key = (p.object_type, p.instance, p.property_id)
                    inv.wire_tags[key] = p.app_tags
                    inv.wire_frames[key] = p.number
            acks = len(inv.wire_tags)
            return acks > 0, f"{acks} Complex-ACK responses decoded"

        ctx.add_wire(st, "ReadProperty answers decoded from the capture", collect)


# --------------------------------------------------------------------------- #
# basic functionality
# --------------------------------------------------------------------------- #


async def t_basic_base(ctx: Context) -> None:
    dev = ctx.device
    async with ctx.step("Read Object_Identifier of device instance 4194303 (wildcard)",
                        f"returns {oid_text(dev)}") as st:
        value = plain(await ctx.read(("device", WILDCARD_DEVICE), "objectIdentifier"))
        st.actual = show(value)
        st.verdict = PASS if tuple(value) == tuple(dev) else FAIL
        ctx.wire_ack(st, 3, 12, [12])
    async with ctx.step("Read Protocol_Version", "1") as st:
        value = plain(await ctx.read(dev, "protocolVersion"))
        st.actual, st.verdict = str(value), PASS if value == 1 else FAIL
        ctx.wire_ack(st, 3, 12, [2])
    async with ctx.step("Read Protocol_Revision", "matches the revision claimed in the checklist") as st:
        value = plain(await ctx.read(dev, "protocolRevision"))
        claimed = ctx.cfg.get("claimed_revision")
        st.actual = f"{value} (checklist: {claimed or '-'})"
        st.verdict = PASS if not claimed or str(value) == str(claimed) else FAIL
        ctx.wire_ack(st, 3, 12, [2])
    async with ctx.step("Every property read during the scan was answered", "no timeouts / aborts") as st:
        if not ctx.scan_completed:
            st.actual, st.verdict = "property scan unavailable", SKIP
        else:
            bad = [f"{oid_text(o)} {p}: {e}" for (o, p), e in ctx.inv.errors.items()
                   if "timeout" in e or "Abort" in e or "Reject" in e]
            st.actual = "all answered" if not bad else "; ".join(bad[:10])
            st.verdict = PASS if not bad else FAIL


async def t_epics(ctx: Context) -> None:
    inv, dev = ctx.inv, ctx.device
    async with ctx.step("Object_List contains the Device object", oid_text(dev)) as st:
        st.verdict = PASS if dev in inv.objects else FAIL
        st.actual = "present" if dev in inv.objects else "missing"
    async with ctx.step("Object_Name values are unique", "no duplicates") as st:
        names = [inv.names.get(o, "") for o in inv.objects]
        dup = sorted({n for n in names if names.count(n) > 1})
        st.actual = "unique" if not dup else "duplicates: " + ", ".join(dup)
        st.verdict = PASS if not dup else FAIL
    async with ctx.step("Object_Identifier / Object_Type match every Object_List entry", "consistent") as st:
        bad = []
        for oid in inv.objects:
            if not same(inv.value(oid, "objectIdentifier"), oid):
                bad.append(f"{oid_text(oid)} objectIdentifier={show(inv.value(oid, 'objectIdentifier'))}")
            if plain(inv.value(oid, "objectType")) != oid[0]:
                bad.append(f"{oid_text(oid)} objectType={show(inv.value(oid, 'objectType'))}")
        st.actual = "consistent" if not bad else "; ".join(bad)
        st.verdict = PASS if not bad else FAIL
    async with ctx.step("Property_List excludes Object_Identifier/Name/Type/Property_List and contains "
                        "all required properties", "conforms to Clause 12") as st:
        bad = []
        for oid in inv.objects:
            plist = inv.property_lists.get(oid)
            if plist is None:
                continue
            forbidden = [p for p in ("objectIdentifier", "objectName", "objectType", "propertyList") if p in plist]
            missing = [p for p in required_properties(oid[0]) if p not in plist and p not in
                       ("objectIdentifier", "objectName", "objectType", "propertyList")]
            if forbidden:
                bad.append(f"{oid_text(oid)} lists {forbidden}")
            if missing:
                bad.append(f"{oid_text(oid)} missing {missing}")
        st.actual = "conforms" if not bad else "; ".join(bad)
        st.verdict = PASS if not bad else FAIL
    async with ctx.step("Protocol_Object_Types_Supported matches the objects and the checklist",
                        "every present / claimed object type is flagged") as st:
        bits = plain(inv.value(dev, "protocolObjectTypesSupported")) or []
        flagged = {i for i, b in enumerate(bits) if b}
        present = {type_num(o[0]) for o in inv.objects}
        claimed = {type_num(t) for t in ctx.claimed_types()}
        bad = []
        for n in sorted(present - flagged):
            bad.append(f"{ObjectType(n)} present but not flagged")
        for n in sorted(claimed - flagged):
            bad.append(f"{ObjectType(n)} claimed in checklist but not flagged")
        for n in sorted(present - claimed):
            bad.append(f"{ObjectType(n)} present but not claimed in checklist")
        st.actual = "consistent: " + ", ".join(str(ObjectType(n)) for n in sorted(flagged)) if not bad else "; ".join(bad)
        st.verdict = PASS if not bad else FAIL
    async with ctx.step("Protocol_Services_Supported matches the checklist", "claimed services flagged, "
                        "unclaimed execution services not flagged") as st:
        bits = plain(inv.value(dev, "protocolServicesSupported")) or []
        flag = lambda name: SERVICE_BITS[name] < len(bits) and bits[SERVICE_BITS[name]] == 1
        expect = {
            "readProperty": True,
            "writeProperty": ctx.claims(WP),
            "deviceCommunicationControl": ctx.claims(DCC),
            "who-Is": ctx.claims(BASIC, "Supports DM-DDB-B"),
            "who-Has": ctx.claims(BASIC, "Supports DM-DOB-B"),
            "readPropertyMultiple": ctx.claims("Data Sharing - ReadPropertyMultiple - B"),
            "writePropertyMultiple": ctx.claims("Data Sharing - WritePropertyMultiple - B"),
            "reinitializeDevice": ctx.claims("Device Management - ReinitializeDevice - B"),
        }
        bad = [f"{n}: device={'yes' if flag(n) else 'no'}, checklist={'yes' if want else 'no'}"
               for n, want in expect.items() if flag(n) != want]
        st.actual = "consistent" if not bad else "; ".join(bad)
        st.verdict = PASS if not bad else FAIL


def _binding_ranges(device_id):
    maximum = WILDCARD_DEVICE - 1
    ranges = [(device_id, device_id), (0, maximum), (0, WILDCARD_DEVICE),
              (device_id, min(device_id + 1, maximum)),
              (max(0, device_id - 1), device_id)]
    if 0 < device_id < maximum:
        ranges.append((device_id - 1, device_id + 1))
    if device_id > 0:
        ranges.append((0, device_id - 1))
    if device_id < maximum:
        ranges.append((device_id + 1, maximum))
    return [(low, high, low <= device_id <= high) for low, high in dict.fromkeys(ranges)]


async def _binding_health(ctx):
    if ctx.stop_requested:
        raise SkipTest("stopped by user")
    async with ctx.step("Read Device Object_Name after binding requests",
                        "IUT still responds to ReadProperty") as st:
        value = plain(await ctx.read(ctx.device, "objectName"))
        expected = ctx.inv.names.get(ctx.device)
        st.actual = show(value)
        st.verdict = PASS if isinstance(value, str) and value and (expected is None or value == expected) else FAIL
        ctx.wire_ack(st, 3, 12, [7])


async def t_ddb(ctx: Context) -> None:
    dev_id = ctx.device[1]
    addr = ctx.cfg.get("broadcast") or None
    target = f"{addr}:{ctx.iut_port}" if addr else ctx.iut
    announcements = []
    cases = [(None, None, True)] + _binding_ranges(dev_id)
    for low, high, present in cases:
        if ctx.stop_requested:
            raise SkipTest("stopped by user")
        description = "Who-Is without range" if low is None else f"Who-Is range {low}..{high}"
        async with ctx.step(description, "I-Am from the IUT" if present else "no I-Am") as st:
            found = ctx.binding_from_iut(await ctx.who_is(low, high, target))
            st.actual = str(found) if found else "no I-Am"
            st.verdict = (PASS if bool(found) and all(d["device_id"] == dev_id for d in found) else FAIL) \
                if present else (FAIL if found else PASS)
            if present:
                announcements.extend((description, d) for d in found)
            ctx.wire_unconfirmed(st, 0, present)
    async with ctx.step("All current I-Am parameters match the Device object",
                        "Max_APDU_Length_Accepted, Segmentation_Supported, Vendor_Identifier") as st:
        if not announcements:
            st.actual, st.verdict = "no I-Am available from this DDB test", SKIP
        else:
            maximum = plain(await ctx.read(ctx.device, "maxApduLengthAccepted"))
            segmentation = norm(plain(await ctx.read(ctx.device, "segmentationSupported")))
            vendor = plain(await ctx.read(ctx.device, "vendorIdentifier"))
            bad = [f"{label}: {show(info)}" for label, info in announcements
                   if (info.get("max_apdu") != maximum or
                       norm(info.get("segmentation")) != segmentation or info.get("vendor_id") != vendor)]
            st.actual = "; ".join(bad) if bad else f"all {len(announcements)} current I-Am responses match"
            st.verdict = FAIL if bad else PASS
            ctx.wire_ack(st, 3, 12)
    await _binding_health(ctx)


async def t_dob(ctx: Context) -> None:
    inv, dev_id = ctx.inv, ctx.device[1]
    target = ctx.iut
    # Use the Device object itself: every IUT has exactly one, and its name is always known.
    oid = ctx.device
    name = inv.names.get(oid) or plain(inv.value(oid, "objectName"))
    if not name:
        try:
            name = plain(await ctx.read(oid, "objectName"))
        except Exception:
            name = None
    name = str(name or "")

    async def check(object_id, object_name, by_name, low=None, high=None, present=True):
        if ctx.stop_requested:
            raise SkipTest("stopped by user")
        description = (f"Who-Has object name '{object_name}'" if by_name else
                       f"Who-Has object identifier {oid_text(object_id)}")
        if low is not None:
            description += f", device range {low}..{high}"
        async with ctx.step(description, "matching I-Have from the IUT" if present else "no I-Have") as st:
            if present and not object_name:
                st.actual, st.verdict = "Object_Name unavailable for full I-Have comparison", SKIP
                return
            found = ctx.binding_from_iut(await ctx.who_has(
                obj_id=None if by_name else object_id, obj_name=object_name if by_name else None,
                low_limit=low, high_limit=high, address=target, timeout=3,
            ))
            st.actual = str(found) if found else "no I-Have"
            matches = bool(found) and all(
                r["device_id"] == dev_id and same(r["object_id"], object_id) and
                str(r["object_name"]) == object_name for r in found
            )
            st.verdict = (PASS if matches else FAIL) if present else (FAIL if found else PASS)
            ctx.wire_unconfirmed(st, 1, present)

    await check(oid, name, False)
    await check(oid, name, True)
    for low, high, present in _binding_ranges(dev_id):
        await check(oid, name, False, low, high, present)
        await check(oid, name, True, low, high, present)
    non_device = next((o for o in inv.objects if o != oid), None)
    if non_device is not None:
        other_name = inv.names.get(non_device)
        await check(non_device, other_name, False)
        await check(non_device, other_name, True)

    if ctx.scan_completed and inv.objects and all(inv.names.get(o) for o in inv.objects):
        missing_name = "__no_such_object_BTL__"
        while missing_name in inv.names.values():
            missing_name += "_"
        await check(None, missing_name, True, present=False)
    else:
        async with ctx.step("Who-Has a non-existent object name", "no I-Have") as st:
            st.actual, st.verdict = "complete object names unavailable; cannot prove the name is absent", SKIP
    if ctx.scan_completed and inv.objects:
        missing_id = WILDCARD_DEVICE - 1
        while ("analogValue", missing_id) in inv.objects:
            missing_id -= 1
        await check(("analogValue", missing_id), None, False, present=False)
    else:
        async with ctx.step("Who-Has a non-existent object identifier", "no I-Have") as st:
            st.actual, st.verdict = "Object_List unavailable; cannot prove the identifier is absent", SKIP
    await _binding_health(ctx)


async def t_segmentation(ctx: Context) -> None:
    dev, inv = ctx.device, ctx.inv
    seg = size = None
    async with ctx.step("Read Segmentation_Supported", "valid BACnetSegmentation") as st:
        seg = plain(await ctx.read(dev, "segmentationSupported"))
        st.actual = str(seg)
        st.verdict = PASS if seg in ("segmented-both", "segmented-transmit", "segmented-receive",
                                     "no-segmentation") else FAIL
        ctx.wire_ack(st, 3, 12, [9])
    async with ctx.step("Read Max_APDU_Length_Accepted", "50, 128, 206, 480, 1024 or 1476") as st:
        size = plain(await ctx.read(dev, "maxApduLengthAccepted"))
        st.actual = str(size)
        st.verdict = PASS if size in (50, 128, 206, 480, 1024, 1476) else FAIL
        ctx.wire_ack(st, 3, 12, [2])
    async with ctx.step("I-Am reports the same segmentation and max APDU", "consistent") as st:
        i_am = inv.i_am
        if not i_am or seg is None or size is None:
            st.actual, st.verdict = "I-Am or device properties unavailable", SKIP
        else:
            ok = i_am.get("max_apdu") == size and norm(i_am.get("segmentation", "")) == norm(seg)
            st.actual = f"I-Am max_apdu={i_am.get('max_apdu')} segmentation={i_am.get('segmentation')}"
            st.verdict = PASS if ok else FAIL
    async with ctx.step("Read the whole Object_List in one request", "Complex-ACK (segmented if needed)") as st:
        value = plain(await ctx.read(dev, "objectList"))
        st.actual = f"{len(value)} entries"
        st.verdict = PASS
        ctx.wire_ack(st, 3, 12, [12])


SEG_TRANSMIT = ("segmented-both", "segmented-transmit")
SEG_RECEIVE = ("segmented-both", "segmented-receive")


async def _device_value(ctx: Context, prop: str) -> Any:
    value = ctx.inv.value(ctx.device, prop)
    return plain(value if value is not None else await ctx.read(ctx.device, prop))


async def _supports_service(ctx: Context, service: str) -> bool:
    bits = list(await _device_value(ctx, "protocolServicesSupported") or [])
    return SERVICE_BITS[service] < len(bits) and bits[SERVICE_BITS[service]] == 1


async def _expect_abort(ctx: Context, st: Step, call: Awaitable, reasons: Sequence[str]) -> None:
    try:
        await call
    except RuntimeError as exc:
        st.actual = str(exc)
        st.verdict = PASS if str(exc).startswith("Abort ") and any(r in str(exc) for r in reasons) else FAIL
    else:
        st.actual, st.verdict = "Complex-ACK (request was served)", FAIL


async def t_segmented_responses(ctx: Context) -> None:
    dev, client = ctx.device, ctx.client
    async with ctx.step("Segmentation_Supported allows transmitting segments",
                        "segmented-both or segmented-transmit", True) as st:
        seg = await _device_value(ctx, "segmentationSupported")
        st.actual = str(seg)
        st.verdict = PASS if seg in SEG_TRANSMIT else FAIL
    reference = None
    async with ctx.step("Read Object_List unsegmented (reference value)", "Complex-ACK", True) as st:
        reference = await _device_value(ctx, "objectList")
        st.actual, st.verdict = f"{len(reference)} entries", PASS
    # ReadProperty-ACK: header 3 + object id 5 + property 2 + open/close 2 + 5 per BACnetObjectIdentifier
    size, small = 12 + 5 * len(reference), 50
    async with ctx.step(f"ReadProperty Object_List declaring Max APDU {small}, SA=1, 64 segments accepted",
                        "segmented Complex-ACK with the same value") as st:
        st.all_frames = True
        if size <= small:
            st.actual, st.verdict = f"Object_List response (~{size} bytes) fits one APDU", SKIP
        else:
            ctx.wire_segmented_response(st, small, 64)
            with client.local_limits(small, "segmented-both", 64):
                value = plain(await ctx.read(dev, "objectList"))
            same = value == reference
            st.actual = f"{len(value)} entries" + ("" if same else " - differs from the unsegmented read")
            st.verdict = PASS if same else FAIL
    if await _supports_service(ctx, "readPropertyMultiple"):
        mid = 128
        async with ctx.step(f"ReadPropertyMultiple Device ALL declaring Max APDU {mid}, SA=1, 64 segments accepted",
                            "segmented Complex-ACK with the Device properties") as st:
            st.all_frames = True
            ctx.wire_segmented_response(st, mid, 64)
            with client.local_limits(mid, "segmented-both", 64):
                results = await asyncio.wait_for(client.read_multiple(ctx.iut, dev, ["all"]), ctx.cfg["timeout"])
            names = [n for n, _v in results]
            st.actual = f"{len(results)} properties"
            st.verdict = PASS if "objectIdentifier" in names else FAIL
    else:
        ctx.limit(ctx.result.steps[-1], "IUT does not execute ReadPropertyMultiple; segmented responses were "
                  "verified only with ReadProperty of Object_List (the longest response)")
    async with ctx.step(f"ReadProperty Object_List declaring Max APDU {small} with SA=0",
                        "Abort segmentation-not-supported (SRV=1)") as st:
        st.all_frames = True
        if size <= small:
            st.actual, st.verdict = f"Object_List response (~{size} bytes) fits one APDU", SKIP
        else:
            ctx.wire_abort(st, [4])
            with client.local_limits(small, "no-segmentation"):
                await _expect_abort(ctx, st, ctx.read(dev, "objectList"), ["segmentation-not-supported"])
    async with ctx.step(f"ReadProperty Object_List declaring Max APDU {small}, SA=1, only 2 segments accepted",
                        "Abort buffer-overflow or apdu-too-long (SRV=1)") as st:
        st.all_frames = True
        if size <= 2 * (small - 5):  # segmented Complex-ACK header is 5 bytes
            st.actual, st.verdict = f"Object_List response (~{size} bytes) fits 2 segments", SKIP
        else:
            ctx.wire_abort(st, [1, 11])
            with client.local_limits(small, "segmented-both", 2):
                await _expect_abort(ctx, st, ctx.read(dev, "objectList"), ["buffer-overflow", "apdu-too-long"])


async def _segmented_read_property(ctx: Context, seg: str) -> None:
    """Without RPM no read-only request exceeds one APDU, so the longest ReadProperty
    form (object, property and array index) is sent split into small segments."""
    dev, client = ctx.device, ctx.client
    size = 4  # bytes of service data per segment -> 3 segments for 9 bytes
    timeout = max(ctx.cfg["timeout"], 30)
    receive = seg in SEG_RECEIVE
    expected = ("Segment-ACK (SRV=1) for the segments, then Complex-ACK with the Device identifier"
                if receive else "Abort segmentation-not-supported (SRV=1)")
    async with ctx.step(f"ReadProperty Object_List[1] sent as a segmented request ({size}-byte segments)",
                        expected) as st:
        st.all_frames = True
        ctx.limit(st, "IUT does not execute ReadPropertyMultiple; a ReadProperty request was forced into "
                  f"{size}-byte segments instead of a request larger than Max_APDU_Length_Accepted")
        if receive:
            ctx.wire_segment_acks(st)
            ctx.wire_ack(st, 3, 12, [12])
            async with client.peer_limits(ctx.iut, max_apdu=size):
                value = plain(await ctx.read(dev, "objectList", 1, timeout=timeout))
            st.actual = show(value)
            st.verdict = PASS if value == tuple(dev) or value == list(dev) or value == dev else FAIL
        else:
            ctx.wire_abort(st, [4])
            async with client.peer_limits(ctx.iut, segmentation="segmented-both", max_apdu=size):
                await _expect_abort(ctx, st, ctx.read(dev, "objectList", 1, timeout=timeout),
                                    ["segmentation-not-supported"])


async def t_segmented_requests(ctx: Context) -> None:
    dev, client = ctx.device, ctx.client
    seg = await _device_value(ctx, "segmentationSupported")
    if not await _supports_service(ctx, "readPropertyMultiple"):
        await _segmented_read_property(ctx, seg)
        return
    max_apdu = await _device_value(ctx, "maxApduLengthAccepted") or 1476
    props = ["objectIdentifier", "objectType", "systemStatus", "vendorIdentifier",
             "protocolVersion", "protocolRevision"]
    count = (max(max_apdu, 1024) + 64) // 2  # 2 bytes per property reference
    refs = [props[i % len(props)] for i in range(count)]
    timeout = max(ctx.cfg["timeout"], 30)
    if seg in SEG_RECEIVE:
        accept = "Complex-ACK with every result" + (
            "" if seg in SEG_TRANSMIT else ", or Abort segmentation-not-supported for the large response")
        async with ctx.step(f"ReadPropertyMultiple Device with {count} references (> {max_apdu} bytes) "
                            "sent as a segmented request", accept) as st:
            st.all_frames = True
            ctx.wire_segment_acks(st)
            try:
                results = await asyncio.wait_for(client.read_multiple(ctx.iut, dev, refs), timeout)
            except RuntimeError as exc:
                st.actual = str(exc)
                st.verdict = PASS if (seg not in SEG_TRANSMIT and "segmentation-not-supported" in str(exc)) else FAIL
            else:
                errors = [v for _n, v in results if isinstance(v, str) and v.startswith("Error ")]
                st.actual = f"{len(results)} results" + (f", {len(errors)} errors" if errors else "")
                st.verdict = PASS if len(results) == count and not errors else FAIL
    else:
        async with ctx.step(f"Segmented ReadPropertyMultiple ({count} references) although {seg} is declared",
                            "Abort segmentation-not-supported (SRV=1)") as st:
            st.all_frames = True
            ctx.wire_abort(st, [4])
            async with client.peer_limits(ctx.iut, segmentation="segmented-both"):
                await _expect_abort(ctx, st, asyncio.wait_for(client.read_multiple(ctx.iut, dev, refs), timeout),
                                    ["segmentation-not-supported"])


# --------------------------------------------------------------------------- #
# object tests
# --------------------------------------------------------------------------- #


def objects_or_fail(ctx: Context, object_type: str) -> List[Tuple[str, int]]:
    objs = ctx.inv.of_type(object_type)
    if not objs:
        raise RuntimeError(f"checklist claims {object_type} but the IUT has no such object")
    return objs


async def t_device_database_revision(ctx: Context) -> None:
    async with ctx.step("Read Device Database_Revision", "Complex-ACK with an Unsigned value") as st:
        value = plain(await ctx.read(ctx.device, "databaseRevision"))
        st.actual = show(value)
        st.verdict = PASS if type(value) is int and value >= 0 else FAIL
        ctx.wire_ack(st, 3, 12, [2])


def make_object_base(object_type: str) -> Callable[[Context], Awaitable[None]]:
    async def run(ctx: Context) -> None:
        for oid in objects_or_fail(ctx, object_type):
            async with ctx.step(f"{oid_text(oid)}: all required properties present and readable",
                                ", ".join(required_properties(object_type))) as st:
                bad = [p for p in required_properties(object_type)
                       if (oid, p) not in ctx.inv.values]
                st.actual = "all readable" if not bad else "missing/unreadable: " + ", ".join(
                    f"{p} ({ctx.inv.errors.get((oid, p), 'not listed')})" for p in bad)
                st.verdict = PASS if not bad else FAIL
            async with ctx.step(f"{oid_text(oid)}: Object_Identifier and Object_Type", oid_text(oid)) as st:
                ident = plain(await ctx.read(oid, "objectIdentifier"))
                otype = plain(await ctx.read(oid, "objectType"))
                st.actual = f"{show(ident)} / {otype}"
                st.verdict = PASS if tuple(ident) == tuple(oid) and otype == object_type else FAIL
                ctx.wire_ack(st, 3, 12, [9])
            if "statusFlags" in required_properties(object_type):
                async with ctx.step(f"{oid_text(oid)}: Status_Flags", "BIT STRING of 4 bits") as st:
                    flags = plain(await ctx.read(oid, "statusFlags"))
                    st.actual = str(flags)
                    st.verdict = PASS if isinstance(flags, list) and len(flags) == 4 else FAIL
                    ctx.wire_ack(st, 3, 12, [8])
            async with ctx.step(f"{oid_text(oid)}: read a property the object does not have ({UNKNOWN_PROPERTY})",
                                "Error property/unknown-property") as st:
                await ctx.expect_error(st, ctx.read(oid, UNKNOWN_PROPERTY), ["property/unknown-property"])
    return run


def _test_value(object_type: str, current: Any, index: int = 1) -> Any:
    cur = plain(current)
    if object_type.startswith("binary"):
        return "inactive" if cur == "active" else "active"
    if object_type in ("positiveIntegerValue", "integerValue") or object_type.startswith("multiState"):
        return (cur or 0) + index
    return round(float(cur or 0.0) + 10.0 * index, 1)


def make_oos(object_type: str) -> Callable[[Context], Awaitable[None]]:
    async def run(ctx: Context) -> None:
        oid = objects_or_fail(ctx, object_type)[0]
        commandable = "priorityArray" in ctx.inv.props(oid)
        prio = ctx.cfg["priority_low"] if commandable else None
        async with ctx.step(f"Read {oid_text(oid)} Out_Of_Service", "FALSE", True) as st:
            original = plain(await ctx.read(oid, "outOfService"))
            pv_before = await ctx.read(oid, "presentValue")
            st.actual = str(original)
            st.verdict = PASS if original is False else FAIL
            ctx.wire_ack(st, 3, 12, [1])
        pv_backup = await ctx.backup(oid, "presentValue", prio)
        oos_backup = await ctx.backup(oid, "outOfService")
        try:
            async with ctx.step("Write Out_Of_Service = TRUE", "Simple-ACK", True) as st:
                await ctx.write(oid, "outOfService", True)
                st.actual, st.verdict = "Simple-ACK", PASS
                ctx.wire_ack(st, 2, 15)
                ctx.wire_request_tag(st, 1)
            async with ctx.step("Read back Out_Of_Service", "TRUE", True) as st:
                value = plain(await ctx.read(oid, "outOfService"))
                st.actual, st.verdict = str(value), PASS if value is True else FAIL
                ctx.wire_ack(st, 3, 12, [1])
            async with ctx.step("Read Status_Flags", "OUT_OF_SERVICE flag (bit 3) = 1") as st:
                flags = plain(await ctx.read(oid, "statusFlags"))
                st.actual = str(flags)
                st.verdict = PASS if isinstance(flags, list) and len(flags) == 4 and flags[3] == 1 else FAIL
                ctx.wire_ack(st, 3, 12, [8])
            test_value = _test_value(object_type, pv_before)
            async with ctx.step(f"Write Present_Value = {test_value}" + (f" @ priority {prio}" if prio else ""),
                                "Simple-ACK (Present_Value decoupled from the physical input/output)") as st:
                await ctx.write(oid, "presentValue", test_value, prio)
                st.actual, st.verdict = "Simple-ACK", PASS
                ctx.wire_ack(st, 2, 15)
            async with ctx.step("Read back Present_Value", str(test_value)) as st:
                value = await ctx.read(oid, "presentValue")
                st.actual, st.verdict = show(value), PASS if same(value, test_value) else FAIL
                ctx.wire_ack(st, 3, 12)
        finally:
            await ctx.restore(pv_backup)
            if pv_backup["status"] == "restored":
                await ctx.restore(oos_backup)
            else:
                oos_backup["status"] = "not restored: Present_Value unverified"
                ctx.safety_warnings.append(f"{oid_text(oid)} Out_Of_Service not restored to avoid reconnecting an unverified Present_Value")
                try:
                    ctx._save_safety()
                except Exception as exc:
                    ctx.safety_warnings.append(f"Could not update safety backup: {_exc_text(exc)}")
        async with ctx.step("Read Out_Of_Service and Status_Flags", "FALSE and OUT_OF_SERVICE flag = 0") as st:
            value = plain(await ctx.read(oid, "outOfService"))
            flags = plain(await ctx.read(oid, "statusFlags"))
            st.actual = f"{value}, {flags}"
            st.verdict = PASS if value is False and isinstance(flags, list) and flags[3] == 0 else FAIL
    return run


def make_priority(object_type: str) -> Callable[[Context], Awaitable[None]]:
    async def run(ctx: Context) -> None:
        oid = objects_or_fail(ctx, object_type)[0]
        lo, hi = ctx.cfg["priority_low"], ctx.cfg["priority_high"]
        async with ctx.step(f"Read {oid_text(oid)} Priority_Array and Relinquish_Default", "readable", True) as st:
            initial = plain(await ctx.read(oid, "priorityArray"))
            relinquish = await ctx.read(oid, "relinquishDefault")
            st.actual = f"priorityArray={initial}, relinquishDefault={show(relinquish)}"
            st.verdict = PASS if isinstance(initial, list) and len(initial) == 16 else FAIL
            ctx.wire_ack(st, 3, 12)
        pv0 = await ctx.read(oid, "presentValue")
        if any(v is not None for v in initial):
            raise SkipTest(f"{oid_text(oid)} has active priority commands; no write attempted")
        low_backup = await ctx.backup(oid, "presentValue", lo)
        high_backup = await ctx.backup(oid, "presentValue", hi)
        v_lo, v_hi = _test_value(object_type, pv0, 1), _test_value(object_type, pv0, 2)
        if object_type.startswith("binary"):
            v_lo, v_hi = ("active", "inactive") if plain(relinquish) == "inactive" else ("inactive", "active")
        has_ccp = ctx.inv.has(oid, "currentCommandPriority")
        try:
            async with ctx.step(f"Write Present_Value = {v_lo} @ priority {lo}", "Simple-ACK") as st:
                await ctx.write(oid, "presentValue", v_lo, lo)
                st.actual, st.verdict = "Simple-ACK", PASS
                ctx.wire_ack(st, 2, 15)
            async with ctx.step(f"Write Present_Value = {v_hi} @ priority {hi}", "Simple-ACK") as st:
                await ctx.write(oid, "presentValue", v_hi, hi)
                st.actual, st.verdict = "Simple-ACK", PASS
                ctx.wire_ack(st, 2, 15)
            async with ctx.step("Read Present_Value", f"{v_hi} (priority {hi} wins)") as st:
                value = await ctx.read(oid, "presentValue")
                st.actual, st.verdict = show(value), PASS if same(value, v_hi) else FAIL
                ctx.wire_ack(st, 3, 12)
            async with ctx.step("Read Priority_Array", f"[{hi}]={v_hi}, [{lo}]={v_lo}, other slots unchanged") as st:
                arr = plain(await ctx.read(oid, "priorityArray"))
                bad = []
                if not same(arr[hi - 1], v_hi):
                    bad.append(f"[{hi}]={arr[hi - 1]}")
                if not same(arr[lo - 1], v_lo):
                    bad.append(f"[{lo}]={arr[lo - 1]}")
                for i in range(16):
                    if i not in (hi - 1, lo - 1) and not same(arr[i], initial[i]):
                        bad.append(f"[{i + 1}] changed to {arr[i]}")
                st.actual = str(arr) + ("" if not bad else " -> " + "; ".join(bad))
                st.verdict = PASS if not bad else FAIL
                ctx.wire_ack(st, 3, 12, [0])
            if has_ccp:
                async with ctx.step("Read Current_Command_Priority", str(hi)) as st:
                    value = plain(await ctx.read(oid, "currentCommandPriority"))
                    st.actual, st.verdict = str(value), PASS if value == hi else FAIL
                    ctx.wire_ack(st, 3, 12, [2])
            async with ctx.step(f"Relinquish priority {hi} (write NULL)", f"Simple-ACK, Present_Value = {v_lo}") as st:
                await ctx.write(oid, "presentValue", None, hi)
                value = await ctx.read(oid, "presentValue")
                st.actual, st.verdict = show(value), PASS if same(value, v_lo) else FAIL
                ctx.wire_request_tag(st, 0)
            if has_ccp:
                async with ctx.step("Read Current_Command_Priority", str(lo)) as st:
                    value = plain(await ctx.read(oid, "currentCommandPriority"))
                    st.actual, st.verdict = str(value), PASS if value == lo else FAIL
        finally:
            await ctx.restore(low_backup)
            await ctx.restore(high_backup)
        if all(v is None for v in initial):
            async with ctx.step("Read Present_Value with all slots NULL", f"Relinquish_Default = {show(relinquish)}") as st:
                value = await ctx.read(oid, "presentValue")
                st.actual, st.verdict = show(value), PASS if same(value, relinquish) else FAIL
    return run


# --------------------------------------------------------------------------- #
# DS-RP-B
# --------------------------------------------------------------------------- #


async def t_rp_base(ctx: Context) -> None:
    dev = ctx.device
    async with ctx.step("Read Device Object_Name", "Complex-ACK with a CharacterString") as st:
        st.actual, st.verdict = show(await ctx.read(dev, "objectName")), PASS
        ctx.wire_ack(st, 3, 12, [7])
    missing = ("analogValue", 4194300)
    async with ctx.step(f"Read a non-existent object ({oid_text(missing)})", "Error object/unknown-object") as st:
        await ctx.expect_error(st, ctx.read(missing, "objectName"), ["object/unknown-object"])
    async with ctx.step(f"Read a non-existent property ({UNKNOWN_PROPERTY} of the Device)",
                        "Error property/unknown-property") as st:
        await ctx.expect_error(st, ctx.read(dev, UNKNOWN_PROPERTY), ["property/unknown-property"])
    if not ctx.scan_completed:
        async with ctx.step("Verify Object_List array indices", "matching the property scan") as st:
            st.actual, st.verdict = "property scan unavailable", SKIP
        return
    async with ctx.step("Read Object_List[0] (array size)", f"{len(ctx.inv.objects)}") as st:
        value = plain(await ctx.read(dev, "objectList", 0))
        st.actual, st.verdict = str(value), PASS if value == len(ctx.inv.objects) else FAIL
        ctx.wire_ack(st, 3, 12, [2])
    async with ctx.step("Read Object_List[1]", "a BACnetObjectIdentifier") as st:
        value = plain(await ctx.read(dev, "objectList", 1))
        st.actual, st.verdict = show(value), PASS if tuple(value) in ctx.inv.objects else FAIL
        ctx.wire_ack(st, 3, 12, [12])
    async with ctx.step("Read Object_List[size+1]", "Error property/invalid-array-index") as st:
        await ctx.expect_error(st, ctx.read(dev, "objectList", len(ctx.inv.objects) + 1),
                               ["property/invalid-array-index"])


def make_rp_tag(tag: int) -> Callable[[Context], Awaitable[None]]:
    async def run(ctx: Context) -> None:
        if not ctx.scan_wire_verified:
            raise SkipTest("property scan packet evidence unavailable")
        inv = ctx.inv
        async with ctx.step(f"Find ReadProperty answers containing {wire.APP_TAGS[tag]} values "
                            "(captured during the property scan)",
                            f"at least one property encoded as {wire.APP_TAGS[tag]}") as st:
            hits = [(k, inv.wire_frames[k]) for k, tags in inv.wire_tags.items() if tag in tags]
            examples = []
            for (otype, inst, pid), frame in hits[:8]:
                examples.append(f"{ObjectType(otype)},{inst} {prop_name(pid)} (frame #{frame})")
            st.actual = (f"{len(hits)} properties, e.g. " + "; ".join(examples)) if hits else "none found"
            st.verdict = PASS if hits else FAIL
            st.start, st.end = inv.scan_window  # evidence = the scan frames
            st.all_frames = True
        if hits:
            (otype, inst, pid), _ = hits[0]
            oid = (type_name(otype), inst)
            async with ctx.step(f"Re-read {oid_text(oid)} {prop_name(pid)}",
                                f"Complex-ACK with {wire.APP_TAGS[tag]}") as st:
                st.actual, st.verdict = show(await ctx.read(oid, prop_name(pid))), PASS
                ctx.wire_ack(st, 3, 12, [tag])
    return run


async def t_rp_proprietary(ctx: Context) -> None:
    if not ctx.scan_wire_verified:
        raise SkipTest("property scan packet evidence unavailable")
    inv = ctx.inv
    async with ctx.step("Find proprietary properties (identifier >= 512) in Property_List",
                        "at least one, answered with a primitive application tag") as st:
        found = []
        for oid in inv.objects:
            for prop in inv.props(oid):
                if prop.isdigit() and int(prop) >= 512:
                    key = (type_num(oid[0]), oid[1], int(prop))
                    tags = inv.wire_tags.get(key)
                    found.append((oid, prop, tags))
        ok = [(o, p, t) for o, p, t in found if t and all(x <= 12 for x in t)]
        st.actual = "; ".join(f"{oid_text(o)} {p}: {Context._tag_names(t or [])}" for o, p, t in found) or "none"
        st.verdict = PASS if ok else FAIL
    if found:
        oid, prop, _ = found[0]
        async with ctx.step(f"Read {oid_text(oid)} property {prop}", "Complex-ACK") as st:
            st.actual, st.verdict = show(await ctx.read(oid, int(prop))), PASS
            ctx.wire_ack(st, 3, 12)


# --------------------------------------------------------------------------- #
# DS-WP-B
# --------------------------------------------------------------------------- #

WRITE_ORDER = ["analogValue", "binaryValue", "positiveIntegerValue", "analogInput", "binaryInput",
               "analogOutput", "binaryOutput"]


def _oos_target(ctx: Context) -> Tuple[str, int]:
    for t in WRITE_ORDER:
        for oid in ctx.inv.of_type(t):
            if ctx.inv.has(oid, "outOfService"):
                return oid
    raise SkipTest("no object with Out_Of_Service")


async def _write_verify_restore(ctx: Context, oid, prop, new, tag: int, priority=None, datatype=None) -> None:
    async with ctx.step(f"Read {oid_text(oid)} {prop}", "readable", True) as st:
        original = await ctx.read(oid, prop)
        st.actual, st.verdict = show(original), PASS
    backup = await ctx.backup(oid, prop, priority, datatype)
    try:
        async with ctx.step(f"Write {oid_text(oid)} {prop} = {new!r}" + (f" @ priority {priority}" if priority else ""),
                            "Simple-ACK") as st:
            await ctx.write(oid, prop, new, priority, datatype=datatype)
            st.actual, st.verdict = "Simple-ACK", PASS
            ctx.wire_ack(st, 2, 15)
            ctx.wire_request_tag(st, tag)
        async with ctx.step(f"Read back {prop}", repr(new)) as st:
            value = await ctx.read(oid, prop)
            st.actual, st.verdict = show(value), PASS if same(value, new) else FAIL
            ctx.wire_ack(st, 3, 12, [tag])
    finally:
        await ctx.restore(backup)


async def _negative_write(ctx: Context, oid, prop, value, errors, description, datatype=None) -> None:
    record = {"test_id": ctx.result.test_id, "object": list(oid), "property": prop,
              "operation": "negative write", "original": "unavailable", "status": "pending"}
    ctx.safety_records.append(record)
    ctx._save_safety()
    async with ctx.step(description, "Error " + " or ".join(errors)) as st:
        await ctx.expect_error(st, ctx.write(oid, prop, value, datatype=datatype), errors)
    if st.verdict != PASS:
        record["status"] = "unverified"
        ctx.safety_warnings.append(f"{oid_text(oid)} {prop}: negative write {st.actual}; state unknown")
    else:
        record["status"] = "rejected"
    try:
        ctx._save_safety()
    except Exception as exc:
        ctx.safety_warnings.append(f"Could not update safety backup: {_exc_text(exc)}")


async def t_wp_base(ctx: Context) -> None:
    oid = _oos_target(ctx)
    original = plain(ctx.inv.value(oid, "outOfService"))
    await _write_verify_restore(ctx, oid, "outOfService", not original, 1)
    if ctx.safety_warnings:
        return
    missing = ("analogValue", 4194300)
    if missing in ctx.inv.objects or ctx.inv.has(oid, UNKNOWN_PROPERTY):
        raise SkipTest("negative-write target exists; no negative write attempted")
    await _negative_write(ctx, missing, "outOfService", True, ["object/unknown-object"],
                          "Write to a non-existent object")
    if ctx.safety_warnings:
        return
    await _negative_write(ctx, oid, UNKNOWN_PROPERTY, 1,
                          ["property/unknown-property", "property/write-access-denied"],
                          f"Write a non-existent property ({UNKNOWN_PROPERTY})", datatype="enumerated")
    if ctx.safety_warnings:
        return
    object_type_backup = await ctx.backup(oid, "objectType")
    try:
        async with ctx.step("Write the read-only Object_Type", "Error property/write-access-denied") as st:
            await ctx.expect_error(st, ctx.write(oid, "objectType", object_type_backup["original"]),
                                   ["property/write-access-denied"])
    finally:
        await ctx.restore(object_type_backup)
    if ctx.safety_warnings:
        return
    backup = await ctx.backup(oid, "outOfService")
    try:
        async with ctx.step("Write Out_Of_Service with a CharacterString (wrong datatype)",
                            "Error property/invalid-data-type") as st:
            await ctx.expect_error(st, ctx.write(oid, "outOfService", "TRUE", datatype="string"),
                                   ["property/invalid-data-type"])
        async with ctx.step("Out_Of_Service unchanged after the rejected writes", str(backup["original"])) as st:
            value = plain(await ctx.read(oid, "outOfService"))
            st.actual, st.verdict = str(value), PASS if value == backup["original"] else FAIL
    finally:
        await ctx.restore(backup)


async def t_wp_non_array(ctx: Context) -> None:
    oid = _oos_target(ctx)
    await _write_verify_restore(ctx, oid, "outOfService", not plain(ctx.inv.value(oid, "outOfService")), 1)


async def t_wp_boolean(ctx: Context) -> None:
    await t_wp_non_array(ctx)


async def t_wp_commandable(ctx: Context) -> None:
    for t in ("analogOutput", "binaryOutput", "analogValue", "binaryValue", "multiStateOutput"):
        for oid in ctx.inv.of_type(t):
            if ctx.inv.has(oid, "priorityArray"):
                pv = ctx.inv.value(oid, "presentValue")
                tag = 9 if t.startswith(("binary", )) else 2 if t.startswith("multi") else 4
                await _write_verify_restore(ctx, oid, "presentValue", _test_value(t, pv), tag,
                                            priority=ctx.cfg["priority_low"])
                return
    raise RuntimeError("no commandable object (with Priority_Array) found")


async def t_wp_enumerated(ctx: Context) -> None:
    inv = ctx.inv
    for t in ("binaryOutput", "binaryValue"):
        for oid in inv.of_type(t):
            prio = ctx.cfg["priority_low"] if inv.has(oid, "priorityArray") else None
            await _write_verify_restore(ctx, oid, "presentValue", _test_value(t, inv.value(oid, "presentValue")),
                                        9, priority=prio)
            return
    for oid in inv.of_type("binaryInput"):
        backup = await ctx.backup(oid, "outOfService")
        try:
            async with ctx.step(f"Write {oid_text(oid)} Out_Of_Service = TRUE", "Simple-ACK", True) as st:
                await ctx.write(oid, "outOfService", True)
                st.verdict = PASS
            async with ctx.step("Verify Out_Of_Service = TRUE", "TRUE", True) as st:
                value = plain(await ctx.read(oid, "outOfService"))
                st.actual, st.verdict = str(value), PASS if value is True else FAIL
            await _write_verify_restore(ctx, oid, "presentValue", _test_value("binaryInput", inv.value(oid, "presentValue")), 9)
        finally:
            if ctx.safety_warnings:
                backup["status"] = "not restored: Present_Value unverified"
                ctx.safety_warnings.append(f"{oid_text(oid)} Out_Of_Service not restored to avoid reconnecting an unverified Present_Value")
                try:
                    ctx._save_safety()
                except Exception as exc:
                    ctx.safety_warnings.append(f"Could not update safety backup: {_exc_text(exc)}")
            else:
                await ctx.restore(backup)
        return
    raise RuntimeError("no writable Enumerated property candidate (BO/BV/BI Present_Value)")


async def t_wp_charstring(ctx: Context) -> None:
    inv = ctx.inv
    # the Device Object_Name is the usual writable CharacterString, so try it first
    candidates = [(o, "objectName") for o in inv.objects if o[0] == "device"]
    candidates += [(o, "description") for o in inv.objects if o[0] != "device" and "description" in inv.props(o)]
    candidates += [(o, "objectName") for o in inv.objects if o[0] != "device"]
    errors = []
    for oid, prop in candidates:
        try:
            backup = await ctx.backup(oid, prop)
        except Exception as exc:
            errors.append(f"{oid_text(oid)} {prop}: cannot back up: {_exc_text(exc)}")
            continue
        old = str(backup["original"] or "")
        new = (old[:10] + "_BTL") if prop == "objectName" else "BTL test"
        accepted = False
        try:
            await ctx.write(oid, prop, new)
            accepted = True
        except Exception as exc:
            errors.append(f"{oid_text(oid)} {prop}: {exc}")
        finally:
            await ctx.restore(backup)
        if ctx.safety_warnings:
            return
        if not accepted:
            continue
        async with ctx.step("Find a writable CharacterString property", "one property accepts the write") as st:
            st.actual = f"{oid_text(oid)} {prop}" + (f" (rejected before: {'; '.join(errors)})" if errors else "")
            st.verdict = PASS
        await _write_verify_restore(ctx, oid, prop, new, 7)
        return
    async with ctx.step("Find a writable CharacterString property", "one property accepts the write") as st:
        st.actual, st.verdict = "; ".join(errors) or "no candidates", FAIL


async def t_wp_proprietary(ctx: Context) -> None:
    if not ctx.scan_wire_verified:
        raise SkipTest("property scan packet evidence unavailable; datatype cannot be verified")
    inv = ctx.inv
    names = {0: "null", 1: "boolean", 2: "unsigned", 3: "integer", 4: "real", 5: "double",
             6: "octetstring", 7: "string", 8: "bitstring", 9: "enumerated"}
    found = False
    for oid in inv.objects:
        for prop in inv.props(oid):
            if not (prop.isdigit() and int(prop) >= 512):
                continue
            tags = inv.wire_tags.get((type_num(oid[0]), oid[1], int(prop))) or []
            if len(tags) != 1 or tags[0] not in names:
                continue
            found = True
            backup = await ctx.backup(oid, int(prop), datatype=names[tags[0]])
            try:
                async with ctx.step(f"Write {oid_text(oid)} property {prop} with its current value "
                                    f"({wire.APP_TAGS[tags[0]]})", "Simple-ACK") as st:
                    value = backup["original"]
                    await ctx.write(oid, int(prop), value, datatype=names[tags[0]])
                    st.actual, st.verdict = f"wrote {show(value)}: Simple-ACK", PASS
                    ctx.wire_ack(st, 2, 15)
                    ctx.wire_request_tag(st, tags[0])
            finally:
                await ctx.restore(backup)
            return
    if not found:
        async with ctx.step("Find proprietary properties with a basic datatype", "at least one writable") as st:
            st.actual, st.verdict = "no proprietary property with a primitive value", FAIL


# --------------------------------------------------------------------------- #
# DM-DCC-B
# --------------------------------------------------------------------------- #


async def _dcc(ctx: Context, st: Step, mode: str, duration: Optional[int] = None) -> None:
    if mode != "enable":
        ctx.begin_dcc(mode)
    ok = await ctx.client.safe_device_communication_control(ctx.iut, mode, duration, None)
    st.actual, st.verdict = ("Simple-ACK" if ok else "rejected / no answer"), PASS if ok else FAIL
    ctx.wire_ack(st, 2, 17)


def _dcc_disable_deprecated(ctx: Context) -> bool:
    """DCC DISABLE is deprecated from Protocol_Revision 20 (135-2016): the IUT
    must answer it with Error services/service-request-denied."""
    try:
        return int(plain(ctx.inv.value(ctx.device, "protocolRevision"))) >= 20
    except (TypeError, ValueError):
        return False


async def t_dcc_base(ctx: Context) -> None:
    dev = ctx.device
    for mode in ctx.cfg["dcc_modes"]:
        if mode == "disable" and _dcc_disable_deprecated(ctx):
            try:
                async with ctx.step("DCC disable (deprecated, Protocol_Revision >= 20)",
                                    "Error services/service-request-denied") as st:
                    ctx.begin_dcc(mode)
                    ok = await ctx.client.safe_device_communication_control(ctx.iut, mode, None, None)
                    st.actual, st.verdict = ("Simple-ACK (DISABLE accepted)", FAIL) if ok else \
                        ("rejected (see wire check for the error code)", PASS)
                    ctx.wire_error(st, ["services/service-request-denied"])
            finally:
                await ctx.restore_dcc()
            if ctx.safety_warnings:
                return
            async with ctx.step("Read Device Object_Name (communication still enabled)", "Complex-ACK") as st:
                st.actual, st.verdict = show(await ctx.read(dev, "objectName")), PASS
                ctx.wire_ack(st, 3, 12, [7])
            continue
        try:
            async with ctx.step(f"DCC {mode}, no password, no duration", "Simple-ACK") as st:
                await _dcc(ctx, st, mode)
            if mode == "disable":
                async with ctx.step("Read Device Object_Name while disabled", "no answer") as st:
                    await ctx.expect_silence(st, dev, "objectName")
            else:
                async with ctx.step("Read Device Object_Name while initiation is disabled",
                                    "Complex-ACK (responses still allowed)") as st:
                    st.actual, st.verdict = show(await ctx.read(dev, "objectName")), PASS
                    ctx.wire_ack(st, 3, 12, [7])
                async with ctx.step("Who-Is while initiation is disabled", "I-Am (allowed exception)") as st:
                    found = [d for d in await ctx.who_is() if d["device_id"] == dev[1]]
                    st.actual, st.verdict = ("I-Am received", PASS) if found else ("no I-Am", FAIL)
                    ctx.wire_unconfirmed(st, 0, True)
        finally:
            await ctx.restore_dcc()
        if ctx.safety_warnings:
            return
        async with ctx.step("Read Device Object_Name after enable", "Complex-ACK") as st:
            st.actual, st.verdict = show(await ctx.read(dev, "objectName")), PASS
            ctx.wire_ack(st, 3, 12, [7])


async def t_dcc_password(ctx: Context) -> None:
    dev = ctx.device
    mode = "disableInitiation" if "disableInitiation" in ctx.cfg["dcc_modes"] else ctx.cfg["dcc_modes"][0]
    try:
        async with ctx.step(f"DCC {mode} without the optional password parameter", "Simple-ACK") as st:
            await _dcc(ctx, st, mode)
            st.notes.append("request carries no Password parameter (context tag 2 absent)")

            def no_password(pkts):
                reqs = [p for p in ctx.to_iut(pkts) if p.apdu_type == 0 and p.service == 17]
                if not reqs:
                    return False, "DCC request not seen"
                p = reqs[0]
                return 2 not in p.context_tags, f"frame #{p.number} context tags {sorted(set(p.context_tags))}"

            ctx.add_wire(st, "DCC request sent without Password", no_password)
    finally:
        await ctx.restore_dcc()
    if ctx.safety_warnings:
        return
    async with ctx.step("Read Device Object_Name", "Complex-ACK") as st:
        st.actual, st.verdict = show(await ctx.read(dev, "objectName")), PASS
        ctx.wire_ack(st, 3, 12)


async def t_dcc_duration(ctx: Context) -> None:
    dev = ctx.device
    minutes = int(ctx.cfg["dcc_duration_min"])
    mode = "disable" if "disable" in ctx.cfg["dcc_modes"] else ctx.cfg["dcc_modes"][0]
    if mode == "disable" and _dcc_disable_deprecated(ctx):
        mode = "disableInitiation"
    sent = time.time()
    try:
        async with ctx.step(f"DCC {mode}, duration {minutes} min", "Simple-ACK", True) as st:
            await _dcc(ctx, st, mode, minutes)
            sent = time.time()
        if mode == "disable":
            async with ctx.step("Read Device Object_Name during the duration", "no answer") as st:
                await ctx.expect_silence(st, dev, "objectName")
        wait = max(0.0, sent + minutes * 60 + ctx.cfg["dcc_extra_wait_s"] - time.time())
        async with ctx.step(f"Wait {wait:.0f} s for the duration to expire", "") as st:
            end = time.time() + wait
            while time.time() < end and not ctx.stop_requested:
                await asyncio.sleep(1)
            if ctx.stop_requested:
                raise SkipTest("stopped before the DCC duration expired")
            st.actual, st.verdict = "waited", PASS
            if mode == "disable":
                def quiet(pkts):
                    answers = [p for p in ctx.from_iut(pkts) if p.apdu_type in (2, 3, 5, 6, 7)]
                    return True, f"{len(answers)} IUT answers while waiting (no requests sent)"
                ctx.add_wire(st, "IUT stays quiet", quiet)
        async with ctx.step("Read Device Object_Name after the duration (no DCC enable sent)",
                            "Complex-ACK - communication re-enabled automatically") as st:
            st.actual, st.verdict = show(await ctx.read(dev, "objectName")), PASS
            ctx.wire_ack(st, 3, 12, [7])
    finally:
        await ctx.restore_dcc()


# --------------------------------------------------------------------------- #
# Data link IPv4
# --------------------------------------------------------------------------- #


async def t_dl_base(ctx: Context) -> None:
    dev = ctx.device
    async with ctx.step("Read Device Object_Name (unicast)", "unicast Complex-ACK, Original-Unicast-NPDU") as st:
        st.actual, st.verdict = show(await ctx.read(dev, "objectName")), PASS

        def unicast(pkts):
            acks = [p for p in ctx.from_iut(pkts) if p.apdu_type == 3]
            if not acks:
                return False, "no answer"
            p = acks[-1]
            return p.bvlc_function == 0x0A, f"frame #{p.number} BVLC {wire.BVLC_FUNCTIONS.get(p.bvlc_function)} to {p.dst}:{p.dport}"

        ctx.add_wire(st, "Answer uses BVLC Original-Unicast-NPDU (0x0A)", unicast)
    async with ctx.step("All IUT frames of the session use valid BVLL", "unicast 0x0A, broadcast 0x0B, "
                        f"UDP source port {ctx.iut_port}") as st:
        st.start, st.all_frames = ctx.session_start, True

        def all_frames(pkts):
            frames = ctx.from_iut(pkts)
            bad = [p for p in frames if p.bvlc_function not in (0x0A, 0x0B)]
            if bad:
                return False, "; ".join(f"#{p.number} {wire.BVLC_FUNCTIONS.get(p.bvlc_function, p.bvlc_function)}" for p in bad[:5])
            return bool(frames), f"{len(frames)} IUT frames checked"

        ctx.add_wire(st, "BVLC function of every IUT frame", all_frames)


async def t_dl_normal(ctx: Context) -> None:
    async with ctx.step("IUT does not act as a foreign device", "no Register-Foreign-Device / "
                        "Distribute-Broadcast-To-Network from the IUT during the session") as st:
        st.start, st.all_frames = ctx.session_start, True

        def normal(pkts):
            frames = ctx.from_iut(pkts)
            bad = [p for p in frames if p.bvlc_function in (0x05, 0x09)]
            return (not bad and bool(frames)), (f"{len(frames)} IUT frames, none foreign-device"
                                                if not bad else f"frame #{bad[0].number} {bad[0].info}")

        ctx.add_wire(st, "BVLC functions of the IUT", normal)
    if not ctx.scan_completed:
        async with ctx.step("Read BACnet_IP_Mode", "normal") as st:
            st.actual, st.verdict = "property scan unavailable", SKIP
    elif ctx.inv.of_type("networkPort"):
        oid = ctx.inv.of_type("networkPort")[0]
        async with ctx.step(f"Read {oid_text(oid)} BACnet_IP_Mode", "normal") as st:
            value = plain(await ctx.read(oid, "bacnetIPMode"))
            st.actual, st.verdict = str(value), PASS if value == "normal" else FAIL
            ctx.wire_ack(st, 3, 12, [9])


async def t_dl_network_port(ctx: Context) -> None:
    ports = objects_or_fail(ctx, "networkPort")
    for oid in ports:
        checks = [("networkType", "ipv4"), ("protocolLevel", "bacnet-application"),
                  ("bacnetIPUDPPort", ctx.iut_port), ("ipAddress", ctx.iut_ip),
                  ("ipSubnetMask", None), ("bacnetIPMode", "normal"), ("macAddress", None)]
        for prop, want in checks:
            async with ctx.step(f"Read {oid_text(oid)} {prop}", "readable" if want is None else str(want)) as st:
                value = plain(await ctx.read(oid, prop))
                if isinstance(value, bytes) and prop in ("ipAddress", "ipSubnetMask"):
                    value = ".".join(str(b) for b in value)
                st.actual = show(value)
                st.verdict = PASS if want is None or str(value) == str(want) else FAIL
                ctx.wire_ack(st, 3, 12)


async def t_dl_dhcp(ctx: Context) -> None:
    ipv4_ports = 0
    for oid in objects_or_fail(ctx, "networkPort"):
        if ctx.stop_requested:
            raise SkipTest("stopped by user")
        async with ctx.step(f"Read {oid_text(oid)} networkType for DHCP",
                            "readable Network_Type") as st:
            ctx.wire_ack(st, 3, 12, [9])
            network_type = plain(await ctx.read(oid, "networkType"))
            st.actual, st.verdict = show(network_type), PASS
        if st.verdict != PASS or network_type != "ipv4":
            continue
        ipv4_ports += 1
        properties = [
            ("ipDHCPEnable", 1, lambda v: type(v) is bool),
            ("ipAddress", 6, lambda v: isinstance(v, bytes) and len(v) == 4),
            ("ipSubnetMask", 6, lambda v: isinstance(v, bytes) and len(v) == 4),
            ("ipDefaultGateway", 6, lambda v: isinstance(v, bytes) and len(v) == 4),
            ("ipDHCPServer", 6, lambda v: isinstance(v, bytes) and len(v) == 4),
            ("ipDHCPLeaseTime", 2, lambda v: type(v) is int and 0 <= v <= 0xFFFFFFFF),
            ("ipDHCPLeaseTimeRemaining", 2, lambda v: type(v) is int and 0 <= v <= 0xFFFFFFFF),
        ]
        for prop, tag, valid in properties:
            if ctx.stop_requested:
                raise SkipTest("stopped by user")
            async with ctx.step(f"Read {oid_text(oid)} {prop}",
                                f"readable {wire.APP_TAGS[tag]} with valid value") as st:
                ctx.wire_ack(st, 3, 12, [tag])
                value = plain(await ctx.read(oid, prop))
                st.actual, st.verdict = show(value), PASS if valid(value) else FAIL
                if prop == "ipDHCPEnable" and value is False:
                    st.notes.append("DHCP is currently disabled; safe mode does not enable it.")
    if not ipv4_ports:
        async with ctx.step("Find an IPv4 Network Port for DHCP",
                            "at least one IPv4 Network Port") as st:
            st.actual, st.verdict = "no readable IPv4 Network Port found", FAIL
        return
    async with ctx.step("Manual DHCP lifecycle verification (isolated network)",
                        "DHCP acquisition, ACK/property comparison, BACnet communication, "
                        "renewal, restart and supported mode switching verified; original settings restored") as st:
        st.actual = ("MANUAL REQUIRED: use a controlled DHCP server and local recovery access. "
                     "Capture DHCP acquisition and renewal; compare assigned IP/mask/gateway and lease "
                     "information with Network Port properties; verify BACnet at the assigned IP, "
                     "restart behavior and supported static/DHCP switching; restore and verify the "
                     "original configuration. Safe mode performs no writes, commands or restarts.")
        st.verdict = SKIP


async def t_dl_broadcast(ctx: Context) -> None:
    dev = ctx.device
    addr = ctx.cfg.get("broadcast")
    target = f"{addr}:{ctx.iut_port}" if addr else GlobalBroadcast()
    async with ctx.step(f"Who-Is to {'the broadcast address ' + addr if addr else 'the global broadcast'}",
                        "I-Am sent as Original-Broadcast-NPDU") as st:
        broadcasts = ctx.broadcast_addresses()
        mask_known = ctx.broadcast_network() is not None
        if ctx.capture_local and ctx.capture_local[1] != ctx.iut_port:
            st.actual, st.verdict = "broadcast discovery requires matching client and IUT UDP ports", SKIP
            return
        if addr and addr not in broadcasts:
            st.actual = (f"configured destination {addr} is not a verified broadcast; "
                         "supply the actual subnet mask / Network Port information")
            st.verdict = FAIL if mask_known else SKIP
            return
        if not addr and mask_known and "/" in ctx.local_address:
            local = ipaddress.IPv4Interface(ctx.local_address.split(":")[0])
            if str(local.network.broadcast_address) not in broadcasts:
                st.actual, st.verdict = "local and IUT broadcast subnets differ; align the test network masks", SKIP
                return
        found = ctx.binding_from_iut(await ctx.who_is(dev[1], dev[1], target, 3))
        st.actual = str(found) if found else "no I-Am"
        st.verdict = PASS if found and all(d["device_id"] == dev[1] for d in found) else FAIL

        def bcast(pkts):
            requests = [p for p in pkts if p.apdu_type == 1 and p.service == 8
                        and p.dport == ctx.iut_port and
                        (p.dst == addr if addr else p.dst in set(ctx.capture_broadcasts) | {"255.255.255.255"})
                        and (bool(addr) or p.bvlc_function == 0x0B)
                        and ctx.capture_local is not None
                        and (p.src, p.sport) == ctx.capture_local]
            if not requests:
                return False, "broadcast Who-Is request from this client not seen"
            hits = [p for p in ctx.from_iut(pkts) if p.apdu_type == 1 and p.service == 0]
            if not hits:
                return False, "no I-Am from IUT"
            for p in hits:
                if (p.bvlc_function != 0x0B or p.dport != ctx.iut_port or
                        p.object_type != type_num("device") or p.instance != dev[1] or
                        not any(r.number < p.number and r.time <= p.time for r in requests)):
                    return False, f"frame #{p.number}: wrong I-Am device, BVLC, UDP port or request ordering"
                if p.dst not in broadcasts:
                    if not mask_known and p.dst != ctx.iut_ip:
                        return None, f"frame #{p.number}: subnet mask unavailable; cannot validate {p.dst}"
                    return False, f"frame #{p.number}: {p.dst} is not one of {sorted(broadcasts)}"
            return True, "; ".join(
                f"frame #{p.number} to {p.dst} ({wire.BVLC_FUNCTIONS[p.bvlc_function]})" for p in hits
            )

        ctx.add_wire(st, "I-Am is broadcast (BVLC 0x0B, broadcast IP)", bcast)


# --------------------------------------------------------------------------- #
# registry
# --------------------------------------------------------------------------- #


def build_tests() -> List[TestDef]:
    tests: List[TestDef] = [
        TestDef("TC-00", "Device discovery and property scan", [],
                "Identify the IUT and read its complete object database. The capture of this step is the "
                "evidence used by the DS-RP-B datatype tests.",
                ["Send Who-Is to the IUT and wait for I-Am.", "Read Object_List of the Device object.",
                 "Read Property_List of every object.", "Read every listed property with ReadProperty."],
                t_setup, 30),
        TestDef("TC-BAS-01", "Basic functionality - base requirements", [(BASIC, "Base Requirements")],
                "Verify the minimum BACnet device behaviour.",
                ["Read Object_Identifier of device instance 4194303 (wildcard) and verify the real instance is returned.",
                 "Read Protocol_Version (= 1) and Protocol_Revision (= checklist).",
                 "Verify that every property read during the scan was answered."], t_basic_base),
        TestDef("TC-BAS-02", "EPICS consistency", [(BASIC, "EPICS Consistency Tests")],
                "Verify that the object database is consistent with itself and with the BTL checklist.",
                ["Object_List contains the Device object; Object_Names are unique.",
                 "Object_Identifier / Object_Type of every object match Object_List.",
                 "Property_List of every object conforms (required present, the four excluded properties absent).",
                 "Protocol_Object_Types_Supported and Protocol_Services_Supported match the checklist."], t_epics),
        TestDef("TC-SEG-01", "Segmentation support - base requirements", [("Segmentation Support", "Base Requirements")],
                "Verify the segmentation and APDU size declarations.",
                ["Read Segmentation_Supported and Max_APDU_Length_Accepted.", "Compare with the I-Am parameters.",
                 "Read the whole Object_List in one request."], t_segmentation),
        TestDef("TC-SEG-02", "Segmentation - IUT issues segmented responses",
                [("Segmentation Support", "Issues Segmented Responses")],
                "Verify that the IUT segments responses that exceed the Max APDU of the requester (Clause 5.4).",
                ["Read Object_List declaring Max APDU 50, SA=1 -> segmented Complex-ACK with the same value; "
                 "check SEG/MOR, sequence numbers, window size and segment sizes on the wire.",
                 "If ReadPropertyMultiple is executed: RPM Device ALL declaring Max APDU 128 -> segmented Complex-ACK; "
                 "otherwise PASS is marked 'Not fully tested'.",
                 "Same read with SA=0 -> Abort segmentation-not-supported.",
                 "Same read accepting only 2 segments -> Abort buffer-overflow or apdu-too-long."],
                t_segmented_responses, 15),
        TestDef("TC-SEG-03", "Segmentation - IUT accepts segmented requests",
                [("Segmentation Support", "Base Requirements")],
                "Verify that the IUT receives segmented requests as declared in Segmentation_Supported.",
                ["Send a ReadPropertyMultiple larger than the IUT Max APDU as a segmented request.",
                 "segmented-both/receive: IUT returns Segment-ACK (SRV=1) for each window and answers the request.",
                 "otherwise: IUT answers Abort segmentation-not-supported.",
                 "Without ReadPropertyMultiple: ReadProperty Object_List[1] split into 4-byte segments "
                 "(PASS is marked 'Not fully tested')."],
                t_segmented_requests, 40),
        TestDef("TC-DDB-01", "DM-DDB-B dynamic device binding", [(BASIC, "Supports DM-DDB-B")],
                "Verify the Who-Is / I-Am service execution.",
                ["Who-Is without range, exact/full ranges, inclusive lower/upper boundaries and an interior range -> I-Am.",
                 "Ranges below and above the IUT, where possible -> no I-Am.",
                 "Verify IUT source IP/port and compare every current I-Am with fresh Device property reads.",
                 "Read Device Object_Name after the requests to detect loss of communication."], t_ddb, 35),
        TestDef("TC-DOB-01", "DM-DOB-B dynamic object binding", [(BASIC, "Supports DM-DOB-B")],
                "Verify the Who-Has / I-Have service execution.",
                ["Who-Has by identifier and name, without range and with exact/full/inclusive boundary ranges.",
                 "Repeat both forms with ranges below and above the IUT -> no I-Have.",
                 "Validate device ID, object ID, name and IUT source IP/port; also query a non-Device object if present.",
                 "Choose absent name and identifier from the scanned inventory -> no I-Have.",
                 "Read Device Object_Name after the requests to detect loss of communication."],
                t_dob, 75),
    ]
    for section, otype in SECTION_TYPES.items():
        short = TYPE_SHORT[otype]
        tests.append(TestDef(f"TC-{short}-01", f"{section} - base requirements", [(section, "Base Requirements")],
                             f"Verify the {section} implementation and its required properties.",
                             ["Read every required property and verify it is readable.",
                              "Verify Object_Identifier, Object_Type and Status_Flags.",
                              f"Read a property the object does not have ({UNKNOWN_PROPERTY}) -> Error unknown-property."],
                             make_object_base(otype)))
        if otype not in ("device", "networkPort"):
            tests.append(TestDef(f"TC-{short}-02", f"{section} - configurable Out_Of_Service",
                                 [(section, "Supports configurable Out_Of_Service property")],
                                 "Verify that Out_Of_Service decouples Present_Value and is reflected in Status_Flags.",
                                 ["Read Out_Of_Service (FALSE).", "Write Out_Of_Service = TRUE and read it back.",
                                  "Verify Status_Flags OUT_OF_SERVICE = 1.",
                                  "Write a simulated Present_Value and read it back.",
                                  "Restore Present_Value, write Out_Of_Service = FALSE, verify Status_Flags OUT_OF_SERVICE = 0."],
                                 make_oos(otype)))
            tests.append(TestDef(f"TC-{short}-03", f"{section} - command prioritization",
                                 [(section, "Supports command prioritization")],
                                 "Verify the command prioritization mechanism (Clause 19.2).",
                                 [f"Write value A to Present_Value at priority {DEFAULT_CONFIG['priority_low']}.",
                                  f"Write value B at priority {DEFAULT_CONFIG['priority_high']}; Present_Value = B.",
                                  "Verify Priority_Array slots and Current_Command_Priority.",
                                  "Relinquish the high priority; Present_Value = A.",
                                  "Relinquish all; Present_Value = Relinquish_Default."],
                                 make_priority(otype)))
    tests += [
        TestDef("TC-DEV-02", "Device Object - Database_Revision",
                [("Device Object", "Supports Database_Revision property")],
                "Verify that the Device object's Database_Revision property is readable as an Unsigned value.",
                ["Read Database_Revision from the Device object.",
                 "Verify the value is non-negative and the response uses the Unsigned application tag."],
                t_device_database_revision),
        TestDef("TC-RP-01", "DS-RP-B ReadProperty - base requirements",
                [(RP, "Base Requirements"), (BASIC, "Supports DS-RP-B")],
                "Verify ReadProperty execution including the error cases.",
                ["Read a property -> Complex-ACK.", "Read a non-existent object -> Error object/unknown-object.",
                 "Read a non-existent property -> Error property/unknown-property.",
                 "Read array index 0, 1 and size+1 of Object_List."], t_rp_base),
    ]
    tag_items = [(9, "Contains Enumerated property values"), (2, "Contains Unsigned property values"),
                 (12, "Contains BACnetObjectIdentifier property values"), (7, "Contains Character String property values"),
                 (8, "Contains Bit String property values"), (0, "Contains NULL property values"),
                 (1, "Contains BOOLEAN property values"), (3, "Contains INTEGER property values"),
                 (4, "Contains REAL property values"), (6, "Contains Octet String property values")]
    for n, (tag, option) in enumerate(tag_items, 2):
        tests.append(TestDef(f"TC-RP-{n:02d}", f"DS-RP-B {option}", [(RP, option)],
                             f"Verify that the IUT returns {wire.APP_TAGS[tag]} encoded values (checked on the wire).",
                             [f"Search the captured ReadProperty answers for application tag {tag} ({wire.APP_TAGS[tag]}).",
                              "Re-read one such property and verify the encoding."], make_rp_tag(tag)))
    tests += [
        TestDef("TC-RP-12", "DS-RP-B proprietary properties with basic data types",
                [(RP, "Contains proprietary properties with basic data types")],
                "Verify proprietary properties (>= 512) are readable with primitive datatypes.",
                ["List proprietary properties from Property_List.", "Verify their answers use primitive application tags."],
                t_rp_proprietary),
        TestDef("TC-WP-01", "DS-WP-B WriteProperty - base requirements", [(WP, "Base Requirements")],
                "Verify WriteProperty execution including the error cases.",
                ["Write Out_Of_Service, read back, restore.", "Write a non-existent object -> Error unknown-object.",
                 "Write a non-existent property -> Error unknown-property.",
                 "Write the read-only Object_Type -> Error write-access-denied.",
                 "Write a wrong datatype -> Error invalid-data-type; value unchanged."], t_wp_base),
        TestDef("TC-WP-02", "DS-WP-B writable non-array properties", [(WP, "Contains writable non-array properties")],
                "Write a non-array property and verify it.", ["Write, read back and restore Out_Of_Service."], t_wp_non_array),
        TestDef("TC-WP-03", "DS-WP-B commandable properties", [(WP, "Contains commandable properties")],
                "Write a commandable Present_Value with a priority.",
                ["Write Present_Value at priority 8, read back, relinquish."], t_wp_commandable),
        TestDef("TC-WP-04", "DS-WP-B writable BOOLEAN properties", [(WP, "Contains writable BOOLEAN properties")],
                "Write a BOOLEAN property (Out_Of_Service).", ["Write, read back and restore a BOOLEAN."], t_wp_boolean),
        TestDef("TC-WP-05", "DS-WP-B writable Enumerated properties", [(WP, "Contains writable Enumerated properties")],
                "Write an Enumerated property (binary Present_Value).", ["Write, read back and restore an Enumerated."],
                t_wp_enumerated),
        TestDef("TC-WP-06", "DS-WP-B writable Character String properties",
                [(WP, "Contains writable Character String properties")],
                "Write a CharacterString property (Description / Object_Name).",
                ["Find a writable CharacterString property.", "Write, read back and restore it."], t_wp_charstring),
        TestDef("TC-WP-07", "DS-WP-B writable proprietary properties with basic data types",
                [(WP, "Contains writable proprietary properties with basic data types")],
                "Write a proprietary property with its own datatype.",
                ["Write a proprietary property with its current value and datatype -> Simple-ACK."], t_wp_proprietary),
        TestDef("TC-DL-01", "Data link IPv4 - base requirements", [(DL, "Base Requirements")],
                "Verify the BACnet/IP (Annex J) BVLL encoding of the IUT.",
                ["Unicast request -> answer as Original-Unicast-NPDU.",
                 "All IUT frames of the session use valid BVLC functions."], t_dl_base),
        TestDef("TC-DL-02", "Data link IPv4 - normal mode", [(DL, "Is able to operate in Normal mode")],
                "Verify that the IUT operates as a normal (non-foreign) BACnet/IP device.",
                ["No foreign-device BVLL messages from the IUT.", "BACnet_IP_Mode = normal."], t_dl_normal),
        TestDef("TC-DL-03", "Data link IPv4 - Network Port object",
                [(DL, "Supports the Network Port object"), ("Network Port Object", "Base Requirements")],
                "Verify the IPv4 Network Port object describes the real interface.",
                ["Read Network_Type, Protocol_Level, IP address, UDP port, subnet mask, mode, MAC address."],
                t_dl_network_port),
        TestDef("TC-DL-04", "Data link IPv4 - initiates broadcast messages", [(DL, "Is able to initiate broadcast messages")],
                "Verify that the IUT broadcasts I-Am.",
                ["Broadcast Who-Is -> matching I-Am as Original-Broadcast-NPDU.",
                 "Verify sender, UDP port, request ordering and limited or actual mask-derived subnet broadcast.",
                 "Recover a client-missed I-Am only from fully decoded, correlated packet evidence; "
                 "unknown subnet masks leave directed broadcast verification INCOMPLETE."],
                t_dl_broadcast),
        TestDef("TC-DL-05", "Data link IPv4 - Network Port DHCP (safe mode)",
                [(DL, "Supports Network Port objects and DHCP")],
                "Read IPv4 DHCP properties without modifying network configuration. "
                "DHCP lifecycle behavior requires manual verification; this safe-mode test cannot fully PASS.",
                ["Find IPv4 Network Port objects.",
                 "Read IP_DHCP_Enable, IP_Address, IP_Subnet_Mask, IP_Default_Gateway, "
                 "IP_DHCP_Server, IP_DHCP_Lease_Time and IP_DHCP_Lease_Time_Remaining; check values and wire types.",
                 "Manually verify DHCP acquisition, ACK/property consistency, BACnet connectivity, "
                 "renewal, restart and supported mode switching on an isolated network; restore original settings.",
                 "Do not automatically write properties, enable DHCP or restart ports; "
                 "leave the case INCOMPLETE pending manual lifecycle evidence."],
                t_dl_dhcp),
        TestDef("TC-DCC-01", "DM-DCC-B DeviceCommunicationControl - base requirements", [(DCC, "Base Requirements")],
                "Verify DCC DISABLE / DISABLE_INITIATION with an indefinite duration and ENABLE.",
                ["DCC DISABLE -> Simple-ACK; ReadProperty is not answered "
                 "(Protocol_Revision >= 20: DISABLE is deprecated -> Error services/service-request-denied).",
                 "DCC DISABLE_INITIATION -> Simple-ACK; ReadProperty and Who-Is are still answered.",
                 "DCC ENABLE -> Simple-ACK; ReadProperty answered again."], t_dcc_base, 30),
        TestDef("TC-DCC-02", "DM-DCC-B request with no password",
                [(DCC, "Supports receiving a DeviceCommunicationControl service request with no password")],
                "Verify that DCC without the Password parameter is accepted.",
                ["DCC without password -> Simple-ACK.", "DCC ENABLE without password -> Simple-ACK."], t_dcc_password),
        TestDef("TC-DCC-03", "DM-DCC-B request with a finite duration",
                [(DCC, "Supports receiving a DeviceCommunicationControl service request with a finite duration")],
                "Verify that communication is re-enabled automatically when the duration expires.",
                ["DCC DISABLE with Time_Duration = 1 min -> Simple-ACK.", "ReadProperty not answered.",
                 "Wait until the duration expires (no DCC ENABLE).", "ReadProperty answered again."],
                t_dcc_duration, 90),
    ]
    return tests


ALL_TESTS = build_tests()


def tests_for_checklist(items: Sequence[ChecklistItem]) -> List[TestDef]:
    """TC-00 plus every test mapped to a supported checklist row."""
    keys = {i.key for i in items if i.supported}
    return [t for t in ALL_TESTS if not t.items or any(k in keys for k in t.items)]


def checklist_coverage(items: Sequence[ChecklistItem], results: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One row per checklist item with the combined verdict of its test cases."""
    rows = []
    for item in items:
        mapped = [r for r in results if [item.section, item.option] in [list(k) for k in r["items"]]]
        if not item.supported:
            verdict = NA
        elif not mapped:
            verdict = MANUAL if not any(item.key in t.items for t in ALL_TESTS) else "NOT RUN"
        else:
            vs = [r["verdict"] for r in mapped]
            expected = {t.test_id for t in ALL_TESTS if item.key in t.items}
            actual = {r["test_id"] for r in mapped}
            verdict = (FAIL if FAIL in vs else ERROR if ERROR in vs else
                       "NOT RUN" if expected - actual else PASS if all(v == PASS for v in vs) else INCOMPLETE)
        rows.append({"clause": item.clause, "section": item.section, "option": item.option,
                     "listing": item.listing, "listing_runs": item.listing_runs,
                     "support": item.support, "verdict": verdict,
                     "tests": [r["test_id"] for r in mapped]})
    return rows


def overall_verdict(results: Sequence[Dict[str, Any]], coverage: Sequence[Dict[str, Any]],
                    wire_note: str = "", missing_tests: Sequence[str] = (),
                    safety_warnings: Sequence[str] = ()) -> str:
    if safety_warnings or any(r["verdict"] in (FAIL, ERROR) for r in results):
        return FAIL
    executed = [r for r in results if r["verdict"] != SKIP]
    if (not executed or wire_note or
            any(r["verdict"] != PASS for r in executed) or
            any(r.get("wire_complete") is False for r in executed)):
        return INCOMPLETE
    return PASS


def safety_backup_review(out_dir: Path, iut: str) -> Tuple[List[str], List[Dict[str, str]]]:
    """Resolve old records only against later verification of the same original state."""
    out_dir = Path(out_dir)
    target = iut if ":" in iut else f"{iut}:47808"
    parent = out_dir.parent
    folders = [p for p in parent.iterdir() if p.is_dir()] if parent.is_dir() else []
    messages, entries, recovered = [], [], []
    for folder in folders:
        paths = list(folder.glob("safety_backup*.json")) + list((folder / "safety_backups").glob("safety_backup*.json"))
        for path in paths:
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if data.get("iut") != target:
                    continue
                stamps = re.findall(r"\d{8}_\d{6}", str(folder.name) + " " + path.stem)
                epoch = (time.mktime(time.strptime(stamps[-1], "%Y%m%d_%H%M%S"))
                         if stamps else path.stat().st_mtime)
                for index, record in enumerate(data.get("records", [])):
                    key = (tuple(record.get("object", [])), record.get("property"),
                           record.get("priority"), record.get("operation", ""))
                    entries.append((float(record.get("recorded_at", epoch)), str(path), index, key, record))
            except Exception as exc:
                messages.append(f"{path}: backup unreadable ({_exc_text(exc)})")
    entries.sort(key=lambda entry: entry[:3])
    for pos, (_, path, _, key, record) in enumerate(entries):
        status = record.get("status", "unverified")
        if status not in ("pending", "unverified") and not status.startswith("not restored"):
            continue
        target_desc = (f"{','.join(map(str, record['object']))} {record.get('property')}"
                       if record.get("object") else record.get("operation", "unknown operation"))
        priority = f" priority {record['priority']}" if record.get("priority") else ""
        warning = f"{path}: {target_desc}{priority} ({status})"
        verified = next((entry for entry in entries[pos + 1:]
                         if entry[3] == key and
                         (entry[4].get("status") == "restored" or
                          (record.get("operation") == "DCC" and
                           entry[4].get("status") == "enabled (original state unknown)"))
                         and "original" in record and "original" in entry[4]
                         and same(record["original"], entry[4]["original"])
                         and record.get("operation") != "negative write"), None)
        if verified:
            recovered.append({"record": warning, "status": "RECOVERED",
                              "verified_by": verified[1],
                              "test_id": verified[4].get("test_id", ""),
                              "verified_at": str(verified[4].get("verified_at", verified[0]))})
        else:
            messages.append(warning)
    return list(dict.fromkeys(messages)), recovered


def unresolved_safety_backups(out_dir: Path, iut: str) -> List[str]:
    return safety_backup_review(out_dir, iut)[0]


# --------------------------------------------------------------------------- #
# runner
# --------------------------------------------------------------------------- #


class FileLogHandler(logging.FileHandler):
    def __init__(self, path: Path) -> None:
        super().__init__(path, encoding="utf-8")
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))


class Runner:
    """Runs test cases, captures with Wireshark, writes the four documents."""

    def __init__(self, client: BACnetClient, iut: str, out_dir: Path, *, checklist: Sequence[ChecklistItem] = (),
                 iut_info: Optional[Dict[str, str]] = None, config: Optional[Dict[str, Any]] = None,
                 device_id: Optional[int] = None, interface: Optional[str] = None,
                 local_address: str = "", template: Optional[str] = None,
                 checklist_path: Optional[str] = None,
                 on_progress: Optional[Callable[[str, Any], None]] = None,
                 screenshot: Optional[Callable[[Path], Optional[Path]]] = None,
                 merge: bool = False, acknowledge_safety: bool = False,
                 record_aborted: bool = False, include_screenshots: bool = True) -> None:
        """merge=True keeps a recorded PASS, otherwise uses the latest completed attempt."""
        self.ctx = Context(client, iut, config or {}, checklist, device_id)
        self.merge = merge
        self.record_aborted = record_aborted
        self.acknowledge_safety = acknowledge_safety
        self.prior_safety_warnings: List[str] = []
        self.previous: Optional[Dict[str, Any]] = None
        if merge:
            prev_file = Path(out_dir) / "results.json"
            if not prev_file.is_file():
                raise FileNotFoundError(f"{prev_file} not found - not a report folder of an earlier run")
            self.previous = json.loads(prev_file.read_text(encoding="utf-8"))
        if iut_info and iut_info.get("BACnet Protocol Revision"):
            self.ctx.cfg.setdefault("claimed_revision", iut_info["BACnet Protocol Revision"])
        self.iut_info = iut_info or {}
        self.out = Path(out_dir)
        self.interface = interface
        self.local_address = local_address
        self.ctx.local_address = local_address
        self.template = template
        self.checklist_path = checklist_path
        self.on_progress = on_progress or (lambda kind, data: None)
        self.screenshot = screenshot
        self.include_screenshots = include_screenshots  # screenshots are always taken; this only affects 04
        self.results: List[TestResult] = []

    def stop(self) -> None:
        self.ctx.stop_requested = True

    async def run(self, tests: Sequence[TestDef]) -> Dict[str, Any]:
        out = self.out
        self.prior_safety_warnings = unresolved_safety_backups(out, self.ctx.iut)
        if self.prior_safety_warnings and not self.acknowledge_safety:
            raise RuntimeError("Unresolved safety backups; inspect and manually restore the device before continuing:\n"
                               + "\n".join(self.prior_safety_warnings))
        for sub in ("pcap", "logs", "screenshots", "safety_backups"):
            (out / sub).mkdir(parents=True, exist_ok=True)
        handler = FileLogHandler(out / "logs" / "tool_log.txt")
        logger.addHandler(handler)
        if logger.level == logging.NOTSET or logger.level > logging.INFO:
            logger.setLevel(logging.INFO)
        self.rerun_stamp = time.strftime("%Y%m%d_%H%M%S")
        self.suffix = f"_rerun_{self.rerun_stamp}" if self.merge else ""
        backup_dir = out / "safety_backups"
        if self.merge:
            base_suffix = self.suffix
            suffix_number = 2
            while ((out / f"safety_backup{self.suffix}.json").exists() or
                   (backup_dir / f"safety_backup{self.suffix}.json").exists() or
                   (out / "pcap" / f"session{self.suffix}.pcapng").exists()):
                self.suffix = f"{base_suffix}_{suffix_number}"
                suffix_number += 1
        self.ctx.safety_path = backup_dir / f"safety_backup{self.suffix}.json"
        backup_number = 2
        while self.ctx.safety_path.exists():
            self.ctx.safety_path = backup_dir / f"safety_backup{self.suffix}_{backup_number}.json"
            backup_number += 1
        self.ctx._save_safety()
        session_name = f"session{self.suffix}" if self.merge else "session"
        session_pcap = out / "pcap" / f"{session_name}.pcapng"
        if self.merge:  # tool_log.txt is appended
            logger.info("##### Re-run %s, merged into %s", self.rerun_stamp, out)
        if self.prior_safety_warnings:
            logger.warning("Operator acknowledged previous unresolved safety records: %s",
                           "; ".join(self.prior_safety_warnings))
        capture = None
        wire_note = ""
        ctx = self.ctx
        ctx.session_start = time.time()
        try:
            local_port = re.search(r":(\d+)$", self.local_address or "")
            wire.set_bacnet_ports(ctx.iut_port, int(local_port[1]) if local_port else None)
            iface = self.interface  # None / "auto" = choose automatically, "" = no capture
            if iface is None or iface == "auto":
                found = await asyncio.to_thread(wire.interface_for_ip, ctx.iut_ip,
                                                self.local_address.split("/")[0] or None)
                iface = found["name"] if found else None
            if iface:
                capture = wire.Capture(iface, session_pcap)
                await asyncio.to_thread(capture.start)
                logger.info("Wireshark capture started on %s -> %s (filter: %s)", iface, session_pcap, capture.filter)
            else:
                wire_note = ("capture disabled" if self.interface == "" else
                             "no capture interface found") + " - wire checks skipped"
                logger.warning(wire_note)
        except Exception as exc:
            wire_note = f"capture not available: {exc}"
            logger.error(wire_note)
            capture = None
        self.interface_used = iface if capture else ""

        ctx.hook_requests()
        try:
            if not any(t.test_id == "TC-00" for t in tests):
                tests = [ALL_TESTS[0]] + list(tests)
            self.planned_tests = [t.test_id for t in tests]
            for n, test in enumerate(tests, 1):
                if ctx.stop_requested:
                    break
                self.on_progress("start", (n, len(tests), test))
                result = await self._run_one(test, capture is not None, session_pcap)
                self.results.append(result)
                self.on_progress("done", (n, len(tests), result))
                await self._screenshot(result)
                if ctx.safety_warnings:
                    logger.error("Stopping: restoration could not be verified: %s", "; ".join(ctx.safety_warnings))
                    break
        finally:
            ctx.unhook_requests()
            if capture:
                self._report_step(1, "Stopping the Wireshark capture...")
                await asyncio.to_thread(capture.stop)
            logger.removeHandler(handler)
            handler.close()

        if capture:
            self._report_step(2, "Decoding the capture...")
            await asyncio.to_thread(wire.text_dump, session_pcap, out / "pcap" / f"{session_name}_decoded.txt")
        self._report_step(3, "Collecting the results...")
        summary = self._summary(wire_note)
        if self.merge:
            summary = self._merge(summary, session_pcap if capture else None)
        if self.checklist_path:
            summary["checklist_file"] = str(Path(self.checklist_path).resolve())
        summary["include_screenshots"] = self.include_screenshots
        (out / "results.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
        self._report_step(4, "Generating the Word reports...")
        try:
            from . import docs_report
            summary["documents"] = await asyncio.to_thread(docs_report.write_all, summary, out, self.template)
        except Exception as exc:
            logger.exception("Document generation failed")
            summary["documents_error"] = str(exc)
        self._report_step(REPORT_STEPS, "Done")
        return summary

    def _report_step(self, n: int, label: str) -> None:
        try:
            self.on_progress("report", (n, REPORT_STEPS, label))
        except Exception as exc:
            logger.debug("Report progress callback failed: %s", exc)

    async def _run_one(self, test: TestDef, wired: bool, session_pcap: Path) -> TestResult:
        ctx = self.ctx
        ctx.capture_path = session_pcap if wired else None
        ctx.capture_local = None
        ctx.capture_broadcasts = []
        if wired and self.local_address:
            local = Address(self.local_address)
            if getattr(local, "addrTuple", ("0.0.0.0",))[0] != "0.0.0.0":
                ctx.capture_local = local.addrTuple
                ctx.capture_broadcasts = ["255.255.255.255"]
                if "/" in self.local_address:
                    interface = ipaddress.IPv4Interface(self.local_address.split(":")[0])
                    if interface.network.prefixlen < 31:
                        ctx.capture_broadcasts.append(str(interface.network.broadcast_address))
        result = TestResult(test.test_id, test.title, test.items, test.purpose, test.procedure)
        result.wire_complete = wired
        warnings_before = len(ctx.safety_warnings)
        ctx.result = result
        ctx.limitations = []
        ctx._pending = []
        logger.info("=== %s %s", test.test_id, test.title)
        result.start = time.time()
        try:
            independent = {"TC-BAS-01", "TC-SEG-01", "TC-DDB-01", "TC-DOB-01", "TC-DEV-02",
                           "TC-RP-01", "TC-DL-01", "TC-DL-02", "TC-DL-04"}
            if (test.test_id != "TC-00" and not ctx.scan_completed and
                    (ctx.inv.device is None or test.test_id not in independent)):
                raise SkipTest("TC-00 did not complete the property scan; required inventory unavailable")
            await test.func(ctx)
        except SkipTest as exc:
            result.verdict, result.reason = SKIP, str(exc)
        except asyncio.CancelledError:
            result.verdict, result.reason = SKIP, "stopped by user"
        except Exception as exc:
            result.verdict = ERROR if not isinstance(exc, RuntimeError) else FAIL
            result.reason = _exc_text(exc)
            logger.debug(traceback.format_exc())
        await asyncio.sleep(CAPTURE_SETTLE)  # let the last answers reach the capture file
        result.end = time.time()

        if wired:
            offset = 0.0
            try:
                offset = await self._evaluate_wire(result, session_pcap)
            except Exception as exc:
                result.wire_complete = False
                logger.error("Wire analysis failed: %s", exc)
                for st, idx, _ in ctx._pending:
                    st.wire[idx].verdict, st.wire[idx].detail = ERROR, f"analysis failed: {exc}"
            try:
                first = min([result.start] + [s.start for s in result.steps if s.start])
                pcap = self.out / "pcap" / f"{result.test_id}{self.suffix}.pcapng"
                if await asyncio.to_thread(wire.export_window, session_pcap, pcap,
                                           first + offset - 0.05, result.end + offset + 0.05):
                    result.pcap = str(pcap.relative_to(self.out))
                else:
                    result.wire_complete = False
            except Exception as exc:
                result.wire_complete = False
                logger.error("Capture export failed: %s", exc)
        else:
            for st, idx, _ in ctx._pending:
                st.wire[idx].verdict, st.wire[idx].detail = SKIP, "no capture"
        for st in result.steps:
            st.notes = [n for n in st.notes if n]

        if not result.verdict:
            finals = [s.final for s in result.steps]
            missing_wire = any(w.verdict == SKIP for s in result.steps for w in s.wire)
            result.verdict = (FAIL if FAIL in finals else ERROR if ERROR in finals else
                              INCOMPLETE if SKIP in finals or missing_wire else PASS if finals else SKIP)
            if result.verdict == FAIL:
                first = next(s for s in result.steps if s.final == FAIL)
                bad_wire = [w for w in first.wire if w.verdict == FAIL]
                result.reason = f"{first.description}: " + (first.actual if first.verdict == FAIL else
                                                            f"wire - {bad_wire[0].detail}" if bad_wire else first.actual)
        elif result.steps and result.verdict in (FAIL, ERROR) and not result.reason:
            result.reason = result.steps[-1].actual
        if len(ctx.safety_warnings) > warnings_before:
            result.verdict = ERROR
            result.reason = "Restoration not verified: " + "; ".join(ctx.safety_warnings[warnings_before:])
        elif result.verdict == PASS and not result.wire_complete:
            result.verdict = INCOMPLETE
            result.reason = "Packet evidence unavailable or could not be saved"
        if result.verdict == INCOMPLETE and not result.reason:
            reasons = []
            for step in result.steps:
                if step.verdict == SKIP:
                    reasons.append(f"{step.description}: {step.actual or 'step skipped'}")
                for check in step.wire:
                    if check.verdict == SKIP:
                        reasons.append(f"{step.description}: {check.description}: {check.detail or 'not verified'}")
            if not result.wire_complete:
                reasons.append("Packet evidence unavailable or could not be saved")
            result.reason = "; ".join(dict.fromkeys(reasons)) or "Incomplete test; reason not recorded"
        if ctx.limitations:
            text = "Not fully tested: " + "; ".join(dict.fromkeys(ctx.limitations))
            result.reason = text if result.verdict == PASS else "; ".join(r for r in (result.reason, text) if r)
        if test.test_id == "TC-00":
            ctx.scan_wire_verified = bool(result.wire_complete and ctx.inv.wire_tags)
        logger.info("=== %s %s: %s %s", test.test_id, test.title, result.verdict, result.reason)
        return result

    async def _screenshot(self, result: TestResult) -> None:
        """Called after the UI got the result, so the picture shows it."""
        if self.screenshot:
            shot = await asyncio.to_thread(self.screenshot, self.out / "screenshots" / f"{result.test_id}{self.suffix}.png")
            result.screenshot = str(shot.relative_to(self.out)) if shot else ""

    async def _evaluate_wire(self, result: TestResult, session_pcap: Path) -> float:
        for attempt in range(4):
            offset = await self._evaluate_wire_snapshot(result, session_pcap)
            # Npcap/dumpcap may publish the last response after the client receives it.
            if not any(st.verdict == PASS and st.wire[idx].verdict == FAIL
                       for st, idx, _ in self.ctx._pending):
                break
            if attempt < 3:
                await asyncio.sleep(0.4)
        return offset

    async def _evaluate_wire_snapshot(self, result: TestResult, session_pcap: Path) -> float:
        ctx = self.ctx
        first = min([result.start] + [s.start for s in result.steps if s.start])
        flt = f"bvlc && frame.time_epoch >= {first - 2:.6f} && frame.time_epoch <= {result.end + 2:.6f}"
        pkts = await asyncio.to_thread(wire.read_packets, session_pcap, flt)
        requests = {}
        for p in ctx.to_iut(pkts):
            if p.apdu_type == 0 and p.invoke_id is not None:
                requests.setdefault(p.invoke_id, []).append(p)

        def request_frame(invoke: int, sent: float) -> Optional[wire.Packet]:
            near = [p for p in requests.get(invoke, []) if abs(p.time - sent) < 2.0]
            return min(near, key=lambda p: abs(p.time - sent)) if near else None

        # capture clock - Python clock, from the requests we know we sent
        diffs = sorted(f.time - sent for st in result.steps for inv, sent in st.invokes
                       if (f := request_frame(inv, sent)) is not None)
        offset = diffs[len(diffs) // 2] if diffs else 0.0

        def step_packets(st: Step) -> List[wire.Packet]:
            timed = wire.window(pkts, st.start + offset, st.end + offset, STEP_MARGIN + 0.002, 0.002)
            next_start = min((s.start for s in result.steps
                              if s.start >= st.end and s.start > st.start), default=None)
            if next_start is not None:
                timed = [p for p in timed if p.time < next_start + offset]
            if st.all_frames:
                return timed
            chosen = {p.number: p for p in timed if p.apdu_type in (None, 1)}  # unconfirmed / BVLL
            for invoke, sent in st.invokes:
                req = request_frame(invoke, sent)
                if req is None:
                    continue
                chosen[req.number] = req
                answers = [p for p in ctx.from_iut(pkts) if p.invoke_id == invoke and p.apdu_type in (2, 3, 4, 5, 6, 7)
                           and req.time <= p.time <= req.time + ctx.cfg["timeout"] + 1]
                for p in answers[:1]:  # first answer frame of the transaction
                    chosen[p.number] = p
            return sorted(chosen.values(), key=lambda p: p.number)

        for st in result.steps:
            st.frames = [p.row() for p in step_packets(st)][:200]
        for st, idx, fn in ctx._pending:
            ok, detail = fn(step_packets(st))
            st.wire[idx].verdict = SKIP if ok is None else PASS if ok else FAIL
            st.wire[idx].detail = detail
        return offset

    def _merge(self, new: Dict[str, Any], session_pcap: Optional[Path], aborted: bool = False) -> Dict[str, Any]:
        """Prefer a recorded PASS while retaining every attempt for traceability."""
        prev = dict(self.previous or {})
        prev.pop("retry_warning", None)
        rerun_date = new["date"]
        # Preserve earlier results in the history while merging this attempt.
        fresh = {r["test_id"]: dict(r, rerun=rerun_date, tool=new.get("tool", "Unknown"))
                 for r in new["results"]}
        previous_results = [dict(r) for r in prev.get("results", []) if r["test_id"] in fresh]
        merged = {r["test_id"]: dict(r, tool=r.get("tool") or
                                     (prev.get("tool") if not r.get("rerun") else None) or "Unknown",
                                     wire_complete=r.get("wire_complete", False))
                  for r in prev.get("results", [])}
        if not aborted:
            merged.update(fresh)
        candidates = previous_results + list(fresh.values()) if not aborted else previous_results
        for attempt in prev.get("reruns", []):
            candidates.extend(attempt.get("previous_results", []))
            if not attempt.get("aborted"):
                candidates.extend(attempt.get("attempt_results", []))
        for candidate in candidates:
            test_id = candidate["test_id"]
            if candidate["verdict"] == PASS and merged.get(test_id, {}).get("verdict") != PASS:
                merged[test_id] = dict(candidate, wire_complete=candidate.get("wire_complete", False),
                                       tool=candidate.get("tool") or prev.get("tool", "Unknown"))
        for test_id, selected in merged.items():
            if selected["verdict"] == PASS:
                selected["result_basis"] = "PASS in a recorded attempt"
                if test_id in fresh:
                    selected["latest_verdict"] = fresh[test_id]["verdict"]
        order = {t.test_id: n for n, t in enumerate(ALL_TESTS)}
        results = sorted(merged.values(), key=lambda r: order.get(r["test_id"], len(order)))

        if self.ctx.checklist:
            coverage = checklist_coverage(self.ctx.checklist, results)
        else:  # checklist not loaded for the re-run: rebuild the items from the earlier coverage
            items = [ChecklistItem(c["clause"], c["section"], c["option"], c["listing"], c["support"],
                                   c.get("listing_runs", []))
                     for c in prev.get("coverage", [])]
            coverage = checklist_coverage(items, results) if items else []
        counts: Dict[str, int] = {}
        for r in results:
            counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
        reruns = list(prev.get("reruns", []))
        reruns.append({"date": rerun_date, "tests": [r["test_id"] for r in new["results"]],
                       "verdicts": {r["test_id"]: r["verdict"] for r in new["results"]},
                       "pcap": str(session_pcap.relative_to(self.out)) if session_pcap else "",
                       "tester": new.get("tester", ""), "wire_note": new.get("wire_note", ""),
                       "safety_backup": new.get("safety_backup", ""),
                       "aborted": aborted, "previous_results": previous_results,
                       "attempt_results": new["results"],
                       "previous_safety_warnings": prev.get("safety_warnings", []),
                       "safety_warnings": new.get("safety_warnings", []),
                       "tool": new.get("tool", "Unknown")})
        planned = list(dict.fromkeys(prev.get("planned_tests", []) + new.get("planned_tests", [])))
        missing = [test_id for test_id in planned if test_id not in {r["test_id"] for r in results}]
        warnings = list(dict.fromkeys(new.get("safety_warnings", [])))
        prior_warnings = list(dict.fromkeys(new.get("prior_safety_warnings",
                                                   prev.get("prior_safety_warnings", []))))
        if "resolved_safety_records" not in new:
            warnings = list(dict.fromkeys(prev.get("safety_warnings", []) + warnings))
        wire_note = new.get("wire_note", "")
        if results and all(r.get("wire_complete") is True for r in results if r["verdict"] != SKIP):
            wire_note = ""
        prev.update({
            "date": rerun_date,
            "start": min(prev.get("start", new["start"]), new["start"]),
            "end": max(prev.get("end", new["end"]), new["end"]),
            "overall": FAIL if aborted else overall_verdict(results, coverage, wire_note, missing, warnings),
            "counts": counts, "results": results, "coverage": coverage, "reruns": reruns,
            "planned_tests": planned, "missing_tests": missing, "safety_warnings": warnings,
            "prior_safety_warnings": prior_warnings,
            "resolved_safety_records": new.get("resolved_safety_records", prev.get("resolved_safety_records", [])),
            "wire_note": wire_note,
        })
        prev.setdefault("tool", "Unknown")
        for key in ("environment", "iut", "config", "tester", "capture_filter"):
            prev.setdefault(key, new.get(key))
        prev.pop("documents", None)
        prev.pop("documents_error", None)
        prev.pop("pdf_documents", None)
        prev.pop("pdf_error", None)
        return prev

    def _summary(self, wire_note: str) -> Dict[str, Any]:
        ctx = self.ctx
        inv = ctx.inv
        tool = f"{TOOL_NAME} {TOOL_VERSION}"
        results = [dict(r.to_dict(), tool=tool) for r in self.results]
        try:
            ws_version = wire.tshark_version()
        except Exception:
            ws_version = "not available"
        try:
            import bacpypes3
            bacpypes_version = getattr(bacpypes3, "__version__", "")
        except Exception:
            bacpypes_version = ""
        dev = inv.device
        device_props = {}
        if dev:
            for prop in ("objectName", "vendorName", "vendorIdentifier", "modelName", "firmwareRevision",
                         "applicationSoftwareVersion", "protocolVersion", "protocolRevision",
                         "maxApduLengthAccepted", "segmentationSupported", "location", "description"):
                if (dev, prop) in inv.values:
                    device_props[prop] = show(inv.values[(dev, prop)])
        counts: Dict[str, int] = {}
        for r in results:
            counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
        coverage = checklist_coverage(ctx.checklist, results) if ctx.checklist else []
        planned = getattr(self, "planned_tests", [r["test_id"] for r in results])
        missing = [test_id for test_id in planned if test_id not in {r["test_id"] for r in results}]
        overall = overall_verdict(results, coverage, wire_note, missing, ctx.safety_warnings)
        prior_warnings = getattr(self, "prior_safety_warnings", [])
        recovered = []
        if getattr(self, "out", None) is not None:
            outstanding, recovered = safety_backup_review(self.out, ctx.iut)
            current_prefix = f"{ctx.safety_path}:"
            prior_warnings = [warning for warning in outstanding if not warning.startswith(current_prefix)]
        return {
            "tool": tool,
            "date": time.strftime("%Y-%m-%d %H:%M:%S"),
            "start": min((r["start"] for r in results), default=0),
            "end": max((r["end"] for r in results), default=0),
            "overall": overall,
            "counts": counts,
            "tester": ctx.cfg.get("tester", ""),
            "environment": {
                "Host": platform.node(), "Operating system": platform.platform(),
                "Python": platform.python_version(), "bacpypes3": bacpypes_version,
                "Wireshark": ws_version, "Capture interface": self.interface_used or wire_note,
                "Local BACnet address": self.local_address,
            },
            "iut": {"address": ctx.iut, "device_id": ctx.device_id, "i_am": inv.i_am,
                    "properties": device_props, "checklist_info": self.iut_info,
                    "objects": [[oid_text(o), inv.names.get(o, "")] for o in inv.objects]},
            "config": {k: v for k, v in ctx.cfg.items()},
            "wire_note": wire_note,
            "capture_filter": wire.capture_filter(),
            "planned_tests": planned, "missing_tests": missing,
            "safety_warnings": list(ctx.safety_warnings),
            "prior_safety_warnings": prior_warnings,
            "resolved_safety_records": recovered,
            "safety_backup": str(ctx.safety_path.relative_to(self.out)) if ctx.safety_path else "",
            "results": results,
            "coverage": coverage,
        }


__all__ = ["ALL_TESTS", "Runner", "tests_for_checklist", "checklist_coverage", "DEFAULT_CONFIG"]
