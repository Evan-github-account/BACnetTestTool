"""Wireshark integration: live capture with dumpcap, decoding with tshark.

* ``find_wireshark()``         locate dumpcap.exe / tshark.exe
* ``list_interfaces()``        capture interfaces with their IP addresses
* ``interface_for_ip(ip)``     the interface that reaches an IUT address
* ``Capture``                  session-wide capture into one .pcapng
* ``read_packets(pcap)``       BACnet packets decoded by tshark -> [Packet]
* ``export_window(...)``       cut the frames of one test case into its own .pcapng

dumpcap writes every packet to disk immediately, so the capture file can be
decoded while the capture is still running (verified with dumpcap 4.6).
"""

import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

# BACnet APDU types (Clause 20.1)
APDU_TYPES = {
    0: "Confirmed-REQ", 1: "Unconfirmed-REQ", 2: "Simple-ACK", 3: "Complex-ACK",
    4: "Segment-ACK", 5: "Error", 6: "Reject", 7: "Abort",
}
CONFIRMED_SERVICES = {12: "readProperty", 14: "readPropertyMultiple", 15: "writeProperty",
                      17: "deviceCommunicationControl", 20: "reinitializeDevice"}
UNCONFIRMED_SERVICES = {0: "i-Am", 1: "i-Have", 7: "who-Has", 8: "who-Is"}
APP_TAGS = {
    0: "NULL", 1: "BOOLEAN", 2: "Unsigned", 3: "INTEGER", 4: "REAL", 5: "Double",
    6: "Octet String", 7: "Character String", 8: "Bit String", 9: "Enumerated",
    10: "Date", 11: "Time", 12: "BACnetObjectIdentifier",
}
BVLC_FUNCTIONS = {
    0x00: "BVLC-Result", 0x05: "Register-Foreign-Device", 0x09: "Distribute-Broadcast-To-Network",
    0x0A: "Original-Unicast-NPDU", 0x0B: "Original-Broadcast-NPDU", 0x04: "Forwarded-NPDU",
}
ABORT_REASONS = {0: "other", 1: "buffer-overflow", 2: "invalid-apdu-in-this-state",
                 3: "preempted-by-higher-priority-task", 4: "segmentation-not-supported",
                 5: "security-error", 6: "insufficient-security", 7: "window-size-out-of-range",
                 8: "application-exceeded-reply-time", 9: "out-of-resources", 10: "tsm-timeout",
                 11: "apdu-too-long"}
# error class / code numbers (Clause 21)
ERROR_CLASS = {0: "device", 1: "object", 2: "property", 3: "resources", 4: "security",
               5: "services", 7: "communication"}
ERROR_CODE = {9: "invalid-data-type", 31: "unknown-object", 32: "unknown-property",
              37: "value-out-of-range", 40: "write-access-denied", 42: "invalid-array-index",
              50: "property-is-not-an-array", 0: "other", 25: "operational-problem",
              26: "password-failure", 29: "service-request-denied"}

FIELDS = [
    "frame.number", "frame.time_epoch", "ip.src", "ip.dst", "udp.srcport", "udp.dstport",
    "bvlc.function", "bacapp.type", "bacapp.invoke_id", "bacapp.confirmed_service",
    "bacapp.unconfirmed_service", "bacapp.objectType", "bacapp.instance_number",
    "bacapp.property_identifier", "bacapp.error_class", "bacapp.error_code",
    "bacapp.reject_reason", "bacapp.abort_reason", "bacapp.application_tag_number",
    "bacapp.context_tag_number", "_ws.col.Info",
    # segmentation (Clause 20.1.2 - 20.1.6)
    "bacapp.segmented_request", "bacapp.more_segments", "bacapp.SA", "bacapp.sequence_number",
    "bacapp.window_size", "bacapp.max_adpu_size", "bacapp.response_segments", "bacapp.SRV",
    "bacapp.NAK", "udp.length", "bacnet.dnet", "bacnet.snet",
]
# encoded max-APDU (Clause 20.1.2.5) and max-segments (Clause 20.1.2.4) fields
MAX_APDU_CODES = {0: 50, 1: 128, 2: 206, 3: 480, 4: 1024, 5: 1476}
MAX_SEGMENT_CODES = {0: None, 1: 2, 2: 4, 3: 8, 4: 16, 5: 32, 6: 64, 7: None}


class WiresharkError(RuntimeError):
    pass


@dataclass
class Packet:
    number: int
    time: float
    src: str
    dst: str
    sport: int
    dport: int
    bvlc_function: Optional[int]
    apdu_type: Optional[int]
    invoke_id: Optional[int]
    service: Optional[int]          # confirmed or unconfirmed service choice
    object_type: Optional[int]
    instance: Optional[int]
    property_id: Optional[int]
    error_class: Optional[int]
    error_code: Optional[int]
    reject_reason: Optional[int]
    abort_reason: Optional[int]
    app_tags: List[int] = field(default_factory=list)
    context_tags: List[int] = field(default_factory=list)
    info: str = ""
    segmented: bool = False         # SEG bit of a Confirmed-REQ / Complex-ACK
    more_follows: bool = False      # MOR bit
    seg_accepted: bool = False      # SA bit of a Confirmed-REQ
    sequence: Optional[int] = None  # sequence number (segments, Segment-ACK)
    window: Optional[int] = None    # proposed / actual window size
    max_apdu_code: Optional[int] = None
    max_segments_code: Optional[int] = None
    server: bool = False            # SRV bit of Segment-ACK / Abort
    nak: bool = False               # NAK bit of Segment-ACK
    apdu_length: Optional[int] = None  # bytes of APDU (BACnet/IP, local network only)

    @property
    def type_name(self) -> str:
        return APDU_TYPES.get(self.apdu_type, "BVLL/NPDU") if self.apdu_type is not None else "BVLL/NPDU"

    @property
    def error_text(self) -> str:
        if self.apdu_type == 5:
            return f"{ERROR_CLASS.get(self.error_class, self.error_class)}/{ERROR_CODE.get(self.error_code, self.error_code)}"
        return ""

    def row(self) -> Tuple[str, str, str, str, str]:
        """(frame, time, source, destination, info) for report tables."""
        stamp = time.strftime("%H:%M:%S", time.localtime(self.time)) + f".{int(self.time * 1000) % 1000:03d}"
        return (str(self.number), stamp, f"{self.src}:{self.sport}", f"{self.dst}:{self.dport}", self.info)


# --------------------------------------------------------------------------- #
# Wireshark programs
# --------------------------------------------------------------------------- #


def find_wireshark() -> Tuple[str, str]:
    """Return (dumpcap, tshark) paths or raise WiresharkError."""
    folders = [os.environ.get("WIRESHARK_DIR", ""), r"C:\Program Files\Wireshark",
               r"C:\Program Files (x86)\Wireshark"]
    found = {}
    for exe in ("dumpcap", "tshark"):
        path = shutil.which(exe)
        for folder in folders:
            if not path and folder and Path(folder, exe + ".exe").is_file():
                path = str(Path(folder, exe + ".exe"))
        if not path:
            raise WiresharkError(f"{exe} not found - install Wireshark (with Npcap) or set WIRESHARK_DIR")
        found[exe] = path
    return found["dumpcap"], found["tshark"]


def find_wireshark_gui() -> str:
    """Locate the Wireshark graphical application."""
    path = shutil.which("wireshark")
    for folder in (os.environ.get("WIRESHARK_DIR", ""), r"C:\Program Files\Wireshark",
                   r"C:\Program Files (x86)\Wireshark"):
        if not path and folder and Path(folder, "Wireshark.exe").is_file():
            path = str(Path(folder, "Wireshark.exe"))
    if not path:
        raise WiresharkError("Wireshark not found - install Wireshark or set WIRESHARK_DIR")
    return path


def _run(args: Sequence[str], timeout: float = 120) -> str:
    proc = subprocess.run(list(args), capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
    if proc.returncode != 0:
        raise WiresharkError(proc.stderr.decode("utf-8", "replace").strip() or f"{args[0]} failed")
    return proc.stdout.decode("utf-8", "replace")


# Wireshark decodes BVLC only on UDP 47808; other BACnet/IP ports need "Decode As".
BACNET_PORT = 47808
CAPTURE_PORT_RANGE = (47808, 47823)
_extra_ports: List[int] = []


def set_bacnet_ports(*ports: Optional[int]) -> None:
    """Ports used by the IUT / tool besides 47808, captured and decoded as BACnet/IP."""
    global _extra_ports
    _extra_ports = sorted({int(p) for p in ports if p and 0 < int(p) < 65536 and int(p) != BACNET_PORT})


def decode_args() -> List[str]:
    """tshark / Wireshark arguments decoding the extra ports as BVLC."""
    args: List[str] = []
    for port in _extra_ports:
        args += ["-d", f"udp.port=={port},bvlc"]
    return args


def capture_filter() -> str:
    low, high = CAPTURE_PORT_RANGE
    outside = [p for p in _extra_ports if not low <= p <= high]
    return " or ".join([f"udp portrange {low}-{high}"] + [f"udp port {p}" for p in outside])


def tshark_version() -> str:
    _, tshark = find_wireshark()
    return _run([tshark, "-v"]).splitlines()[0]


def list_interfaces() -> List[Dict[str, object]]:
    """[{'name': '\\Device\\NPF_{..}', 'friendly': 'Ethernet 3', 'addrs': [...]}, ...]"""
    dumpcap, _ = find_wireshark()
    output = _run([dumpcap, "-D", "-M"])
    result = []
    if output.lstrip().startswith("["):
        try:
            for entry in json.loads(output):
                for name, info in entry.items():
                    result.append({"name": name, "friendly": info.get("friendly_name") or name,
                                   "addrs": info.get("addrs", []), "loopback": info.get("loopback", False)})
        except (ValueError, AttributeError, TypeError) as exc:
            raise WiresharkError(f"Unrecognized dumpcap interface list: {exc}") from exc
    else:
        for line in output.splitlines():
            if not line.strip():
                continue
            fields = line.split("\t")
            match = re.fullmatch(r"\d+\.\s+(.+)", fields[0])
            if len(fields) < 6 or not match:
                raise WiresharkError(f"Unrecognized dumpcap interface list: {line}")
            name = match.group(1)
            result.append({"name": name, "friendly": fields[2] or fields[1] or name,
                           "addrs": [addr for addr in fields[4].split(",") if addr],
                           "loopback": fields[5].lower() == "loopback"})
    return result


def interface_for_ip(target_ip: str, local_ip: Optional[str] = None) -> Optional[Dict[str, object]]:
    """Choose the interface that carries traffic to ``target_ip``.

    Prefers the interface owning ``local_ip``; otherwise the one whose address
    shares the /24 with the target. A loopback target selects the loopback
    adapter.
    """
    interfaces = list_interfaces()
    target = ipaddress.ip_address(target_ip)
    if target.is_loopback:
        return next((i for i in interfaces if i["loopback"] or "Loopback" in str(i["name"])), None)
    if local_ip:
        for iface in interfaces:
            if local_ip in iface["addrs"]:
                return iface
    for iface in interfaces:
        for addr in iface["addrs"]:
            try:
                if ipaddress.ip_address(addr) in ipaddress.ip_network(f"{target_ip}/24", strict=False):
                    return iface
            except ValueError:
                continue
    return None


# --------------------------------------------------------------------------- #
# capture
# --------------------------------------------------------------------------- #


class Capture:
    """Session-wide dumpcap capture of BACnet/IP traffic."""

    def __init__(self, interface: str, pcap_file: Path, ports: Optional[str] = None) -> None:
        self.interface = interface
        self.file = Path(pcap_file)
        self.filter = f"udp portrange {ports}" if ports else capture_filter()
        self._proc: Optional[subprocess.Popen] = None

    def start(self, timeout: float = 10) -> None:
        dumpcap, _ = find_wireshark()
        self.file.parent.mkdir(parents=True, exist_ok=True)
        if self.file.exists():
            self.file.unlink()
        self._proc = subprocess.Popen(
            [dumpcap, "-i", self.interface, "-f", self.filter, "-w", str(self.file), "-q"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, creationflags=CREATE_NO_WINDOW,
        )
        deadline = time.time() + timeout
        while time.time() < deadline:  # dumpcap writes the pcapng header once it is capturing
            if self._proc.poll() is not None:
                err = self._proc.stderr.read().decode("utf-8", "replace") if self._proc.stderr else ""
                raise WiresharkError(f"dumpcap stopped: {err.strip()}")
            if self.file.exists() and self.file.stat().st_size > 0:
                time.sleep(0.5)
                return
            time.sleep(0.1)
        self.stop()
        raise WiresharkError("dumpcap did not start capturing (Npcap installed? admin rights?)")

    @property
    def running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def stop(self) -> None:
        if self._proc is not None:
            if self._proc.poll() is None:
                time.sleep(0.3)  # let the last packets reach the file
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
            self._proc = None


# --------------------------------------------------------------------------- #
# decoding
# --------------------------------------------------------------------------- #


def _ints(text: str) -> List[int]:
    values = []
    for part in text.split(","):
        part = part.strip()
        if part:
            try:
                values.append(int(part, 0))
            except ValueError:
                pass
    return values


def _first(text: str) -> Optional[int]:
    values = _ints(text)
    return values[0] if values else None


def _flag(text: str) -> bool:
    first = text.split(",")[0].strip().lower()
    return first in ("1", "true")


def _apdu_length(udp_length: str, dnet: str, snet: str) -> Optional[int]:
    """UDP payload - 4 byte BVLC - 2 byte NPDU header; None when the NPDU is routed."""
    size = _first(udp_length)
    if size is None or dnet.strip() or snet.strip():
        return None
    return size - 8 - 4 - 2


def read_packets(pcap: Path, display_filter: str = "bvlc") -> List[Packet]:
    """Decode the BACnet/IP packets of a capture file."""
    _, tshark = find_wireshark()
    if not Path(pcap).is_file() or Path(pcap).stat().st_size == 0:
        return []
    args = [tshark, "-r", str(pcap), *decode_args(), "-Y", display_filter, "-T", "fields",
            "-E", "separator=\t", "-E", "occurrence=a", "-E", "aggregator=,"]
    for name in FIELDS:
        args += ["-e", name]
    packets = []
    for line in _run(args).splitlines():
        col = line.split("\t")
        if len(col) < len(FIELDS):
            col += [""] * (len(FIELDS) - len(col))
        unconfirmed = _first(col[10])
        packets.append(Packet(
            number=int(col[0]), time=float(col[1]), src=col[2].split(",")[0], dst=col[3].split(",")[0],
            sport=_first(col[4]) or 0, dport=_first(col[5]) or 0, bvlc_function=_first(col[6]),
            apdu_type=_first(col[7]), invoke_id=_first(col[8]),
            service=_first(col[9]) if unconfirmed is None else unconfirmed,
            object_type=_first(col[11]), instance=_first(col[12]), property_id=_first(col[13]),
            error_class=_first(col[14]), error_code=_first(col[15]),
            reject_reason=_first(col[16]), abort_reason=_first(col[17]),
            app_tags=_ints(col[18]), context_tags=_ints(col[19]), info=" ".join(col[20].split()),
            segmented=_flag(col[21]), more_follows=_flag(col[22]), seg_accepted=_flag(col[23]),
            sequence=_first(col[24]), window=_first(col[25]), max_apdu_code=_first(col[26]),
            max_segments_code=_first(col[27]), server=_flag(col[28]), nak=_flag(col[29]),
            apdu_length=_apdu_length(col[30], col[31], col[32]),
        ))
    return packets


@dataclass
class BindingFrame:
    number: int
    time: float
    src: str
    dst: str
    sport: int
    dport: int
    apdu: Any
    bvlc_function: Optional[int] = None


def _decode_binding_apdu(payload: bytes):
    from bacpypes3.apdu import APDU, APCISequence
    from bacpypes3.ipv4.bvll import LPCI, pdu_types
    from bacpypes3.npdu import NPDU
    from bacpypes3.pdu import Address, PDU

    pdu = PDU(payload)
    header = LPCI.decode(pdu)
    if header.bvlciFunction not in (0x0A, 0x0B):
        raise ValueError("binding fallback requires a direct BACnet/IP packet")
    link = pdu_types[header.bvlciFunction].decode(pdu)
    npdu = NPDU.decode(PDU(link.pduData))
    if npdu.npduNetMessage is not None or npdu.npduSADR:
        raise ValueError("not a directly connected application packet")
    if npdu.npduDADR and npdu.npduDADR.addrType != Address.globalBroadcastAddr:
        raise ValueError("binding fallback does not infer routed destinations")
    return APCISequence.decode(APDU.decode(npdu))


def read_binding_frames(pcap: Path, start: float, end: float) -> List[BindingFrame]:
    """Fully decode binding APDUs; frame summaries alone cannot recover a result."""
    _, tshark = find_wireshark()
    flt = (f"bvlc && frame.time_epoch >= {start - 0.05:.6f} && "
           f"frame.time_epoch <= {end + 0.003:.6f} && "
           "bacapp.unconfirmed_service in {0 1 7 8}")
    output = _run([tshark, "-n", "-r", str(pcap), *decode_args(), "-Y", flt, "-T", "json", "-x"])
    frames = []
    for entry in json.loads(output):
        layer = entry["_source"]["layers"]
        try:
            frame, ip, udp = layer["frame"], layer["ip"], layer["udp"]
            raw = bytes.fromhex(layer["frame_raw"][0])
            offset = int(layer["udp_raw"][1]) + 8
            length = int(udp["udp.length"]) - 8
            if length < 4 or offset + length > len(raw):
                continue
            apdu = _decode_binding_apdu(raw[offset:offset + length])
            frames.append(BindingFrame(
                int(frame["frame.number"]), float(frame["frame.time_epoch"]),
                ip["ip.src"], ip["ip.dst"], int(udp["udp.srcport"]), int(udp["udp.dstport"]), apdu,
                raw[offset + 1],
            ))
        except Exception:
            # A malformed or truncated response must never turn a FAIL into PASS.
            continue
    return frames


def window(packets: Sequence[Packet], start: float, end: float, margin: float = 0.05,
           before: Optional[float] = None) -> List[Packet]:
    """Packets between start - before and end + margin (before defaults to margin)."""
    before = margin if before is None else before
    return [p for p in packets if start - before <= p.time <= end + margin]


def export_window(pcap: Path, out: Path, start: float, end: float, margin: float = 0.05) -> Optional[Path]:
    """Write the frames between ``start`` and ``end`` (epoch seconds) to ``out``."""
    _, tshark = find_wireshark()
    flt = f"frame.time_epoch >= {start - margin:.6f} && frame.time_epoch <= {end + margin:.6f}"
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        _run([tshark, "-r", str(pcap), "-Y", flt, "-w", str(out)])
    except WiresharkError:
        return None
    return out if out.exists() else None


def text_dump(pcap: Path, out: Path) -> Optional[Path]:
    """Full protocol tree (tshark -V) of a capture, as readable evidence."""
    _, tshark = find_wireshark()
    try:
        out.write_text(_run([tshark, "-r", str(pcap), *decode_args(), "-O", "bvlc,bacnet,bacapp", "-V"],
                            timeout=300), encoding="utf-8")
    except WiresharkError:
        return None
    return out
