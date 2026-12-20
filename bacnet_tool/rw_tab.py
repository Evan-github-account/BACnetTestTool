"""Read / Write tab: object list on the left, property table of the selected
object on the right.

* Selecting an object reads its propertyList and all property values
  (ReadPropertyMultiple in chunks, ReadProperty for proprietary ones).
* "Refresh" re-reads every value.
* Double-click a value to edit it in place: Enter writes, Esc cancels.
  Enumerations / booleans get a drop-down with the valid names.
* Errors are reported in a message box.
* Values longer than their cell show in full in a tooltip when hovering the cell.
"""

import tkinter as tk
from tkinter import font as tkfont
from tkinter import messagebox, scrolledtext, ttk
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

import ipaddress
import re

from bacpypes3.basetypes import HostNPort, IPOctetString, IPv4OctetString, IPv6OctetString, MACAddress
from bacpypes3.constructeddata import Choice, Sequence
from bacpypes3.primitivedata import (Atomic, BitString, Boolean, CharacterString, Enumerated, ObjectIdentifier,
                                     OctetString)

from bacnet_tool.client import logger
from bacnet_tool.common import OBJECT_TYPES, PROPERTIES, parse_object_type, parse_value

if TYPE_CHECKING:
    from bacnet_tool.app import BACnetUI

WILDCARD_DEVICE = 4194303  # "the device I am talking to" (Clause 15.5.2)
ERROR_FG = "#c00000"
MAX_ERRORS_SHOWN = 10


_BACNET_ERROR = re.compile(r"\bError ([\w-]+)/([\w-]+)")


def error_text(error: Any, indent: str = "") -> str:
    """'Error property/unknown-property' -> 'Error Class: property' + newline + 'Error Code: unknown-property'."""
    return _BACNET_ERROR.sub(lambda m: f"Error Class: {m[1]}\n{indent}Error Code: {m[2]}", str(error))


def prop_label(name: str) -> str:
    """Display name of a property: proprietary ones (>= 512) as "Proprietary - 512"."""
    return f"Proprietary - {name}" if name.isdigit() and int(name) >= 512 else name


def type_name(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)) and not isinstance(value, str):
        return f"list[{len(value)}]"
    return type(value).__name__


def _ip_text(data: bytes) -> Optional[str]:
    """4 / 16 bytes -> IPv4 / IPv6; 6 / 18 bytes -> B/IP or B/IPv6 address with UDP port."""
    if len(data) in (4, 16):
        return str(ipaddress.ip_address(data))
    if len(data) == 6:
        return f"{ipaddress.ip_address(data[:4])}:{int.from_bytes(data[4:], 'big')}"
    if len(data) == 18:
        return f"[{ipaddress.ip_address(data[:16])}]:{int.from_bytes(data[16:], 'big')}"
    return None


def octet_text(value: Any, ethernet: bool = False) -> str:
    """OctetString -> IP / IP:port for the BACnet IP types, otherwise hex (writable as typed)."""
    data = bytes(value)
    if isinstance(value, MACAddress) and ethernet and len(data) == 6:
        return ":".join(f"{b:02x}" for b in data)
    if isinstance(value, (IPv4OctetString, IPv6OctetString, IPOctetString, MACAddress)):
        text = _ip_text(data)
        if text:
            return text
    return data.hex()


def parse_octets(text: str) -> bytes:
    """Inverse of octet_text: IPv4/IPv6 [with :port], MAC aa:bb:.. or hex."""
    t = text.strip()
    match = re.fullmatch(r"\[(.+)\]:(\d+)", t) or re.fullmatch(r"(\d+\.\d+\.\d+\.\d+):(\d+)", t)
    if match:
        return ipaddress.ip_address(match[1]).packed + int(match[2]).to_bytes(2, "big")
    try:
        return ipaddress.ip_address(t).packed
    except ValueError:
        pass
    return bytes.fromhex(t.replace(":", "").replace("-", "").replace(" ", ""))


TABLE_LIMIT = 1000  # characters per table cell; the hover tooltip / detail box show everything
ITEM_LIMIT = 200  # characters per list item / structure field inside a cell
TIP_MAX_LINES = 40


REMOVED_SERVICES = {13: "read-property-conditional (removed)", 24: "authenticate (removed)",
                    25: "request-key (removed)"}  # Services-Supported bits deleted from ASHRAE 135


def _bit_names(value: BitString) -> Dict[int, str]:
    names = {n: k for k, n in getattr(type(value), "_bitstring_names", {}).items()}
    if names and type(value).__name__ == "ServicesSupported":
        names = {**REMOVED_SERVICES, **names}
    return names


def bit_list(value: BitString) -> List[Tuple[int, str, bool]]:
    """(bit number, name, set) for a named bit string, e.g. protocolServicesSupported."""
    names = _bit_names(value)
    return [(i, names.get(i, f"bit-{i}"), bool(b)) for i, b in enumerate(value)]


def bitstring_edit_text(value: BitString) -> str:
    if not _bit_names(value):
        return "[" + ", ".join(str(int(b)) for b in value) + "]"
    return "; ".join(name for _i, name, on in bit_list(value) if on)


def parse_bits(current: BitString, text: str) -> List[int]:
    """Edited text -> bit list. Accepts [1, 0, ...], or names / bit numbers separated by ; or ,"""
    tokens = [t.strip() for t in re.split(r"[;,\[\]\n]+", text.strip()) if t.strip()]
    if tokens and all(t in ("0", "1") for t in tokens) and (len(tokens) > 1 or "[" in text):
        return [int(t) for t in tokens]
    names = {re.sub(r"\s*\(removed\)$", "", k): n for n, k in _bit_names(current).items()}
    bits = [0] * len(current)
    for token in tokens:
        if token.lower() in ("(none)", "none"):
            continue
        token = re.sub(r"\s*\(removed\)$", "", token)
        key = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", token).lower()
        number = int(key[4:]) if key.startswith("bit-") and key[4:].isdigit() else (
            int(key) if key.isdigit() else names.get(key))
        if number is None:
            raise ValueError(f"Unknown bit name: {token}")
        bits.extend([0] * (number + 1 - len(bits)))
        bits[number] = 1
    return bits


def short_text(value: Any, limit: int = TABLE_LIMIT, ethernet: bool = False) -> str:
    """One-line text for the table."""
    if value is None:
        return ""
    if isinstance(value, Boolean):
        return "true" if value else "false"
    if isinstance(value, OctetString):
        text = octet_text(value, ethernet)
    elif isinstance(value, BitString) and _bit_names(value):
        bits = bit_list(value)
        on = [name for _i, name, is_set in bits if is_set]
        text = ", ".join(on) or "(none)"
        if len(bits) > 8:  # long lists such as protocolServicesSupported: show how many are set
            text = f"{len(on)}/{len(bits)}: {text}"
    elif isinstance(value, HostNPort):
        host = getattr(value, "host", None)
        chosen = getattr(host, "_choice", None)
        if chosen == "ipAddress":
            data = bytes(host.ipAddress)
            host_text = _ip_text(data) or data.hex()
            host_text = f"[{host_text}]" if len(data) == 16 else host_text
        elif chosen == "name":
            host_text = str(host.name)
        else:
            host_text = "none"
        text = f"{host_text}:{value.port}"
    elif isinstance(value, Choice):  # e.g. PriorityValue: show the chosen element
        chosen = getattr(value, "_choice", None)
        if chosen is None or chosen == "null":
            return "null"
        return short_text(getattr(value, chosen), limit, ethernet)
    elif isinstance(value, Sequence):  # e.g. BDTEntry / FDTEntry: name=value pairs
        fields = [(k, getattr(value, k, None)) for k in getattr(value, "_elements", {})]
        text = "{" + ", ".join(f"{k}={short_text(v, ITEM_LIMIT, ethernet)}"
                               for k, v in fields if v is not None) + "}"
    elif isinstance(value, (list, tuple)) and not isinstance(value, str):
        parts, size = [], 0
        for v in value:  # stop early: long lists (object-list) are cut at the cell limit anyway
            parts.append(short_text(v, ITEM_LIMIT, ethernet))
            size += len(parts[-1]) + 2
            if size > limit:
                break
        text = "[" + ", ".join(parts) + "]"
    else:
        text = str(value)
    text = text.replace("\n", " ")
    return text if len(text) <= limit else text[: limit - 3] + "..."


def full_text(value: Any, ethernet: bool = False) -> str:
    """Multi-line text for the detail box."""
    if isinstance(value, BitString) and _bit_names(value):
        bits = bit_list(value)
        on = [f"  [{i:>2}] {name}" for i, name, is_set in bits if is_set]
        off = [f"  [{i:>2}] {name}" for i, name, is_set in bits if not is_set]
        return "\n".join([f"Set ({len(on)}/{len(bits)}):"] + (on or ["  (none)"]) +
                         [f"Not set ({len(off)}/{len(bits)}):"] + (off or ["  (none)"]))
    if isinstance(value, (list, tuple)) and not isinstance(value, str):
        return "\n".join(f"[{i}] {short_text(v, ITEM_LIMIT, ethernet)}"
                         for i, v in enumerate(list(value), start=1)) or "(empty list)"
    return short_text(value, 10_000, ethernet)


def enum_choices(value: Any) -> Optional[List[str]]:
    """Valid names for an enumerated / boolean value (None = free text)."""
    if isinstance(value, Boolean):
        return ["true", "false"]
    if isinstance(value, Enumerated):
        cls = type(value)
        mapping = getattr(cls, "_enum_map", None) or {}
        return [str(cls(v)) for v in sorted(set(mapping.values()))] or None
    return None


class RWTab:
    def __init__(self, ui: "BACnetUI", notebook: ttk.Notebook) -> None:
        self.ui = ui
        self.frame = ttk.Frame(notebook)
        notebook.add(self.frame, text="  Read / Write Property  ")

        # object list state
        self._object_ids: List[ObjectIdentifier] = []
        self._object_names: Dict[ObjectIdentifier, str] = {}
        self._shown_ids: List[ObjectIdentifier] = []
        self._rendering = False

        # property table state
        self.address: Optional[str] = None
        self.obj: Optional[ObjectIdentifier] = None
        self.prop_names: List[str] = []
        self.values: Dict[str, Tuple[Any, Optional[str]]] = {}
        self._extra: Dict[Tuple[str, str], List[str]] = {}  # (address, obj) -> user-added props
        self._token = 0
        self._editor: Optional[tk.Widget] = None

        split = ttk.PanedWindow(self.frame, orient=tk.HORIZONTAL)
        split.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        self._build_object_panel(split)
        self._build_property_panel(split)
        self.set_connected(False)

    # ------------------------------------------------------------------ #
    # layout
    # ------------------------------------------------------------------ #

    def _build_object_panel(self, split: ttk.PanedWindow) -> None:
        left = ttk.LabelFrame(split, text="Objects (target device)")
        split.add(left, weight=0)

        self.btn_objlist = ttk.Button(left, text="Read Object List", command=self.on_object_list)
        self.btn_objlist.pack(fill=tk.X, padx=4, pady=4)
        flt = ttk.Frame(left)
        flt.pack(fill=tk.X, padx=4)
        ttk.Label(flt, text="Filter").pack(side=tk.LEFT)
        self.obj_filter = tk.StringVar()
        self.obj_filter.trace_add("write", lambda *_: self._render_object_list())
        ttk.Entry(flt, textvariable=self.obj_filter).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=4)
        self.obj_count = ttk.Label(left, text="", foreground="gray")
        self.obj_count.pack(anchor="w", padx=4)

        lst = ttk.Frame(left)
        lst.pack(fill=tk.BOTH, expand=True)
        self.obj_tree = ttk.Treeview(lst, columns=("oid", "name"), show="headings", selectmode="browse")
        self.obj_tree.heading("oid", text="Object ID")
        self.obj_tree.heading("name", text="Name")
        self.obj_tree.column("oid", width=135, minwidth=100, stretch=False)
        self.obj_tree.column("name", width=190, minwidth=80, stretch=True)
        sb = ttk.Scrollbar(lst, orient=tk.VERTICAL, command=self.obj_tree.yview)
        self.obj_tree.configure(yscrollcommand=sb.set)
        sb.pack(side=tk.RIGHT, fill=tk.Y, pady=4)
        self.obj_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(4, 0), pady=4)
        self.obj_tree.bind("<<TreeviewSelect>>", self.on_object_pick)

        manual = ttk.LabelFrame(left, text="Open object manually")
        manual.pack(fill=tk.X, padx=4, pady=(0, 4))
        self.man_type = tk.StringVar(value="analogValue")
        ttk.Combobox(manual, textvariable=self.man_type, values=OBJECT_TYPES, width=17).pack(
            side=tk.LEFT, padx=4, pady=4
        )
        self.man_inst = tk.StringVar(value="0")
        ttk.Entry(manual, textvariable=self.man_inst, width=8).pack(side=tk.LEFT, padx=2)
        self.btn_open = ttk.Button(manual, text="Open", width=6, command=self.on_open_manual)
        self.btn_open.pack(side=tk.LEFT, padx=4)

    def _build_property_panel(self, split: ttk.PanedWindow) -> None:
        right = ttk.LabelFrame(split, text="Properties")
        split.add(right, weight=1)

        head = ttk.Frame(right)
        head.pack(fill=tk.X, padx=6, pady=(4, 0))
        self.title = ttk.Label(head, text="Select an object on the left", font=("Segoe UI", 11, "bold"))
        self.title.pack(side=tk.LEFT)

        bar = ttk.Frame(right)
        bar.pack(fill=tk.X, padx=4, pady=4)
        self.btn_refresh = ttk.Button(bar, text="⟳ Refresh", command=self.refresh)
        self.btn_refresh.pack(side=tk.LEFT, padx=2)
        ttk.Label(bar, text="Priority (presentValue)").pack(side=tk.LEFT, padx=(10, 2))
        self.priority = tk.StringVar()
        ttk.Combobox(bar, textvariable=self.priority, values=[""] + [str(i) for i in range(1, 17)], width=4).pack(
            side=tk.LEFT, padx=2
        )
        self.btn_relinquish = ttk.Button(bar, text="Relinquish", command=self.on_relinquish)
        self.btn_relinquish.pack(side=tk.LEFT, padx=2)
        self.btn_trend = ttk.Button(bar, text="Add to trend", command=self.on_add_trend)
        self.btn_trend.pack(side=tk.LEFT, padx=2)
        self.btn_other = ttk.Button(bar, text="Read", width=6, command=self.on_read_other)
        self.btn_other.pack(side=tk.RIGHT, padx=2)
        self.other_prop = tk.StringVar()
        other = ttk.Entry(bar, textvariable=self.other_prop, width=14)
        other.pack(side=tk.RIGHT, padx=2)
        other.bind("<Return>", lambda _e: self.on_read_other())
        ttk.Label(bar, text="Other property").pack(side=tk.RIGHT, padx=(10, 2))

        vsplit = ttk.PanedWindow(right, orient=tk.VERTICAL)
        vsplit.pack(fill=tk.BOTH, expand=True, padx=4)
        table = ttk.Frame(vsplit)
        vsplit.add(table, weight=3)
        self.tree = ttk.Treeview(table, columns=("prop", "value", "type"), show="headings", selectmode="browse")
        self.tree.heading("prop", text="Property")
        self.tree.heading("value", text="Value")
        self.tree.heading("type", text="Type")
        self.tree.column("prop", width=190, minwidth=120, stretch=False)
        self.tree.column("value", width=360, minwidth=120, stretch=True)
        self.tree.column("type", width=130, minwidth=80, stretch=False)
        self.tree.tag_configure("error", foreground=ERROR_FG)
        sb = ttk.Scrollbar(table, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.tree.bind("<<TreeviewSelect>>", self._show_detail)
        self.tree.bind("<Double-1>", self._begin_edit)
        self.tree.bind("<Return>", self._begin_edit)
        self._tip: Optional[tk.Toplevel] = None
        self._tip_cell: Optional[Tuple[str, str]] = None
        self._tip_job: Optional[str] = None
        self.tree.bind("<Motion>", self._tip_motion, add="+")
        self.tree.bind("<Leave>", lambda _e: self._tip_hide(), add="+")
        self.tree.bind("<ButtonPress>", lambda _e: self._tip_hide(), add="+")
        self.tree.bind("<MouseWheel>", lambda _e: self._tip_hide(), add="+")

        bottom = ttk.Frame(vsplit)
        vsplit.add(bottom, weight=1)
        ttk.Label(
            bottom,
            text="Double-click a value to edit it: Enter writes, Esc cancels. "
            "'null' relinquishes when a priority is set. Drag the divider above to resize.",
            foreground="gray",
            wraplength=640,
        ).pack(anchor="w", padx=6, pady=(4, 0))
        self.detail = scrolledtext.ScrolledText(bottom, height=4, font=("Consolas", 9), state=tk.DISABLED)
        self.detail.pack(fill=tk.BOTH, expand=True, pady=4)

    def set_connected(self, connected: bool) -> None:
        state = tk.NORMAL if connected else tk.DISABLED
        for btn in (self.btn_objlist, self.btn_open, self.btn_refresh, self.btn_relinquish, self.btn_trend, self.btn_other):
            btn.configure(state=state)
        if not connected:
            self._cancel_edit()

    # ------------------------------------------------------------------ #
    # helpers
    # ------------------------------------------------------------------ #

    @property
    def client(self):
        return self.ui.client

    def _error(self, title: str, text: str) -> None:
        logger.error("%s: %s", title, text.replace("\n", " "))
        messagebox.showerror(title, text, parent=self.ui.root)

    def _selected_prop(self) -> Optional[str]:
        sel = self.tree.selection()
        return sel[0] if sel else None

    # ------------------------------------------------------------------ #
    # object list
    # ------------------------------------------------------------------ #

    def on_object_list(self) -> None:
        target = self.ui._require_target()
        if not target:
            return
        id_text = self.ui.target_id.get().strip()
        if id_text and not id_text.isdigit():
            return self._error("Invalid input", "Target device ID must be an integer")
        client = self.client
        self.btn_objlist.configure(state=tk.DISABLED, text="Reading...")

        async def read():
            device_id = int(id_text) if id_text else None
            if device_id is None:
                device_id = await self._discover_device_id(client, target)
            return device_id, await client.read(target, ("device", device_id), "objectList")

        def names_chunk(got):  # BACnet thread
            self.ui.events.put(("call", self._add_object_names, got))

        def names_done(_):
            self.btn_objlist.configure(state=tk.NORMAL, text="Read Object List")
            self._render_object_list()

        def done(result):
            if isinstance(result, Exception):
                self.btn_objlist.configure(state=tk.NORMAL, text="Read Object List")
                return self._error("Read Object List failed", f"{target}\n\n{error_text(result)}")
            device_id, objects = result
            self.ui.target_id.set(str(device_id))
            self._object_ids = list(objects or [])
            self._object_names = {}
            self._render_object_list()
            logger.info("objectList of device %s: %d object(s)", device_id, len(self._object_ids))
            if not self._object_ids:
                self.btn_objlist.configure(state=tk.NORMAL, text="Read Object List")
                return
            self.btn_objlist.configure(text="Reading names...")
            self.ui.run_async(
                client.safe_read_object_names(target, self._object_ids, on_chunk=names_chunk), names_done
            )

        self.ui.run_async(self._capture(read()), done)

    @staticmethod
    async def _discover_device_id(client, target: str) -> int:
        """Device instance behind ``target``: wildcard read, else unicast Who-Is."""
        try:
            oid = await client.read(target, ("device", WILDCARD_DEVICE), "objectIdentifier")
            return oid[1]
        except Exception as exc:
            logger.info("Wildcard device read not supported (%s), trying Who-Is", exc)
        from bacpypes3.pdu import Address

        devices = await client.safe_who_is(address=target, timeout=2)
        want = Address(target)
        match = [d for d in devices if Address(d["address"]) == want] or (devices if len(devices) == 1 else [])
        if not match:
            raise RuntimeError(
                "Could not find the device ID (no I-Am reply).\nSend Who-Is and select the device in the Discovery tab."
            )
        return match[0]["device_id"]

    @staticmethod
    async def _capture(coro):
        """Return the exception instead of raising, so the UI can show it."""
        try:
            return await coro
        except Exception as exc:
            return exc

    def _add_object_names(self, got) -> None:
        self._object_names.update(got)
        self._render_object_list()

    def _render_object_list(self) -> None:
        sel = self.obj_tree.selection()
        selected = sel[0] if sel else None
        top = self.obj_tree.yview()[0]
        needle = self.obj_filter.get().strip().lower()
        self._shown_ids = []
        self._rendering = True  # programmatic re-selection is not a user click
        self.obj_tree.delete(*self.obj_tree.get_children())
        for oid in self._object_ids:
            name = self._object_names.get(oid, "")
            if needle and needle not in f"{oid} {name}".lower():
                continue
            self._shown_ids.append(oid)
            self.obj_tree.insert("", tk.END, iid=f"o{oid}", values=(str(oid), name))
        if selected and self.obj_tree.exists(selected):
            self.obj_tree.selection_set(selected)
        self.obj_tree.yview_moveto(top)
        self.ui.root.after(100, lambda: setattr(self, "_rendering", False))
        total, named = len(self._object_ids), len(self._object_names)
        text = f"{len(self._shown_ids)}/{total} objects" if needle else f"{total} objects"
        if total and named < total:
            text += f"  (names {named}/{total})"
        self.obj_count.configure(text=text)
        # keep the title name in sync once names arrive
        if self.obj is not None and self.obj in self._object_names:
            self._set_title()

    def on_object_pick(self, _event=None) -> None:
        sel = self.obj_tree.selection()
        if not sel or self._rendering or self.client is None:
            return
        target = self.ui._require_target()
        if target:
            self.open_object(target, self._shown_ids[self.obj_tree.index(sel[0])])

    def on_open_manual(self) -> None:
        target = self.ui._require_target()
        if not target:
            return
        try:
            oid = ObjectIdentifier((parse_object_type(self.man_type.get()), int(self.man_inst.get())))
        except (ValueError, TypeError) as exc:
            return self._error("Invalid input", f"Object type / instance is not valid:\n{exc}")
        self.open_object(target, oid)

    # ------------------------------------------------------------------ #
    # property table
    # ------------------------------------------------------------------ #

    def _set_title(self) -> None:
        name = self._object_names.get(self.obj, "")
        self.title.configure(text=f"{self.obj}   {name}" if name else str(self.obj))

    def open_object(self, address: str, oid: Any) -> None:
        """Show ``oid``: read its propertyList, then every value."""
        if self.client is None:
            return
        self._cancel_edit()
        self.address, self.obj = address, ObjectIdentifier(oid)
        self.prop_names, self.values = [], {}
        self._set_title()
        self.tree.delete(*self.tree.get_children())
        self._set_detail("")
        self._token += 1
        token, client, obj = self._token, self.client, self.obj
        extras = list(self._extra.get((address, str(obj)), []))

        async def load():
            names, source = await client.safe_read_property_list(address, obj)
            if not names:
                names, source = list(PROPERTIES), "default"
            names += [p for p in extras if p not in names]
            rows = await client.read_properties(address, obj, names)
            return source, rows

        def done(result):
            if token != self._token:
                return  # another object was opened meanwhile
            if isinstance(result, Exception):
                return self._error("Read failed", f"{obj} @ {address}\n\n{error_text(result)}")
            source, rows = result
            if source != "device":
                # guessed list: properties this object does not have are expected
                rows = [r for r in rows if not (r[2] and "unknown-property" in r[2]) or r[0] in extras]
            self.prop_names = [r[0] for r in rows]
            self._fill(rows)
            self._report_errors(rows)

        self.ui.run_async(self._capture(load()), done)

    def refresh(self) -> None:
        if self.obj is None or self.client is None:
            return
        self._cancel_edit()
        self._token += 1
        token, client, obj, address, names = self._token, self.client, self.obj, self.address, list(self.prop_names)
        self.btn_refresh.configure(state=tk.DISABLED, text="Reading...")

        def done(result):
            self.btn_refresh.configure(state=tk.NORMAL, text="⟳ Refresh")
            if token != self._token:
                return
            if isinstance(result, Exception):
                return self._error("Refresh failed", f"{obj} @ {address}\n\n{error_text(result)}")
            self._fill(result)
            self._report_errors(result)

        self.ui.run_async(self._capture(client.read_properties(address, obj, names)), done)

    def _fill(self, rows) -> None:
        selected = self._selected_prop()
        top = self.tree.yview()[0]
        self.tree.delete(*self.tree.get_children())
        ethernet = any(n == "networkType" and not e and str(v) == "ethernet" for n, v, e in rows) or self._ethernet()
        for name, value, error in rows:
            self.values[name] = (value, error)
            if error:
                self.tree.insert("", tk.END, iid=name, values=(prop_label(name), error, "error"), tags=("error",))
            else:
                self.tree.insert("", tk.END, iid=name, values=(prop_label(name), short_text(value, ethernet=ethernet),
                                                                type_name(value)))
        if selected and self.tree.exists(selected):
            self.tree.selection_set(selected)
            self.tree.see(selected)
        else:
            self.tree.yview_moveto(top)
        self._show_detail()

    def _report_errors(self, rows) -> None:
        failed = [(n, e) for n, _v, e in rows if e]
        if not failed:
            return
        if len(failed) == len(rows):
            return self._error("Read failed", f"{self.obj} @ {self.address}\n\nNo property could be read:\n{error_text(failed[0][1])}")
        lines = "\n".join(f"  {prop_label(n)}:\n    {error_text(e, '    ')}" for n, e in failed[:MAX_ERRORS_SHOWN])
        more = f"\n  ... and {len(failed) - MAX_ERRORS_SHOWN} more" if len(failed) > MAX_ERRORS_SHOWN else ""
        self._error("Some properties could not be read", f"{self.obj} @ {self.address}\n\n{lines}{more}")

    def _set_detail(self, text: str) -> None:
        self.detail.configure(state=tk.NORMAL)
        self.detail.delete("1.0", tk.END)
        self.detail.insert("1.0", text)
        self.detail.configure(state=tk.DISABLED)

    def _show_detail(self, _event=None) -> None:
        name = self._selected_prop()
        if not name or name not in self.values:
            return self._set_detail("")
        value, error = self.values[name]
        if error:
            return self._set_detail(f"{prop_label(name)}:\n{error_text(error)}")
        self._set_detail(f"{prop_label(name)} = ({type_name(value)})\n{full_text(value, self._ethernet())}")

    # hover tooltip: full value of a cell that does not fit
    def _tip_motion(self, event) -> None:
        row, col = self.tree.identify_row(event.y), self.tree.identify_column(event.x)
        cell = (row, col) if row and col == "#2" and self.tree.identify_region(event.x, event.y) == "cell" else None
        if cell == self._tip_cell:
            return
        self._tip_hide()
        self._tip_cell = cell
        if cell:
            self._tip_job = self.tree.after(400, lambda: self._tip_show(row, event.x_root, event.y_root))

    def _tip_text(self, name: str) -> str:
        value, error = self.values.get(name, (None, None))
        text = error_text(error) if error else full_text(value, self._ethernet())
        lines = text.splitlines() or [""]
        if len(lines) > TIP_MAX_LINES:
            lines = lines[:TIP_MAX_LINES] + [f"... {len(lines) - TIP_MAX_LINES} more (see the detail box below)"]
        return "\n".join(lines)

    def _tip_show(self, name: str, x: int, y: int) -> None:
        self._tip_job = None
        if not self.tree.exists(name) or name not in self.values:
            return
        cell = str(self.tree.set(name, "value"))
        text = self._tip_text(name)
        font = tkfont.nametofont("TkDefaultFont")
        if text == cell and font.measure(cell) + 12 <= self.tree.column("value", "width"):
            return  # the whole value is already visible
        tip = self._tip = tk.Toplevel(self.tree)
        tip.wm_overrideredirect(True)
        tip.attributes("-topmost", True)
        tk.Label(tip, text=text, justify=tk.LEFT, background="#ffffe1", relief=tk.SOLID, borderwidth=1,
                 wraplength=700, padx=6, pady=4).pack()
        tip.update_idletasks()
        sx, sy = self.tree.winfo_screenwidth(), self.tree.winfo_screenheight()
        tx = min(x + 16, sx - tip.winfo_width() - 4)
        ty = y + 18 if y + 18 + tip.winfo_height() < sy else max(y - tip.winfo_height() - 8, 0)
        tip.wm_geometry(f"+{max(tx, 0)}+{ty}")

    def _tip_hide(self) -> None:
        if self._tip_job:
            self.tree.after_cancel(self._tip_job)
            self._tip_job = None
        if self._tip is not None:
            self._tip.destroy()
            self._tip = None
        self._tip_cell = None

    def _ethernet(self) -> bool:
        """Ethernet Network Port: a 6-byte MAC address is a hardware MAC, not IP:port."""
        value, error = self.values.get("networkType", (None, None))
        return not error and str(value) == "ethernet"

    def on_read_other(self) -> None:
        """Read a property that is not in the list (e.g. proprietary 512)."""
        if self.obj is None:
            return self._error("No object", "Select or open an object first")
        name = self.other_prop.get().strip()
        if not name:
            return
        token, client, obj, address = self._token, self.client, self.obj, self.address

        def done(result):
            if token != self._token:
                return
            if isinstance(result, Exception):
                return self._error("Read failed", f"{obj} {prop_label(name)}\n\n{error_text(result)}")
            (row,) = result
            if row[2]:
                return self._error("Read failed", f"{obj} {prop_label(name)}\n\n{error_text(row[2])}")
            extras = self._extra.setdefault((address, str(obj)), [])
            if name not in extras:
                extras.append(name)
            if name not in self.prop_names:
                self.prop_names.append(name)
            self._fill([(n, *self.values[n]) for n in self.prop_names if n in self.values and n != name] + [row])
            self.tree.selection_set(name)
            self.tree.see(name)
            self.other_prop.set("")

        self.ui.run_async(self._capture(client.read_properties(address, obj, [name])), done)

    # ------------------------------------------------------------------ #
    # inline editing / writing
    # ------------------------------------------------------------------ #

    def _begin_edit(self, event=None) -> None:
        if self.client is None or self.obj is None:
            return
        if event is not None and getattr(event, "y", None) is not None and event.type == tk.EventType.ButtonPress:
            row = self.tree.identify_row(event.y)
            if not row:
                return
            self.tree.selection_set(row)
        name = self._selected_prop()
        if not name:
            return
        value, error = self.values.get(name, (None, None))
        if not error and value is not None and not isinstance(value, Atomic):
            return messagebox.showinfo(
                "Not editable here",
                f"{name} is a {type_name(value)} value and cannot be edited inline.\n"
                f"Use 'Other property' with an index, e.g. {name}[1], to edit one element.",
                parent=self.ui.root,
            )
        bbox = self.tree.bbox(name, "value")
        if not bbox:
            return
        self._cancel_edit()
        x, y, w, h = bbox
        if error:
            start = ""
        elif isinstance(value, BitString):
            start = bitstring_edit_text(value)
        else:
            start = short_text(value, 10_000, self._ethernet())
        choices = enum_choices(value)
        if choices:
            editor = ttk.Combobox(self.tree, values=choices)
        else:
            editor = ttk.Entry(self.tree)
        editor.insert(0, start)
        editor.select_range(0, tk.END)
        editor.place(x=x, y=y, width=w, height=h)
        editor.focus_set()
        editor.bind("<Return>", lambda _e: self._commit_edit(name, editor.get()))
        editor.bind("<KP_Enter>", lambda _e: self._commit_edit(name, editor.get()))
        editor.bind("<Escape>", lambda _e: self._cancel_edit())
        if not choices:  # a combobox loses focus to its own drop-down list
            editor.bind("<FocusOut>", lambda _e: self._cancel_edit())
        self._editor = editor

    def _cancel_edit(self) -> None:
        if self._editor is not None:
            self._editor.destroy()
            self._editor = None
            self.tree.focus_set()

    def _convert(self, name: str, text: str) -> Tuple[Any, Any]:
        """Edited text -> (value, datatype) for BACnetClient.write."""
        current, _error = self.values.get(name, (None, None))
        stripped = text.strip()
        if stripped.lower() == "null":
            value = None
        elif isinstance(current, Boolean):
            value = stripped.lower() in {"true", "1", "on", "active"}
        elif isinstance(current, Enumerated):
            value = int(stripped) if stripped.isdigit() else stripped
        elif isinstance(current, OctetString):
            value = parse_octets(text)
        elif isinstance(current, BitString):
            value = parse_bits(current, text)
        elif isinstance(current, (CharacterString, str)):
            value = text  # keep text as typed, even "123"
        else:
            value = parse_value(text)
        # proprietary properties: write with the same datatype that was read
        datatype = type(current) if name.isdigit() and isinstance(current, Atomic) else None
        return value, datatype

    def _priority(self) -> Optional[int]:
        text = self.priority.get().strip()
        if not text:
            return None
        if not text.isdigit() or not 1 <= int(text) <= 16:
            raise ValueError("Priority must be 1..16 (or empty)")
        return int(text)

    def _commit_edit(self, name: str, text: str) -> None:
        self._cancel_edit()
        try:
            priority = self._priority() if name == "presentValue" else None
            value, datatype = self._convert(name, text)
        except ValueError as exc:
            return self._error("Invalid input", str(exc))
        self._write(name, value, priority, datatype, shown=text)

    def _write(self, name: str, value: Any, priority: Optional[int], datatype: Any, shown: str) -> None:
        client, obj, address = self.client, self.obj, self.address
        what = f"{obj} {name} = {shown}" + (f" @ priority {priority}" if priority else "")

        def done(result):
            if isinstance(result, Exception):
                return self._error("Write failed", f"{what}\n\n{error_text(result)}")
            logger.info("Write OK: %s", what)
            self.refresh()

        self.ui.run_async(self._capture(client.write(address, obj, name, value, priority, None, datatype)), done)

    def on_relinquish(self) -> None:
        if self.obj is None:
            return self._error("No object", "Select or open an object first")
        try:
            priority = self._priority()
        except ValueError as exc:
            return self._error("Invalid input", str(exc))
        if priority is None:
            return self._error("No priority", "Choose the priority (1-16) to relinquish")
        if "presentValue" not in self.values:
            return self._error("Not commandable", f"{self.obj} has no presentValue")
        self._write("presentValue", None, priority, None, shown="null (relinquish)")

    def on_add_trend(self) -> None:
        if self.obj is None:
            return self._error("No object", "Select or open an object first")
        name = self._selected_prop() or "presentValue"
        prop = int(name) if name.isdigit() else name
        self.ui.trend.add_point(self.address, (self.obj[0].attr if hasattr(self.obj[0], "attr") else int(self.obj[0]), self.obj[1]), prop)
        self.ui.notebook.select(self.ui.trend.frame)
