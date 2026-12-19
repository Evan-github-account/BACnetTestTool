"""BACnet test tool GUI (tkinter).

Features: Who-Is / Who-Has / ReadProperty / WriteProperty (incl. proprietary
properties) / DeviceCommunicationControl / objectList browser / trend polling /
BTL conformance pre-test with Wireshark capture and Word reports (conformance/ package).

Run:  python bacnet_ui.py   (or double-click run_bacnet_tool.bat)

The BACnet asyncio event loop runs in a background thread and hands results
to the UI through a queue, so the UI never freezes while waiting for devices.
"""

import asyncio
import logging
import queue
import re
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, scrolledtext, ttk
from typing import Any, Callable, Coroutine, Optional

from bacpypes3.primitivedata import ObjectIdentifier

from bacnet_client import (
    DCC_ENABLE_VALUES,
    DEFAULT_BACNET_PORT,
    LOCAL_ADDRESS,
    LOCAL_DEVICE_ID,
    BACnetClient,
    create_bacnet_app,
    logger,
)
from conformance import __author__, __version__
from conformance.tab import ConformanceTab
from rw_tab import RWTab, error_text
from trend_tab import TrendTab
from ui_common import OBJECT_TYPES, optional_int, parse_object_type

# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #


ASSETS = Path(__file__).resolve().parent / "assets"
LOGO_FILE = ASSETS / "logo.png"
MARK_FILE = ASSETS / "mark.png"
ICON_FILE = ASSETS / "app.ico"


def ms_text(value: Optional[float]) -> str:
    return "-" if value is None else f"{value:.1f}"


class AsyncRunner:
    """Runs an asyncio loop in a daemon thread."""

    def __init__(self) -> None:
        # Windows' default Proactor loop stops receiving on a UDP socket after
        # an ICMP "port unreachable" (ConnectionResetError), e.g. after one
        # request to a wrong IP/port - every later request would then time out.
        # The selector loop reports the error and keeps the socket working.
        self.loop = asyncio.SelectorEventLoop()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def submit(self, coro: Coroutine) -> "asyncio.Future":
        return asyncio.run_coroutine_threadsafe(coro, self.loop)

    def stop(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self._thread.join(timeout=2)


class QueueLogHandler(logging.Handler):
    def __init__(self, q: "queue.Queue") -> None:
        super().__init__()
        self._q = q
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%H:%M:%S"))

    def emit(self, record: logging.LogRecord) -> None:
        self._q.put(("log", record.levelno, self.format(record)))










# --------------------------------------------------------------------------- #
# UI
# --------------------------------------------------------------------------- #


def split_address(address: Any) -> tuple:
    """"192.168.1.170[:port]" -> (IP, port; 47808 when omitted); other forms (routed) -> (text, "")."""
    text = str(address).strip()
    match = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+)(?::(\d+))?", text)
    return (match[1], match[2] or str(DEFAULT_BACNET_PORT)) if match else (text, "")


def join_address(ip: str, port: Any) -> str:
    return f"{ip}:{port}" if str(port) else str(ip)


class BACnetUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("BACnet Test Tool")
        # fit the screen (leave room for the taskbar)
        width = min(1150, self.root.winfo_screenwidth() - 40)
        height = min(920, self.root.winfo_screenheight() - 90)
        self.root.geometry(f"{width}x{height}+10+10")
        self.root.minsize(860, 600)

        self.runner = AsyncRunner()
        self.client: Optional[BACnetClient] = None
        self.connection_config: Optional[tuple] = None
        self.events: "queue.Queue" = queue.Queue()

        self._log_handler = QueueLogHandler(self.events)
        logger.addHandler(self._log_handler)

        self._set_window_icon()
        self._build_header()
        self._build_connection_bar()
        body = ttk.PanedWindow(root, orient=tk.VERTICAL)
        body.pack(fill=tk.BOTH, expand=True, padx=6, pady=(0, 6))

        self.notebook = ttk.Notebook(body)
        body.add(self.notebook, weight=3)
        self._build_discovery_tab()
        self.rw = RWTab(self, self.notebook)
        self._build_dcc_tab()
        self.trend = TrendTab(self, self.notebook, OBJECT_TYPES, parse_object_type)
        self.conformance = ConformanceTab(self, self.notebook)
        self._build_log_pane(body)

        self._set_connected(False)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(50, self._poll_events)

    # ------------------------------------------------------------------ #
    # layout
    # ------------------------------------------------------------------ #

    def _set_window_icon(self) -> None:
        try:
            if ICON_FILE.is_file():
                self.root.iconbitmap(default=str(ICON_FILE))  # also used by dialogs
            if MARK_FILE.is_file():
                self._icon_image = tk.PhotoImage(file=str(MARK_FILE))
                self.root.iconphoto(True, self._icon_image)
        except tk.TclError:
            pass  # cosmetic only

    def _load_logo(self, height: int) -> Optional[tk.PhotoImage]:
        """Delta logo scaled to ``height`` px (Pillow for smooth scaling if present)."""
        if not LOGO_FILE.is_file():
            return None
        try:
            from PIL import Image, ImageTk

            img = Image.open(LOGO_FILE)
            width = round(img.width * height / img.height)
            return ImageTk.PhotoImage(img.resize((width, height), Image.LANCZOS))
        except ImportError:
            img = tk.PhotoImage(file=str(LOGO_FILE))
            return img.subsample(max(1, round(img.height() / height)))
        except Exception:
            return None

    def _build_header(self) -> None:
        """White brand bar on top: Delta logo + tool name."""
        # 100% display scaling -> tk scaling 1.333; keep the logo ~34 logical px high
        factor = float(self.root.tk.call("tk", "scaling")) / (96 / 72)
        self._logo_image = self._load_logo(round(34 * factor))
        if self._logo_image is None:
            return
        bar = tk.Frame(self.root, bg="#ffffff")
        bar.pack(fill=tk.X)
        tk.Label(bar, image=self._logo_image, bg="#ffffff", bd=0).pack(side=tk.LEFT, padx=(14, 10), pady=8)
        tk.Label(
            bar, text="BACnet Test Tool", bg="#ffffff", fg="#191919", font=("Segoe UI", 15, "bold")
        ).pack(side=tk.LEFT, pady=8)
        tk.Label(
            bar,
            text=f"Author: {__author__}    Version: {__version__}",
            bg="#ffffff",
            fg="#666666",
            font=("Segoe UI", 9),
        ).pack(side=tk.RIGHT, padx=14, pady=8)
        ttk.Separator(self.root, orient=tk.HORIZONTAL).pack(fill=tk.X)

    def _build_connection_bar(self) -> None:
        frame = ttk.LabelFrame(self.root, text="Connection")
        frame.pack(fill=tk.X, padx=6, pady=6)

        ttk.Label(frame, text="Local address").grid(row=0, column=0, sticky="w", padx=4, pady=4)
        default_local = LOCAL_ADDRESS if LOCAL_ADDRESS != "0.0.0.0" else "192.168.1.150/24"
        default_local, _, default_port = default_local.partition(":")
        self.local_addr = tk.StringVar(value=default_local)
        local_box = ttk.Frame(frame)
        local_box.grid(row=0, column=1, padx=4, sticky="w")
        ttk.Entry(local_box, textvariable=self.local_addr, width=22).pack(side=tk.LEFT)
        ttk.Label(local_box, text="Port").pack(side=tk.LEFT, padx=(8, 4))
        self.local_port = tk.StringVar(value=default_port or str(DEFAULT_BACNET_PORT))
        ttk.Spinbox(local_box, textvariable=self.local_port, from_=1, to=65535, increment=1,
                    width=7).pack(side=tk.LEFT)

        ttk.Label(frame, text="Local device ID").grid(row=0, column=2, sticky="w", padx=4)
        self.local_id = tk.StringVar(value=str(LOCAL_DEVICE_ID))
        ttk.Entry(frame, textvariable=self.local_id, width=10).grid(row=0, column=3, padx=4)

        self.btn_start = ttk.Button(frame, text="Start", command=self.on_start)
        self.btn_start.grid(row=0, column=4, padx=4)
        self.btn_stop = ttk.Button(frame, text="Stop", command=self.on_stop)
        self.btn_stop.grid(row=0, column=5, padx=4)
        self.status = ttk.Label(frame, text="● Disconnected", foreground="gray")
        self.status.grid(row=0, column=6, padx=8)

        ttk.Label(frame, text="Target address").grid(row=1, column=0, sticky="w", padx=4, pady=4)
        # set only by picking a device from the Who-Is / Who-Has results (read-only, still copyable)
        self.target_addr = tk.StringVar(value="")  # full address used for requests, e.g. 192.168.1.170:47808
        self.target_ip = tk.StringVar(value="")
        self.target_port = tk.StringVar(value="")
        self.target_addr.trace_add("write", lambda *_: self._split_target())
        target_box = ttk.Frame(frame)
        target_box.grid(row=1, column=1, padx=4, sticky="w")
        ttk.Entry(target_box, textvariable=self.target_ip, width=22, state="readonly").pack(side=tk.LEFT)
        ttk.Label(target_box, text="Port").pack(side=tk.LEFT, padx=(8, 4))
        ttk.Entry(target_box, textvariable=self.target_port, width=9, state="readonly").pack(side=tk.LEFT)
        ttk.Label(frame, text="Target device ID").grid(row=1, column=2, sticky="w", padx=4)
        self.target_id = tk.StringVar(value="")
        ttk.Entry(frame, textvariable=self.target_id, width=10, state="readonly").grid(row=1, column=3, padx=4)
        ttk.Label(
            frame,
            text="Local address format: IP/mask, e.g. 192.168.1.150/24 (mask = /24 for 255.255.255.0); "
                 "Port default 47808",
            foreground="gray",
        ).grid(row=2, column=0, columnspan=7, sticky="w", padx=4, pady=(0, 4))

    def _build_discovery_tab(self) -> None:
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="  Discovery (Who-Is / Who-Has)  ")

        # Who-Is
        whois = ttk.LabelFrame(tab, text="Who-Is")
        whois.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        row = ttk.Frame(whois)
        row.pack(fill=tk.X, padx=4, pady=4)
        ttk.Label(row, text="Address (empty = global broadcast)").pack(side=tk.LEFT)
        self.whois_addr = tk.StringVar(value="")
        ttk.Entry(row, textvariable=self.whois_addr, width=22).pack(side=tk.LEFT, padx=4)
        ttk.Label(row, text="Low").pack(side=tk.LEFT)
        self.whois_low = tk.StringVar()
        ttk.Entry(row, textvariable=self.whois_low, width=9).pack(side=tk.LEFT, padx=4)
        ttk.Label(row, text="High").pack(side=tk.LEFT)
        self.whois_high = tk.StringVar()
        ttk.Entry(row, textvariable=self.whois_high, width=9).pack(side=tk.LEFT, padx=4)
        ttk.Label(row, text="Wait (s)").pack(side=tk.LEFT)
        self.whois_timeout = tk.StringVar(value="3")
        ttk.Entry(row, textvariable=self.whois_timeout, width=5).pack(side=tk.LEFT, padx=4)
        ttk.Label(row, text="Retries").pack(side=tk.LEFT)
        self.whois_retries = tk.StringVar(value="0")
        ttk.Spinbox(row, textvariable=self.whois_retries, from_=0, to=10, width=4).pack(side=tk.LEFT, padx=4)
        self.btn_whois = ttk.Button(row, text="Send Who-Is", command=self.on_who_is)
        self.btn_whois.pack(side=tk.LEFT, padx=8)

        cols = ("device_id", "address", "port", "vendor_id", "max_apdu", "segmentation", "response")
        heads = ("Device ID", "Address", "Port", "Vendor ID", "Max APDU", "Segmentation", "Response (ms)")
        self.dev_tree = self._make_tree(whois, cols, heads, (100, 170, 70, 90, 90, 140, 110))
        self.dev_tree.bind("<Double-1>", self.on_device_pick)
        ttk.Label(whois, text="Double-click a device to make it the target", foreground="gray").pack(anchor="w", padx=4)

        # Who-Has
        whohas = ttk.LabelFrame(tab, text="Who-Has")
        whohas.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        row = ttk.Frame(whohas)
        row.pack(fill=tk.X, padx=4, pady=4)
        self.whohas_mode = tk.StringVar(value="name")
        ttk.Radiobutton(row, text="Object name", variable=self.whohas_mode, value="name").pack(side=tk.LEFT)
        ttk.Label(row, text="Name").pack(side=tk.LEFT, padx=(8, 0))
        self.whohas_name = tk.StringVar()
        ttk.Entry(row, textvariable=self.whohas_name, width=18).pack(side=tk.LEFT, padx=4)
        ttk.Radiobutton(row, text="Object ID", variable=self.whohas_mode, value="id").pack(
            side=tk.LEFT, padx=(12, 0)
        )
        ttk.Label(row, text="Type").pack(side=tk.LEFT, padx=(8, 0))
        self.whohas_type = tk.StringVar(value="analogValue")
        ttk.Combobox(row, textvariable=self.whohas_type, values=OBJECT_TYPES, width=16).pack(side=tk.LEFT, padx=4)
        ttk.Label(row, text="Instance").pack(side=tk.LEFT)
        self.whohas_inst = tk.StringVar(value="0")
        ttk.Entry(row, textvariable=self.whohas_inst, width=8).pack(side=tk.LEFT, padx=4)
        self.btn_whohas = ttk.Button(row, text="Send Who-Has", command=self.on_who_has)
        self.btn_whohas.pack(side=tk.LEFT, padx=8)
        ttk.Label(whohas, text="(Address / Low / High / Wait are shared with Who-Is above)", foreground="gray").pack(
            anchor="w", padx=4
        )

        cols = ("device_id", "object_id", "object_name", "address", "port", "response")
        heads = ("Device ID", "Object ID", "Object name", "Address", "Port", "Response (ms)")
        self.has_tree = self._make_tree(whohas, cols, heads, (100, 180, 220, 170, 70, 110))
        self.has_tree.bind("<Double-1>", self.on_has_pick)

    def _build_dcc_tab(self) -> None:
        tab = ttk.Frame(self.notebook)
        self.notebook.add(tab, text="  DeviceCommunicationControl  ")
        frame = ttk.LabelFrame(tab, text="DCC (sent to the target address)")
        frame.pack(fill=tk.X, padx=6, pady=6)

        self.dcc_mode = tk.StringVar(value="disableInitiation")
        for i, mode in enumerate(DCC_ENABLE_VALUES):
            ttk.Radiobutton(frame, text=mode, variable=self.dcc_mode, value=mode).grid(
                row=0, column=i, sticky="w", padx=8, pady=6
            )
        ttk.Label(frame, text="Duration (minutes, empty = indefinite)").grid(row=1, column=0, sticky="w", padx=8, pady=4)
        self.dcc_duration = tk.StringVar()
        ttk.Entry(frame, textvariable=self.dcc_duration, width=10).grid(row=1, column=1, sticky="w", padx=4)
        ttk.Label(frame, text="Password (max 20 characters)").grid(row=2, column=0, sticky="w", padx=8, pady=4)
        self.dcc_password = tk.StringVar()
        ttk.Entry(frame, textvariable=self.dcc_password, width=24, show="*").grid(row=2, column=1, sticky="w", padx=4)
        self.btn_dcc = ttk.Button(frame, text="Send DCC", command=self.on_dcc)
        self.btn_dcc.grid(row=3, column=0, sticky="w", padx=8, pady=8)
        self.dcc_result = ttk.Label(frame, text="")
        self.dcc_result.grid(row=3, column=1, columnspan=2, sticky="w")
        ttk.Label(
            tab,
            text="Note: after disable the device only answers DCC and ReinitializeDevice - send enable to restore it.",
            foreground="#b05000",
        ).pack(anchor="w", padx=10)

    def _build_log_pane(self, body: ttk.PanedWindow) -> None:
        frame = ttk.LabelFrame(body, text="Log")
        body.add(frame, weight=1)
        bar = ttk.Frame(frame)
        bar.pack(fill=tk.X)
        ttk.Button(bar, text="Clear", command=lambda: self.log_text.delete("1.0", tk.END)).pack(
            side=tk.RIGHT, padx=4, pady=2
        )
        self.log_text = scrolledtext.ScrolledText(frame, height=8, font=("Consolas", 9))
        self.log_text.pack(fill=tk.BOTH, expand=True, padx=4, pady=(0, 4))
        self.log_text.tag_configure("ERROR", foreground="#c00000")
        self.log_text.tag_configure("WARNING", foreground="#b05000")

    @staticmethod
    def _make_tree(parent, cols, heads, widths) -> ttk.Treeview:
        frame = ttk.Frame(parent)
        frame.pack(fill=tk.BOTH, expand=True, padx=4, pady=4)
        tree = ttk.Treeview(frame, columns=cols, show="headings", height=6)
        for col, head, width in zip(cols, heads, widths):
            tree.heading(col, text=head)
            tree.column(col, width=width, anchor="w")
        sb = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb.pack(side=tk.LEFT, fill=tk.Y)
        return tree

    # ------------------------------------------------------------------ #
    # plumbing
    # ------------------------------------------------------------------ #

    def _service_buttons(self):
        return [self.btn_whois, self.btn_whohas, self.btn_dcc]

    def _set_connected(self, connected: bool) -> None:
        state = tk.NORMAL if connected else tk.DISABLED
        for btn in self._service_buttons():
            btn.configure(state=state)
        self.btn_start.configure(state=tk.DISABLED if connected else tk.NORMAL)
        self.btn_stop.configure(state=tk.NORMAL if connected else tk.DISABLED)
        self.rw.set_connected(connected)
        self.trend.set_connected(connected)
        self.conformance.set_connected(connected)
        if connected:
            self.status.configure(text=f"● Connected {self.connection_config[0]}", foreground="green")
        else:
            self.status.configure(text="● Disconnected", foreground="gray")

    def run_async(self, coro: Coroutine, on_done: Callable[[Any], None]) -> None:
        """Run ``coro`` on the BACnet loop; call ``on_done(result)`` on the UI thread."""
        future = self.runner.submit(coro)

        def done(fut) -> None:
            try:
                result = fut.result()
                self.events.put(("call", on_done, result))
            except Exception as exc:  # unexpected (safe_* methods normally don't raise)
                logger.exception("Unexpected error")
                self.events.put(("error", str(exc)))

        future.add_done_callback(done)

    def _poll_events(self) -> None:
        try:
            while True:
                event = self.events.get_nowait()
                kind = event[0]
                if kind == "log":
                    _, level, text = event
                    tag = "ERROR" if level >= logging.ERROR else "WARNING" if level >= logging.WARNING else ""
                    self.log_text.insert(tk.END, text + "\n", tag)
                    self.log_text.see(tk.END)
                elif kind == "call":
                    _, fn, result = event
                    fn(result)
                elif kind == "error":
                    messagebox.showerror("Error", event[1])
        except queue.Empty:
            pass
        self.root.after(50, self._poll_events)

    def _require_target(self) -> Optional[str]:
        target = self.target_addr.get().strip()
        if not target:
            messagebox.showwarning("No target", "Send Who-Is and select a device in the Discovery tab first")
            return None
        return target

    def _input_error(self, exc: Exception) -> None:
        messagebox.showwarning("Invalid input", str(exc))

    # ------------------------------------------------------------------ #
    # connection
    # ------------------------------------------------------------------ #

    def _split_target(self) -> None:
        """Show the target address as IP + Port (other forms, e.g. routed, stay whole)."""
        ip, port = split_address(self.target_addr.get())
        self.target_ip.set(ip)
        self.target_port.set(port)

    def local_address(self) -> str:
        """Local address + Port field as "IP/mask:port" (a ":port" typed in the address wins)."""
        address = self.local_addr.get().strip()
        if re.search(r":\d+$", address):
            address, _, port = address.rpartition(":")
            self.local_addr.set(address)
            self.local_port.set(port)
        port = self.local_port.get().strip() or str(DEFAULT_BACNET_PORT)
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            raise ValueError("Port must be a number 1-65535")
        return f"{address}:{int(port)}"

    def on_start(self) -> None:
        try:
            device_id = int(self.local_id.get())
        except ValueError:
            return self._input_error(ValueError("Local device ID must be an integer"))
        try:
            local = self.local_address()
        except ValueError as exc:
            return self._input_error(exc)
        self.btn_start.configure(state=tk.DISABLED)

        async def start():
            try:
                app = await create_bacnet_app(local_address=local, device_id=device_id)
                return BACnetClient(app)
            except Exception as exc:
                return exc

        def done(result):
            if isinstance(result, Exception):
                self.btn_start.configure(state=tk.NORMAL)
                messagebox.showerror("Start failed", f"Cannot bind {local}\n{result}\n\n(Is the port used by another program?)")
                return
            self.client = result
            self.connection_config = (local, device_id)
            logger.info("BACnet application started on %s (device %s)", local, device_id)
            self._set_connected(True)

        self.run_async(start(), done)

    def on_stop(self) -> None:
        if self.conformance.runner is not None:
            self.conformance.runner.stop()
            messagebox.showwarning("Test running", "The test is stopping. Wait for restoration to finish before disconnecting.")
            return
        client, self.client = self.client, None
        self.connection_config = None
        if client is not None:

            async def stop():
                client.close()

            self.run_async(stop(), lambda _: logger.info("BACnet application stopped"))
        self._set_connected(False)

    def on_close(self) -> None:
        self.trend.stop_polling()
        if self.conformance.runner is not None:
            if messagebox.askyesno("Test running", "Stop the test? Wait for restoration to finish before closing."):
                self.conformance.runner.stop()
            return
        if self.client is not None:
            try:
                self.runner.submit(self._close_client(self.client)).result(timeout=2)
            except Exception:
                pass
        logger.removeHandler(self._log_handler)
        self.runner.stop()
        self.root.destroy()

    @staticmethod
    async def _close_client(client: BACnetClient) -> None:
        client.close()

    # ------------------------------------------------------------------ #
    # discovery
    # ------------------------------------------------------------------ #

    def _discovery_params(self):
        return (
            optional_int(self.whois_low.get()),
            optional_int(self.whois_high.get()),
            self.whois_addr.get().strip() or None,
            float(self.whois_timeout.get() or 3),
        )

    def on_who_is(self) -> None:
        try:
            low, high, addr, timeout = self._discovery_params()
            retries = int(self.whois_retries.get() or 0)
            if retries < 0:
                raise ValueError("Retries must be >= 0")
        except ValueError as exc:
            return self._input_error(exc)
        self.btn_whois.configure(state=tk.DISABLED, text="Searching...")
        self.dev_tree.delete(*self.dev_tree.get_children())
        shown = []

        def add(d):
            shown.append(d["device_id"])
            self.dev_tree.insert(
                "", tk.END,
                values=(d["device_id"], *split_address(d["address"]), d["vendor_id"], d["max_apdu"], d["segmentation"],
                        ms_text(d.get("response_ms"))),
            )

        def done(devices):
            self.btn_whois.configure(state=tk.NORMAL, text="Send Who-Is")
            if sorted(shown) != sorted(d["device_id"] for d in devices):
                self.dev_tree.delete(*self.dev_tree.get_children())
                shown.clear()
                for d in devices:
                    add(d)
            logger.info("Who-Is: %d device(s)", len(devices))

        def found(d):  # BACnet thread -> UI thread, as each I-Am arrives
            self.events.put(("call", add, d))

        self.run_async(self.client.safe_who_is(low, high, addr, timeout, retries=retries, on_found=found), done)

    def on_device_pick(self, _event=None) -> None:
        sel = self.dev_tree.selection()
        if not sel:
            return
        device_id, ip, port = self.dev_tree.item(sel[0], "values")[:3]
        address = join_address(ip, port)
        self.target_addr.set(address)
        self.target_id.set(device_id)
        logger.info("Target set to device %s @ %s", device_id, address)

    def on_who_has(self) -> None:
        try:
            low, high, addr, timeout = self._discovery_params()
            if self.whohas_mode.get() == "name":
                name = self.whohas_name.get().strip()
                if not name:
                    raise ValueError("Enter an object name")
                kwargs = {"obj_name": name}
            else:
                kwargs = {"obj_id": (parse_object_type(self.whohas_type.get()), int(self.whohas_inst.get()))}
        except ValueError as exc:
            return self._input_error(exc)
        self.btn_whohas.configure(state=tk.DISABLED, text="Searching...")
        self.has_tree.delete(*self.has_tree.get_children())
        shown = []

        def key(r):
            return r["device_id"], str(r["object_id"]), r["address"]

        def add(r):
            shown.append(key(r))
            self.has_tree.insert(
                "", tk.END, values=(r["device_id"], str(r["object_id"]), r["object_name"], *split_address(r["address"]),
                                 ms_text(r.get("response_ms")))
            )

        def done(results):
            self.btn_whohas.configure(state=tk.NORMAL, text="Send Who-Has")
            if sorted(shown) != sorted(key(r) for r in results):
                self.has_tree.delete(*self.has_tree.get_children())
                shown.clear()
                for r in results:
                    add(r)
            logger.info("Who-Has: %d result(s)", len(results))

        def found(r):  # BACnet thread -> UI thread, as each I-Have arrives
            self.events.put(("call", add, r))

        self.run_async(
            self.client.safe_who_has(
                low_limit=low, high_limit=high, address=addr, timeout=timeout, on_found=found, **kwargs
            ),
            done,
        )

    def on_has_pick(self, _event=None) -> None:
        sel = self.has_tree.selection()
        if not sel:
            return
        device_id, object_id, _, ip, port = self.has_tree.item(sel[0], "values")[:5]
        address = join_address(ip, port)
        self.target_addr.set(address)
        self.target_id.set(device_id)
        self.notebook.select(self.rw.frame)
        self.rw.open_object(address, ObjectIdentifier(object_id))

    # ------------------------------------------------------------------ #
    # DCC
    # ------------------------------------------------------------------ #

    def on_dcc(self) -> None:
        target = self._require_target()
        if not target:
            return
        try:
            duration = optional_int(self.dcc_duration.get())
        except ValueError as exc:
            return self._input_error(exc)
        mode = self.dcc_mode.get()
        password = self.dcc_password.get() or None
        self.btn_dcc.configure(state=tk.DISABLED)

        client = self.client

        async def send():
            try:
                await client.device_communication_control(target, mode, duration, password)
            except Exception as exc:
                logger.error("DCC failed for %s: %s", target, exc)
                return exc
            return None

        def done(error):
            self.btn_dcc.configure(state=tk.NORMAL)
            if error is None:
                self.dcc_result.configure(text=f"✔ {mode} accepted", foreground="green")
                return
            self.dcc_result.configure(text=f"✘ {mode} failed", foreground="#c00000")
            if isinstance(error, asyncio.TimeoutError) or not str(error):
                error = f"{type(error).__name__}: no response from the device"
            messagebox.showerror("DCC failed", f"{mode} @ {target}\n\n{error_text(error)}", parent=self.root)

        self.run_async(send(), done)


def main() -> None:
    try:  # own taskbar identity, so Windows shows the Delta icon instead of Python's
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Delta.BACnetTestTool")
    except Exception:
        pass
    try:  # crisp fonts on high-DPI Windows displays
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    root = tk.Tk()
    try:
        ttk.Style().theme_use("vista")
    except tk.TclError:
        pass
    BACnetUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
