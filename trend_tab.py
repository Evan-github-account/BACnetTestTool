"""Trend tab: poll presentValue (or any numeric property) and plot it live.

* Up to 8 points, one subplot per point on a shared time axis -> different units never share a y-axis.
* Each point keeps its color (removing another point never repaints it).
* Analog values are drawn as lines; binary / multistate as steps.
* Hovering shows a crosshair with every point's value at that time.
* The table below shows current / min / max / average / samples / failures; data can be exported as CSV.
"""

import asyncio
import bisect
import csv
import math
import tkinter as tk
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from tkinter import filedialog, messagebox, ttk
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Tuple

try:
    import matplotlib

    matplotlib.use("TkAgg")
    import matplotlib.dates as mdates
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    from matplotlib.figure import Figure

    HAS_MPL = True
except ImportError:  # pragma: no cover - UI shows a message instead
    HAS_MPL = False

from bacnet_client import logger

if TYPE_CHECKING:
    from bacnet_ui import BACnetUI

# reference categorical palette (light mode), fixed order - never cycled
SERIES_COLORS = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
MAX_POINTS = len(SERIES_COLORS)
SURFACE = "#ffffff"
TEXT_PRIMARY = "#191919"
TEXT_SECONDARY = "#666666"
GRID = "#e6e6e6"
MAX_SAMPLES = 200_000  # per point (~5.5 h at 100 ms)
MAX_PLOT_POINTS = 3000  # per line per redraw (older data is decimated for display)
MIN_INTERVAL_MS = 20
DEFAULT_INTERVAL_MS = 100
REDRAW_MS = 150  # chart redraw throttle, independent of the polling rate

WINDOWS = {"30 s": 30, "1 min": 60, "5 min": 300, "15 min": 900, "1 hour": 3600, "All": None}


@dataclass
class TrendPoint:
    address: str
    obj_id: Tuple[Any, int]
    prop: Any
    slot: int
    name: str = ""
    units: str = ""
    step: bool = False
    times: List[datetime] = field(default_factory=list)
    values: List[float] = field(default_factory=list)
    errors: int = 0
    last_raw: Any = None
    last_time: Optional[datetime] = None  # sample time of last_raw

    @property
    def key(self) -> Tuple[str, str, str]:
        return (self.address, f"{self.obj_id[0]},{self.obj_id[1]}", str(self.prop))

    @property
    def color(self) -> str:
        return SERIES_COLORS[self.slot]

    @property
    def label(self) -> str:
        text = f"{self.obj_id[0]},{self.obj_id[1]}"
        if str(self.prop) != "presentValue":
            text += f" {self.prop}"
        if self.name:
            text += f"  {self.name}"
        return text

    def stats(self) -> Tuple[Optional[float], Optional[float], Optional[float]]:
        vals = [v for v in self.values if not math.isnan(v)]
        if not vals:
            return None, None, None
        return min(vals), max(vals), sum(vals) / len(vals)

    # request -> reply time of the ReadProperty (perf_counter, ms); no-response is not counted
    rtt_last: Optional[float] = None
    rtt_min: Optional[float] = None
    rtt_max: Optional[float] = None
    rtt_sum: float = 0.0
    rtt_n: int = 0

    def add_rtt(self, ms: float) -> None:
        self.rtt_last = ms
        self.rtt_min = ms if self.rtt_min is None else min(self.rtt_min, ms)
        self.rtt_max = ms if self.rtt_max is None else max(self.rtt_max, ms)
        self.rtt_sum += ms
        self.rtt_n += 1

    def reset_rtt(self) -> None:
        self.rtt_last = self.rtt_min = self.rtt_max = None
        self.rtt_sum, self.rtt_n = 0.0, 0

    def rtt_text(self) -> str:
        if not self.rtt_n:
            return "-"
        return f"{self.rtt_last:.1f} / {self.rtt_sum / self.rtt_n:.1f} / {self.rtt_min:.1f} / {self.rtt_max:.1f}"


def to_number(value: Any) -> float:
    """BACnet value -> float for plotting (NaN when not numeric)."""
    if value is None:
        return math.nan
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float)):  # Real / Unsigned / Enumerated (BinaryPV) ...
        return float(value)
    text = str(value).strip().lower()
    if text in {"active", "on", "true"}:
        return 1.0
    if text in {"inactive", "off", "false"}:
        return 0.0
    try:
        return float(text)
    except ValueError:
        return math.nan


def fmt(value: Optional[float]) -> str:
    if value is None or (isinstance(value, float) and math.isnan(value)):
        return "-"
    if float(value).is_integer() and abs(value) < 1e12:
        return str(int(value))
    return f"{value:.3f}".rstrip("0").rstrip(".")


class TrendTab:
    def __init__(
        self,
        ui: "BACnetUI",
        notebook: ttk.Notebook,
        object_types: List[str],
        parse_object_type: Callable[[str], Any],
    ) -> None:
        self.ui = ui
        self._object_types = object_types
        self._parse_object_type = parse_object_type
        self.points: List[TrendPoint] = []
        self.polling = False
        self._poll_future = None  # concurrent.futures.Future of the asyncio loop
        self._interval_ms = float(DEFAULT_INTERVAL_MS)  # read by the BACnet thread
        self._redraw_pending = False
        self._cycles = 0
        self._overruns = 0
        self._periods: List[float] = []

        self.frame = ttk.Frame(notebook)
        notebook.add(self.frame, text="  Trend (Polling)  ")
        self._build_controls()
        self._build_body()
        self.set_connected(False)

    # ------------------------------------------------------------------ #
    # layout
    # ------------------------------------------------------------------ #

    def _build_controls(self) -> None:
        bar = ttk.Frame(self.frame)
        bar.pack(fill=tk.X, padx=6, pady=(6, 2))
        ttk.Label(bar, text="Interval (ms)").pack(side=tk.LEFT)
        self.interval = tk.StringVar(value=str(DEFAULT_INTERVAL_MS))
        ttk.Combobox(
            bar,
            textvariable=self.interval,
            values=["50", "100", "200", "500", "1000", "2000", "5000", "10000", "60000"],
            width=7,
        ).pack(side=tk.LEFT, padx=4)
        # can be changed while polling; applied from the next cycle
        self.interval.trace_add("write", lambda *_: self._apply_interval(quiet=True))
        ttk.Label(bar, text="Window").pack(side=tk.LEFT, padx=(8, 0))
        self.window = tk.StringVar(value="1 min")
        cb = ttk.Combobox(bar, textvariable=self.window, values=list(WINDOWS), width=8, state="readonly")
        cb.pack(side=tk.LEFT, padx=4)
        cb.bind("<<ComboboxSelected>>", lambda _e: self.refresh())
        self.btn_poll = ttk.Button(bar, text="▶ Start polling", command=self.toggle_polling)
        self.btn_poll.pack(side=tk.LEFT, padx=8)
        ttk.Button(bar, text="Clear data", command=self.clear_data).pack(side=tk.LEFT, padx=4)
        ttk.Button(bar, text="Export CSV", command=self.export_csv).pack(side=tk.LEFT, padx=4)
        self.poll_status = ttk.Label(bar, text="", foreground=TEXT_SECONDARY)
        self.poll_status.pack(side=tk.LEFT, padx=8)

        add = ttk.Frame(self.frame)
        add.pack(fill=tk.X, padx=6, pady=2)
        ttk.Label(add, text="Point: type").pack(side=tk.LEFT)
        self.add_type = tk.StringVar(value="analogValue")
        ttk.Combobox(add, textvariable=self.add_type, values=self._object_types, width=18).pack(side=tk.LEFT, padx=4)
        ttk.Label(add, text="Instance").pack(side=tk.LEFT)
        self.add_inst = tk.StringVar(value="0")
        ttk.Entry(add, textvariable=self.add_inst, width=8).pack(side=tk.LEFT, padx=4)
        ttk.Label(add, text="Property").pack(side=tk.LEFT)
        self.add_prop = tk.StringVar(value="presentValue")
        ttk.Entry(add, textvariable=self.add_prop, width=14).pack(side=tk.LEFT, padx=4)
        self.btn_add = ttk.Button(add, text="Add point", command=self.on_add)
        self.btn_add.pack(side=tk.LEFT, padx=4)
        ttk.Label(add, text="(uses the target address above)", foreground=TEXT_SECONDARY).pack(
            side=tk.LEFT, padx=6
        )

    def _build_body(self) -> None:
        body = ttk.PanedWindow(self.frame, orient=tk.VERTICAL)
        body.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

        chart = ttk.Frame(body)
        body.add(chart, weight=4)
        if HAS_MPL:
            matplotlib.rcParams["font.sans-serif"] = ["Microsoft JhengHei", "Microsoft YaHei", "DejaVu Sans"]
            matplotlib.rcParams["axes.unicode_minus"] = False
            self.fig = Figure(figsize=(8, 4), dpi=100, facecolor=SURFACE)
            self.canvas = FigureCanvasTkAgg(self.fig, master=chart)
            self.canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)
            self.canvas.get_tk_widget().bind("<Configure>", lambda _e: self._fit_figure(), add="+")
            self.canvas.mpl_connect("motion_notify_event", self._on_hover)
            self.canvas.mpl_connect("figure_leave_event", lambda _e: self._hide_hover())
            self._axes: List[Any] = []
            self._artists: List[Dict[str, Any]] = []
            self._rebuild()
        else:
            ttk.Label(
                chart, text="matplotlib is not installed, the chart is unavailable.\nRun: pip install matplotlib", foreground="#c00000"
            ).pack(expand=True)

        table = ttk.Frame(body)
        body.add(table, weight=1)
        cols = ("point", "address", "now", "min", "max", "avg", "n", "err", "rtt")
        heads = ("Point", "Address", "Current", "Min", "Max", "Avg", "Samples", "Fails",
                 "Response ms (last / avg / min / max)")
        widths = (240, 140, 170, 80, 80, 80, 60, 50, 230)
        self.tree = ttk.Treeview(table, columns=cols, show="headings", height=4)
        for c, h, w in zip(cols, heads, widths):
            self.tree.heading(c, text=h)
            self.tree.column(c, width=w, anchor="w")
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        side = ttk.Frame(table)
        side.pack(side=tk.LEFT, fill=tk.Y, padx=4)
        ttk.Button(side, text="Remove selected", command=self.remove_selected).pack(fill=tk.X, pady=2)
        ttk.Button(side, text="Remove all", command=self.remove_all).pack(fill=tk.X, pady=2)

    def set_connected(self, connected: bool) -> None:
        state = tk.NORMAL if connected else tk.DISABLED
        self.btn_poll.configure(state=state)
        self.btn_add.configure(state=state)
        if not connected:
            self.stop_polling()

    # ------------------------------------------------------------------ #
    # points
    # ------------------------------------------------------------------ #

    def add_point(self, address: str, obj_id: Tuple[Any, int], prop: Any) -> None:
        if self.ui.client is None:
            return
        key = (address, f"{obj_id[0]},{obj_id[1]}", str(prop))
        if any(p.key == key for p in self.points):
            messagebox.showinfo("Already added", f"{key[1]} {prop} is already in the trend")
            return
        if len(self.points) >= MAX_POINTS:
            messagebox.showwarning("Too many points", f"At most {MAX_POINTS} points at a time, remove some first")
            return
        used = {p.slot for p in self.points}
        slot = next(i for i in range(MAX_POINTS) if i not in used)
        type_text = str(obj_id[0]).lower()
        point = TrendPoint(
            address=address,
            obj_id=obj_id,
            prop=prop,
            slot=slot,
            step=("binary" in type_text or "multistate" in type_text),
        )
        self.points.append(point)
        self._rebuild()
        self._update_table()
        logger.info("Trend: added %s %s @ %s", point.label, prop, address)

        async def describe():
            client = self.ui.client
            name = units = None
            try:
                name = await client._read(address, obj_id, "objectName")
            except Exception:
                pass
            if not point.step:
                try:
                    units = await client._read(address, obj_id, "units")
                except Exception:
                    pass
            return name, units

        def done(result):
            name, units = result
            point.name = str(name) if name is not None else ""
            point.units = str(units) if units is not None and str(units) != "noUnits" else ""
            self._rebuild()
            self._update_table()

        self.ui.run_async(describe(), done)

    def on_add(self) -> None:
        target = self.ui._require_target()
        if not target:
            return
        try:
            obj_id = (self._parse_object_type(self.add_type.get()), int(self.add_inst.get()))
        except ValueError:
            return messagebox.showwarning("Invalid input", "Instance must be an integer")
        prop_text = self.add_prop.get().strip() or "presentValue"
        prop = int(prop_text) if prop_text.isdigit() else prop_text
        self.add_point(target, obj_id, prop)

    def remove_selected(self) -> None:
        keys = set(self.tree.selection())
        self.points = [p for p in self.points if "|".join(p.key) not in keys]
        self._rebuild()
        self._update_table()

    def remove_all(self) -> None:
        self.points.clear()
        self._rebuild()
        self._update_table()

    def clear_data(self) -> None:
        for p in self.points:
            p.times.clear()
            p.values.clear()
            p.errors = 0
            p.last_raw = p.last_time = None
            p.reset_rtt()
        self._cycles = 0
        self.refresh()

    # ------------------------------------------------------------------ #
    # polling
    # ------------------------------------------------------------------ #

    def toggle_polling(self) -> None:
        if self.polling:
            self.stop_polling()
        else:
            self.start_polling()

    def _apply_interval(self, quiet: bool = False) -> bool:
        """Validate the interval entry and hand it to the polling loop."""
        try:
            value = float(self.interval.get())
            if value < MIN_INTERVAL_MS:
                raise ValueError
        except ValueError:
            if not quiet:
                messagebox.showwarning("Invalid input", f"Interval must be a number >= {MIN_INTERVAL_MS} (ms)")
            return False
        if value != self._interval_ms:
            self._interval_ms = value
            self._periods.clear()  # measured rate restarts for the new interval
            if self.polling:
                logger.info("Trend: interval changed to %g ms", value)
        return True

    def start_polling(self) -> None:
        if not self.points:
            return messagebox.showinfo("No points", "Add the points to poll first")
        if not self._apply_interval():
            return
        self.polling = True
        self._cycles = self._overruns = 0
        self._periods.clear()
        self.btn_poll.configure(text="■ Stop polling")
        logger.info("Trend: polling %d point(s) every %g ms", len(self.points), self._interval_ms)
        self._poll_future = self.ui.runner.submit(self._poll_loop(self.ui.client))

    def stop_polling(self) -> None:
        if self._poll_future is not None:
            self._poll_future.cancel()
            self._poll_future = None
        if self.polling:
            logger.info(
                "Trend: polling stopped after %d cycle(s), %d overrun(s)", self._cycles, self._overruns
            )
        self.polling = False
        self.btn_poll.configure(text="▶ Start polling")
        self.poll_status.configure(text="")

    async def _poll_loop(self, client) -> None:
        """Runs on the BACnet thread; fixed-rate schedule, missed slots are skipped."""

        async def one(p: TrendPoint):
            timing: List[float] = []
            limit = self._interval_ms  # no reply within one interval = one failure; polling goes on
            try:
                value = await asyncio.wait_for(
                    client._read(p.address, p.obj_id, p.prop, timing=timing), limit / 1000)
            except asyncio.TimeoutError:
                value = asyncio.TimeoutError(f"no response within {limit:g} ms")
            except Exception as exc:
                value = exc
            # a device Error reply is a real answer; a timeout (retries until no-response) is not
            no_answer = isinstance(value, Exception) and (
                isinstance(value, asyncio.TimeoutError) or "no-response" in str(value).lower())
            return value, (timing[0] if timing and not no_answer else None)

        loop = asyncio.get_running_loop()
        next_t = loop.time()
        while True:
            points = list(self.points)
            stamp = datetime.now()
            results = await asyncio.gather(*(one(p) for p in points)) if points else []
            overrun = False

            next_t += self._interval_ms / 1000
            now = loop.time()
            if next_t < now:
                # device slower than the interval: start the next cycle right away
                overrun = True
                next_t = now
            self.ui.events.put(("call", self._apply_results, (points, stamp, results, overrun)))
            await asyncio.sleep(next_t - now)

    def _apply_results(self, payload) -> None:
        """UI thread: store one cycle of samples and schedule a redraw."""
        if not self.polling:
            return
        points, stamp, results, overrun = payload
        self._cycles += 1
        self._overruns += overrun
        for p, (raw, rtt) in zip(points, results):
            if p not in self.points:
                continue  # removed while reading
            if rtt is not None:
                p.add_rtt(rtt)
            if isinstance(raw, Exception):
                p.errors += 1
                value = math.nan
                if p.errors in (1, 10, 100) or p.errors % 1000 == 0:
                    logger.error("Trend: read %s failed (%d times): %s", p.label, p.errors, raw)
            else:
                p.last_raw, p.last_time = raw, stamp
                value = to_number(raw)  # a non-numeric value is a successful read, not a failure
            p.times.append(stamp)
            p.values.append(value)
            if len(p.times) > MAX_SAMPLES * 1.1:  # trim in chunks, not per sample
                cut = len(p.times) - MAX_SAMPLES
                del p.times[:cut], p.values[:cut]

        self._periods.append(stamp.timestamp())
        del self._periods[:-21]
        rate = ""
        if len(self._periods) > 1:
            period = (self._periods[-1] - self._periods[0]) / (len(self._periods) - 1) * 1000
            rate = f"actual {period:.0f} ms/cycle"
        self.poll_status.configure(text=rate, foreground="#b05000" if overrun else TEXT_SECONDARY)
        self._schedule_redraw()

    def _schedule_redraw(self) -> None:
        if self._redraw_pending:
            return
        self._redraw_pending = True

        def run():
            self._redraw_pending = False
            self.refresh()

        self.ui.root.after(REDRAW_MS, run)

    # ------------------------------------------------------------------ #
    # chart
    # ------------------------------------------------------------------ #

    def _style_axes(self, ax) -> None:
        ax.set_facecolor(SURFACE)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        for side in ("left", "bottom"):
            ax.spines[side].set_color(GRID)
            ax.spines[side].set_linewidth(1)
        ax.grid(True, color=GRID, linewidth=1, linestyle="-")
        ax.set_axisbelow(True)
        ax.tick_params(colors=TEXT_SECONDARY, labelsize=8, length=0)

    def _rebuild(self) -> None:
        """Recreate subplots when the set of points changes."""
        if not HAS_MPL:
            return
        self.fig.clear()
        self._axes, self._artists = [], []
        if not self.points:
            self.fig.text(
                0.5, 0.5, "No points yet\nAdd one above, or press 'Add to trend' on the Read / Write tab",
                ha="center", va="center", color=TEXT_SECONDARY, fontsize=11,
            )
            self.canvas.draw_idle()
            return

        n = len(self.points)
        axes = self.fig.subplots(n, 1, sharex=True, squeeze=False)[:, 0]
        for ax, p in zip(axes, self.points):
            self._style_axes(ax)
            title = p.label + (f"  ({p.units})" if p.units else "")
            ax.set_title(title, loc="left", fontsize=9, color=TEXT_PRIMARY, pad=3)
            (line,) = ax.plot(
                [], [], color=p.color, linewidth=2, solid_joinstyle="round", solid_capstyle="round",
                drawstyle="steps-post" if p.step else "default",
            )
            (dot,) = ax.plot(
                [], [], "o", color=p.color, markersize=8, markeredgecolor=SURFACE, markeredgewidth=2, zorder=5
            )
            end_label = ax.text(0, 0, "", fontsize=9, color=TEXT_PRIMARY, va="center", ha="left", visible=False)
            vline = ax.axvline(0, color=TEXT_SECONDARY, linewidth=1, visible=False, zorder=1)
            tip = ax.annotate(
                "", xy=(0, 0), xytext=(10, 0), textcoords="offset points", fontsize=8, color=TEXT_PRIMARY,
                va="center", visible=False, zorder=10,
                bbox=dict(boxstyle="round,pad=0.4", fc=SURFACE, ec=GRID, lw=1),
            )
            if p.step and "binary" in str(p.obj_id[0]).lower():
                ax.set_yticks([0, 1])
                ax.set_yticklabels(["inactive", "active"])
            self._axes.append(ax)
            self._artists.append({"line": line, "dot": dot, "end": end_label, "vline": vline, "tip": tip})

        axes[-1].xaxis.set_major_formatter(mdates.DateFormatter("%H:%M:%S"))
        self.fig.subplots_adjust(left=0.07, right=0.93, top=0.95, bottom=0.08, hspace=0.45)
        self.refresh()

    def _fit_figure(self) -> None:
        """Keep the figure exactly the size of its Tk widget.

        On scaled Windows displays matplotlib applies the device pixel ratio
        after the first layout, which leaves the figure larger than the widget
        (right/bottom clipped). Re-fit whenever the two disagree.
        """
        widget = self.canvas.get_tk_widget()
        w, h = widget.winfo_width(), widget.winfo_height()
        if w < 10 or h < 10:
            return
        fw, fh = self.fig.get_size_inches() * self.fig.dpi
        if abs(fw - w) > 1 or abs(fh - h) > 1:
            self.fig.set_size_inches(w / self.fig.dpi, h / self.fig.dpi, forward=False)
            self.canvas.draw_idle()

    def refresh(self) -> None:
        self._update_table()
        if not HAS_MPL:
            return
        self._fit_figure()
        if not self.points:
            return
        now = datetime.now()
        span = WINDOWS.get(self.window.get())
        all_times = [t for p in self.points for t in p.times]
        if span is None:
            start = min(all_times) if all_times else now - timedelta(seconds=60)
        else:
            start = now - timedelta(seconds=span)
        end = max(now, start + timedelta(seconds=10))
        # leave room on the right for the end value label
        right = end + (end - start) * 0.06

        for ax, p, art in zip(self._axes, self.points, self._artists):
            # draw only the visible slice, decimated for long windows
            i0 = bisect.bisect_left(p.times, start)
            xs, ys = p.times[i0:], p.values[i0:]
            if len(xs) > MAX_PLOT_POINTS:
                stride = math.ceil(len(xs) / MAX_PLOT_POINTS)
                xs, ys = xs[::stride] + xs[-1:], ys[::stride] + ys[-1:]
            art["line"].set_data(xs, ys)
            visible = [v for v in p.values[i0:] if not math.isnan(v)]
            last = next(
                ((t, v) for t, v in zip(reversed(p.times), reversed(p.values)) if not math.isnan(v)), None
            )
            if last:
                art["dot"].set_data([last[0]], [last[1]])
                art["end"].set_position((last[0] + (end - start) * 0.01, last[1]))
                art["end"].set_text(self._value_text(p, last[1], with_units=False))
                art["end"].set_visible(True)
            else:
                art["dot"].set_data([], [])
                art["end"].set_visible(False)
            if visible:
                lo, hi = min(visible), max(visible)
                pad = (hi - lo) * 0.15 or max(abs(hi) * 0.05, 0.5)
                if p.step and "binary" in str(p.obj_id[0]).lower():
                    ax.set_ylim(-0.2, 1.2)
                else:
                    ax.set_ylim(lo - pad, hi + pad)
            ax.set_xlim(start, right)
        self.canvas.draw_idle()

    @staticmethod
    def _value_text(p: TrendPoint, value: float, with_units: bool = True) -> str:
        if math.isnan(value):
            return "read failed"
        if p.step and "binary" in str(p.obj_id[0]).lower():
            return "active" if value else "inactive"
        return fmt(value) + (f" {p.units}" if with_units and p.units else "")

    def _hide_hover(self) -> None:
        if not HAS_MPL:
            return
        for art in self._artists:
            art["vline"].set_visible(False)
            art["tip"].set_visible(False)
        self.canvas.draw_idle()

    def _on_hover(self, event) -> None:
        if event.inaxes not in self._axes or event.xdata is None:
            return self._hide_hover()
        x = mdates.num2date(event.xdata).replace(tzinfo=None)
        for ax, p, art in zip(self._axes, self.points, self._artists):
            art["vline"].set_xdata([x, x])
            art["vline"].set_visible(True)
            i = bisect.bisect_left(p.times, x)
            cands = [j for j in (i - 1, i) if 0 <= j < len(p.times)]
            if not cands:
                art["tip"].set_visible(False)
                continue
            j = min(cands, key=lambda k: abs((p.times[k] - x).total_seconds()))
            value = p.values[j]
            y = value if not math.isnan(value) else sum(ax.get_ylim()) / 2
            art["tip"].xy = (p.times[j], y)
            art["tip"].set_text(f"{p.times[j]:%H:%M:%S}  {self._value_text(p, value)}")
            # flip the tooltip to the left near the right edge
            x0, x1 = ax.get_xlim()
            near_right = mdates.date2num(p.times[j]) > x0 + (x1 - x0) * 0.7
            art["tip"].set_position((-10, 0) if near_right else (10, 0))
            art["tip"].set_ha("right" if near_right else "left")
            art["tip"].set_visible(True)
        self.canvas.draw_idle()

    # ------------------------------------------------------------------ #
    # table / export
    # ------------------------------------------------------------------ #

    def _update_table(self) -> None:
        existing = set(self.tree.get_children())
        wanted = []
        for p in self.points:
            iid = "|".join(p.key)
            wanted.append(iid)
            lo, hi, avg = p.stats()
            now = fmt(p.values[-1]) if p.values else "-"
            if now == "-" and p.values and p.last_raw is not None and p.times[-1] == p.last_time:
                now = str(p.last_raw)  # last read succeeded with a non-numeric value
            elif p.last_raw is not None and p.step:
                now = f"{now} ({p.last_raw})"
            if p.units and now != "-":
                now = f"{now} {p.units}"
            values = (p.label, p.address, now, fmt(lo), fmt(hi), fmt(avg), len(p.values), p.errors, p.rtt_text())
            if iid in existing:
                self.tree.item(iid, values=values)
            else:
                self.tree.insert("", tk.END, iid=iid, values=values)
        for iid in existing - set(wanted):
            self.tree.delete(iid)

    def export_csv(self) -> None:
        if not any(p.times for p in self.points):
            return messagebox.showinfo("No data", "There is no polled data to export yet")
        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv")],
            initialfile=f"bacnet_trend_{datetime.now():%Y%m%d_%H%M%S}.csv",
        )
        if not path:
            return
        rows = sorted(
            ((t, p.label, p.address, v) for p in self.points for t, v in zip(p.times, p.values)),
            key=lambda r: r[0],
        )
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow(["timestamp", "point", "address", "value"])
            for t, label, addr, v in rows:
                writer.writerow([t.isoformat(sep=" ", timespec="milliseconds"), label, addr, "" if math.isnan(v) else v])
        logger.info("Trend: exported %d rows to %s", len(rows), path)
