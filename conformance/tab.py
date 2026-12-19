"""Conformance Test tab: BTL checklist -> automated test cases with Wireshark
capture -> Test Specification / Test Procedure / Test Summary Report / Test Logs-Evidence documents.

Uses the connection of the main window (Local address / Target address /
Target device ID). After every test case the tab shows that test's steps and
a screenshot of the tool window is stored as evidence.
"""

import asyncio
import os
import subprocess
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from bacnet_client import BACnetClient, create_bacnet_app, logger

from . import __author__, docs_report, wire
from .checklist import find_checklist, load_checklist
from .engine import ALL_TESTS, DEFAULT_CONFIG, Runner, TestResult, tests_for_checklist, unresolved_safety_backups

if TYPE_CHECKING:
    from bacnet_ui import BACnetUI

TOOL_DIR = Path(__file__).resolve().parent.parent  # bacnet_test_tool
CHECK, UNCHECK = "☑", "☐"
VERDICT_COLORS = {"PASS": "#c6efce", "FAIL": "#ffc7ce", "ERROR": "#ffc7ce", "SKIP": "#ffeb9c",
                  "INCOMPLETE": "#ffeb9c",
                  "RUNNING": "#ddebf7"}


class ConformanceTab:
    def __init__(self, ui: "BACnetUI", notebook: ttk.Notebook) -> None:
        self.ui = ui
        self.frame = ttk.Frame(notebook)
        notebook.add(self.frame, text="  Conformance Test (BTL)  ")
        self.checklist_items: List[Any] = []
        self.iut_info: Dict[str, str] = {}
        self.selected: Dict[str, bool] = {t.test_id: False for t in ALL_TESTS}
        self.results: Dict[str, TestResult] = {}
        self.runner: Optional[Runner] = None
        self.run_dir: Optional[Path] = None
        self._interfaces: List[Dict[str, Any]] = []
        self._build()
        self.set_connected(False)

    # ------------------------------------------------------------------ #
    # layout
    # ------------------------------------------------------------------ #

    def _build(self) -> None:
        top = ttk.LabelFrame(self.frame, text="Test setup")
        top.pack(fill=tk.X, padx=6, pady=6)
        top.columnconfigure(1, weight=1)

        self.checklist_path = tk.StringVar()
        self.template_path = tk.StringVar(value=docs_report.find_template() or "")
        self.out_dir = tk.StringVar(value=str(TOOL_DIR / "reports"))
        self.tester = tk.StringVar(value=__author__)
        self.interface = tk.StringVar(value="auto")
        self.broadcast = tk.StringVar(value="")
        self.dcc_disable = tk.BooleanVar(value=True)
        self.dcc_initiation = tk.BooleanVar(value=True)
        self.include_screenshots = tk.BooleanVar(value=True)

        def path_row(row, label, var, command):
            ttk.Label(top, text=label).grid(row=row, column=0, sticky="w", padx=4, pady=2)
            ttk.Entry(top, textvariable=var).grid(row=row, column=1, columnspan=3, sticky="ew", padx=4)
            ttk.Button(top, text="Browse...", command=command).grid(row=row, column=4, padx=4)

        path_row(0, "BTL checklist (.docx)", self.checklist_path, self.on_browse_checklist)
        path_row(1, "Report template (.docx)", self.template_path,
                 lambda: self._browse_file(self.template_path, "Word template"))
        path_row(2, "Output folder", self.out_dir, self.on_browse_out)

        ttk.Label(top, text="Capture interface").grid(row=3, column=0, sticky="w", padx=4, pady=2)
        self.iface_box = ttk.Combobox(top, textvariable=self.interface, state="readonly")
        self.iface_box.grid(row=3, column=1, sticky="ew", padx=4)
        ttk.Button(top, text="Refresh", command=self.refresh_interfaces).grid(row=3, column=2, padx=4, sticky="w")
        ttk.Label(top, text="Tested by").grid(row=3, column=3, sticky="e", padx=4)
        ttk.Entry(top, textvariable=self.tester, width=16).grid(row=3, column=4, padx=4)

        opts = ttk.Frame(top)
        opts.grid(row=4, column=0, columnspan=5, sticky="w", padx=4, pady=(2, 4))
        ttk.Label(opts, text="DCC modes:").pack(side=tk.LEFT)
        ttk.Checkbutton(opts, text="DISABLE", variable=self.dcc_disable).pack(side=tk.LEFT, padx=4)
        ttk.Checkbutton(opts, text="DISABLE_INITIATION", variable=self.dcc_initiation).pack(side=tk.LEFT, padx=4)
        ttk.Label(opts, text="   Directed broadcast (optional):").pack(side=tk.LEFT)
        ttk.Entry(opts, textvariable=self.broadcast, width=16).pack(side=tk.LEFT, padx=4)
        ttk.Label(opts, text="e.g. 192.168.1.255", foreground="gray").pack(side=tk.LEFT)

        bar = ttk.Frame(self.frame)
        bar.pack(fill=tk.X, padx=6)
        ttk.Button(bar, text="Select supported", command=self.select_supported).pack(side=tk.LEFT)
        ttk.Button(bar, text="Select all", command=lambda: self._select_all(True)).pack(side=tk.LEFT, padx=4)
        ttk.Button(bar, text="Select none", command=lambda: self._select_all(False)).pack(side=tk.LEFT)
        ttk.Button(bar, text="Select FAIL / ERROR / INCOMPLETE / SKIP",
                   command=self.select_problem_results).pack(side=tk.LEFT, padx=4)
        ttk.Checkbutton(bar, text="Include screenshots in 04 (Test Logs / Evidence)",
                        variable=self.include_screenshots).pack(side=tk.LEFT, padx=(12, 4))

        run_bar = ttk.Frame(self.frame)
        run_bar.pack(fill=tk.X, padx=6, pady=(4, 0))
        self.btn_run = ttk.Button(run_bar, text="▶ Run selected tests", command=self.on_run)
        self.btn_run.pack(side=tk.LEFT, padx=(16, 4))
        self.btn_rerun = ttk.Button(run_bar, text="↻ Re-run into report...", command=self.on_rerun)
        self.btn_rerun.pack(side=tk.LEFT, padx=(0, 4))
        self.btn_stop = ttk.Button(run_bar, text="■ Stop", command=self.on_stop, state=tk.DISABLED)
        self.btn_stop.pack(side=tk.LEFT)
        self.btn_open = ttk.Button(run_bar, text="Open report folder", command=self.on_open, state=tk.DISABLED)
        self.btn_open.pack(side=tk.LEFT, padx=4)
        self.btn_pdf = ttk.Button(run_bar, text="Word → PDF", command=self.on_convert_pdf)
        self.btn_pdf.pack(side=tk.LEFT)
        self.retry_label = ttk.Label(run_bar, text="", foreground="#c55a11", font=("Segoe UI", 9, "bold"))
        self.retry_label.pack(side=tk.LEFT, padx=(8, 0))
        self.retrying_ids: Optional[List[str]] = None
        self.status = ttk.Label(run_bar, text="Load the BTL checklist to select the test cases", foreground="gray")
        self.status.pack(side=tk.LEFT, padx=10)
        self.progress = ttk.Progressbar(run_bar, length=160, mode="determinate")
        self.progress.pack(side=tk.RIGHT)

        split = ttk.PanedWindow(self.frame, orient=tk.VERTICAL)
        split.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)
        tree_frame = ttk.Frame(split)
        split.add(tree_frame, weight=3)
        cols = ("sel", "id", "title", "item", "result", "remarks")
        self.tree = ttk.Treeview(tree_frame, columns=cols, show="headings", selectmode="browse", height=12)
        for col, head, width, stretch in (("sel", "Run", 40, False), ("id", "Test case", 85, False),
                                          ("title", "Title", 300, True), ("item", "BTL checklist item", 280, True),
                                          ("result", "Result", 65, False), ("remarks", "Remarks", 260, True)):
            self.tree.heading(col, text=head)
            self.tree.column(col, width=width, stretch=stretch, anchor="center" if col in ("sel", "result") else "w")
        for verdict, color in VERDICT_COLORS.items():
            self.tree.tag_configure(verdict, background=color)
        scroll = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.bind("<Button-1>", self.on_tree_click)
        self.tree.bind("<Double-1>", self.on_tree_double_click)
        self.tree.bind("<<TreeviewSelect>>", self.on_tree_select)
        for t in ALL_TESTS:
            item = "; ".join(f"{s} / {o}" for s, o in t.items) or "(always run first)"
            self.tree.insert("", tk.END, iid=t.test_id, values=(UNCHECK, t.test_id, t.title, item, "", ""))
        self.selected["TC-00"] = True
        self._refresh_row("TC-00")

        detail_frame = ttk.LabelFrame(split, text="Steps of the selected test case")
        split.add(detail_frame, weight=2)
        self.detail = scrolledtext.ScrolledText(detail_frame, height=9, font=("Consolas", 9), wrap=tk.NONE)
        self.detail.pack(fill=tk.BOTH, expand=True)
        for verdict, color in VERDICT_COLORS.items():
            self.detail.tag_configure(verdict, background=color)
        self.detail.tag_configure("NOTE", background="#fff2cc")
        self.refresh_interfaces()
        default_checklist = find_checklist()
        if default_checklist:
            self.checklist_path.set(default_checklist)
            self.load_checklist_file(default_checklist, quiet=True)

    # ------------------------------------------------------------------ #
    # selection
    # ------------------------------------------------------------------ #

    def set_connected(self, connected: bool) -> None:
        running = self.runner is not None
        self.btn_run.configure(state=tk.NORMAL if connected and not running else tk.DISABLED)
        self.btn_rerun.configure(state=tk.NORMAL if connected and not running else tk.DISABLED)

    def _refresh_row(self, test_id: str) -> None:
        values = list(self.tree.item(test_id, "values"))
        values[0] = CHECK if self.selected[test_id] else UNCHECK
        result = self.results.get(test_id)
        values[4] = result.verdict if result else values[4]
        values[5] = (result.reason if result else values[5])[:200]
        self.tree.item(test_id, values=values, tags=(values[4],) if values[4] else ())

    def _select_all(self, value: bool) -> None:
        for t in ALL_TESTS:
            self.selected[t.test_id] = value or t.test_id == "TC-00"
            self._refresh_row(t.test_id)

    def select_supported(self) -> None:
        if not self.checklist_items:
            messagebox.showinfo("Checklist", "Load the BTL Functionality Checklist (.docx) first")
            return
        wanted = {t.test_id for t in tests_for_checklist(self.checklist_items)}
        for t in ALL_TESTS:
            self.selected[t.test_id] = t.test_id in wanted
            self._refresh_row(t.test_id)
        self.status.configure(text=f"{len(wanted)} test cases selected from the checklist", foreground="black")

    def select_problem_results(self) -> None:
        if self.runner is not None:
            return
        wanted = {t.test_id for t in ALL_TESTS
                  if t.test_id in self.results and
                  self.results[t.test_id].verdict in ("FAIL", "ERROR", "INCOMPLETE", "SKIP")}
        if not wanted:
            messagebox.showinfo("Select results", "No FAIL, ERROR, INCOMPLETE or SKIP results are available.")
            return
        for t in ALL_TESTS:
            self.selected[t.test_id] = t.test_id == "TC-00" or t.test_id in wanted
            self._refresh_row(t.test_id)
        self.status.configure(text=f"{len(wanted)} matching test cases selected (TC-00 required)",
                              foreground="black")

    def on_tree_click(self, event) -> None:
        if self.tree.identify_column(event.x) == "#1" and self.tree.identify_region(event.x, event.y) == "cell":
            row = self.tree.identify_row(event.y)
            if row and row != "TC-00" and self.runner is None:
                self.selected[row] = not self.selected[row]
                self._refresh_row(row)

    def on_tree_select(self, _event=None) -> None:
        sel = self.tree.selection()
        if sel:
            self.show_steps(sel[0])

    def on_tree_double_click(self, event) -> None:
        if self.tree.identify_region(event.x, event.y) != "cell":
            return
        test_id = self.tree.identify_row(event.y)
        if not test_id:
            return
        result = self.results.get(test_id)
        if not result or not result.pcap or not self.run_dir:
            messagebox.showinfo("Wireshark", f"No capture is available for {test_id}.")
            return
        capture = self.run_dir / result.pcap
        if not capture.is_file():
            messagebox.showerror("Wireshark", f"Capture file not found:\n{capture}")
            return
        try:
            subprocess.Popen([wire.find_wireshark_gui(), *wire.decode_args(), "-r", str(capture.resolve())])
        except (OSError, wire.WiresharkError) as exc:
            messagebox.showerror("Wireshark", f"Cannot open the capture:\n{exc}")

    def show_steps(self, test_id: str) -> None:
        self.detail.delete("1.0", tk.END)
        result = self.results.get(test_id)
        test = next(t for t in ALL_TESTS if t.test_id == test_id)
        self.detail.insert(tk.END, f"{test_id}  {test.title}\n")
        if not result:
            for n, line in enumerate(test.procedure, 1):
                self.detail.insert(tk.END, f"  {n}. {line}\n")
            return
        self.detail.insert(tk.END, f"Result: {result.verdict}  {result.reason}\n", result.verdict)
        if result.pcap:
            self.detail.insert(tk.END, f"Capture: {result.pcap}\n")
        for n, st in enumerate(result.steps, 1):
            self.detail.insert(tk.END, f"\n{n:>2}. ")
            self.detail.insert(tk.END, f"[{st.final}]", st.final)
            self.detail.insert(tk.END, " ")
            self.detail.insert(tk.END, f"{st.description}\n      expected: {st.expected}\n      actual:   {st.actual}\n")
            for w in st.wire:
                self.detail.insert(tk.END, f"      wire [{w.verdict}] {w.description}: {w.detail}\n")
            for note in st.notes:
                self.detail.insert(tk.END, "      ")
                self.detail.insert(tk.END, "note:", "NOTE")
                self.detail.insert(tk.END, f" {note}\n", ())

    # ------------------------------------------------------------------ #
    # files / interfaces
    # ------------------------------------------------------------------ #

    def _browse_file(self, var: tk.StringVar, title: str) -> Optional[str]:
        path = filedialog.askopenfilename(title=title, filetypes=[("Word document", "*.docx")])
        if path:
            var.set(path)
        return path or None

    def on_browse_checklist(self) -> None:
        path = self._browse_file(self.checklist_path, "BTL Functionality Checklist")
        if path:
            self.load_checklist_file(path)

    def load_checklist_file(self, path: str, quiet: bool = False) -> None:
        try:
            self.checklist_items, self.iut_info = load_checklist(path)
        except Exception as exc:
            if quiet:
                logger.warning("Cannot read the default checklist %s: %s", path, exc)
            else:
                messagebox.showerror("Checklist", f"Cannot read the checklist:\n{exc}")
            return
        template = docs_report.find_template(Path(path).parent)
        if template and not self.template_path.get():
            self.template_path.set(template)
        supported = sum(1 for i in self.checklist_items if i.supported)
        logger.info("Checklist: %d items, %d supported (%s %s)", len(self.checklist_items), supported,
                    self.iut_info.get("Vendor Name", ""), self.iut_info.get("Product Name", ""))
        self.select_supported()

    def on_browse_out(self) -> None:
        path = filedialog.askdirectory(title="Output folder", initialdir=self.out_dir.get())
        if path:
            self.out_dir.set(path)

    def refresh_interfaces(self) -> None:
        try:
            self._interfaces = wire.list_interfaces()
        except Exception as exc:
            self._interfaces = []
            logger.warning("Wireshark not available: %s", exc)
        names = ["auto", "none (no capture)"] + [
            f"{i['friendly']}  [{', '.join(a for a in i['addrs'] if '.' in a)}]" for i in self._interfaces]
        self.iface_box.configure(values=names)
        if self.interface.get() not in names:
            self.interface.set("auto")

    def _interface_name(self) -> Optional[str]:
        value = self.interface.get()
        if value == "auto":
            return None
        if value.startswith("none"):
            return ""
        for iface in self._interfaces:
            if value.startswith(str(iface["friendly"]) + "  ["):
                return str(iface["name"])
        return None

    def on_open(self) -> None:
        if self.run_dir and self.run_dir.exists():
            os.startfile(str(self.run_dir))

    def on_convert_pdf(self) -> None:
        """Convert every Word document under the Output folder to PDF (LibreOffice)."""
        from . import pdf_export

        folder = Path(self.out_dir.get())
        if not folder.is_dir():
            return messagebox.showerror("Word → PDF", f"Output folder not found:\n{folder}")
        if not pdf_export.find_soffice():
            return messagebox.showwarning("Word → PDF", pdf_export.INSTALL_HINT)
        self.btn_pdf.configure(state=tk.DISABLED, text="Converting...")
        old_status = (self.status.cget("text"), self.status.cget("foreground"))

        def show(event):
            n, total, name, eta = event
            self._show_report_progress(
                n, total, name, title="Word → PDF", status="Converting to PDF", eta=eta,
                heading="Converting the Word reports to PDF (LibreOffice). Please wait.",
                step_text=(f"File {n + 1}/{total}: {name}" if n < total else f"Done: {total} file(s)"))

        def report(n, total, name, eta):  # worker thread -> UI thread
            self.ui.events.put(("call", show, (n, total, name, eta)))

        async def job():
            try:
                return await asyncio.to_thread(pdf_export.convert_folder, folder, report)
            except Exception as exc:
                return exc

        def done(result):
            self._close_report_progress()
            self.status.configure(text=old_status[0], foreground=old_status[1])
            self.btn_pdf.configure(state=tk.NORMAL, text="Word → PDF")
            if isinstance(result, Exception):
                return messagebox.showerror("Word → PDF", f"{folder}\n\n{result}")
            converted, current = result
            messagebox.showinfo("Word → PDF", f"{folder}\n\n{len(converted)} converted, "
                                              f"{len(current)} already up to date")

        self.ui.run_async(job(), done)

    # ------------------------------------------------------------------ #
    # run
    # ------------------------------------------------------------------ #

    def on_rerun(self) -> None:
        """Run the selected test cases again and merge them into an earlier report folder."""
        if self.ui.client is None:
            messagebox.showwarning("Not connected", "Press Start in the Connection bar first")
            return
        start = self.run_dir if self.run_dir and self.run_dir.exists() else Path(self.out_dir.get())
        folder = filedialog.askdirectory(title="Report folder of the earlier run (contains results.json)",
                                         initialdir=str(start))
        if not folder:
            return
        folder = Path(folder)
        if not (folder / "results.json").is_file():
            messagebox.showerror("Re-run", f"{folder}\n\nhas no results.json - choose the folder of an earlier run")
            return
        self.on_run(merge_into=folder)

    def on_run(self, merge_into: Optional[Path] = None) -> None:
        if self.ui.client is None:
            messagebox.showwarning("Not connected", "Press Start in the Connection bar first")
            return
        target = self.ui._require_target()
        if not target:
            return
        tests = [t for t in ALL_TESTS if self.selected[t.test_id]]
        modes = [m for m, v in (("disable", self.dcc_disable.get()), ("disableInitiation", self.dcc_initiation.get())) if v]
        if any(t.test_id.startswith("TC-DCC") for t in tests) and not modes:
            messagebox.showwarning("DCC", "Select at least one DCC mode")
            return
        device_id = self.ui.target_id.get().strip()
        notice = ("The tests WRITE properties of the IUT (restoration is attempted) and send "
                  "DeviceCommunicationControl DISABLE.\n\n"
                  "DCC's original communication state cannot be read; tests send ENABLE afterwards.\n"
                  "If restoration cannot be verified, testing stops and manual recovery is required.\n\n"
                  f"IUT: {target}\nTest cases: {len(tests)}\n\nDo not use the other tabs while the test runs.\n\nStart?")
        if merge_into:
            others = [t.test_id for t in tests if t.test_id != "TC-00"]
            notice = (f"Re-run {', '.join(others) or 'TC-00'} (+ TC-00 prerequisite) and merge the results into\n"
                      f"{merge_into}\n\nThe earlier results of these test cases are replaced and the four "
                      "documents are regenerated.\n\n" + notice)
        if not messagebox.askokcancel("Run conformance tests", notice):
            return
        self.run_dir = merge_into or Path(self.out_dir.get()) / time.strftime("%Y%m%d_%H%M%S")
        prior_warnings = unresolved_safety_backups(self.run_dir, target)
        if prior_warnings:
            detail = "\n".join(prior_warnings[:10])
            if len(prior_warnings) > 10:
                detail += f"\n... and {len(prior_warnings) - 10} more"
            if not messagebox.askokcancel(
                    "Unresolved safety backup",
                    "A previous run may have left the device in an unverified state:\n\n" + detail +
                    "\n\nContinue only after you have manually checked and restored the device. "
                    "Confirm that you have done so?"):
                return
        config = {"tester": self.tester.get().strip(), "broadcast": self.broadcast.get().strip(),
                  "dcc_modes": modes or DEFAULT_CONFIG["dcc_modes"]}
        self.results = {}
        self.retrying_ids = None
        self.retry_label.configure(text="")
        for t in ALL_TESTS:
            values = list(self.tree.item(t.test_id, "values"))
            values[4] = values[5] = ""
            self.tree.item(t.test_id, values=values, tags=())
        self.runner = Runner(
            self.ui.client, target, self.run_dir, checklist=self.checklist_items, iut_info=self.iut_info,
            config=config, device_id=int(device_id) if device_id.isdigit() else None,
            interface=self._interface_name(), local_address=self.ui.local_address(),
            template=self.template_path.get().strip() or None,
            checklist_path=self.checklist_path.get().strip() or None,
            on_progress=self._progress_from_worker, screenshot=self._screenshot_from_worker,
            merge=merge_into is not None, acknowledge_safety=bool(prior_warnings),
            include_screenshots=self.include_screenshots.get())
        self.progress.configure(maximum=len(tests), value=0)
        self.btn_run.configure(state=tk.DISABLED)
        self.btn_rerun.configure(state=tk.DISABLED)
        self.btn_stop.configure(state=tk.NORMAL)
        self.btn_open.configure(state=tk.NORMAL)
        self.status.configure(text="Running...", foreground="blue")
        runner = self.runner

        async def job():
            try:
                return await self._run_with_recovery(runner, tests, self.ui.connection_config)
            except Exception as exc:  # keep the tab usable
                logger.exception("Conformance run failed")
                return ({"overall": "ERROR", "counts": {}, "documents_error": str(exc)}, self.ui.client)

        def done(result):
            summary, client = result
            self.ui.client = client
            if client is None:
                self.ui.connection_config = None
            self.ui._set_connected(client is not None)
            self._finished(summary)

        self.ui.run_async(job(), done)

    async def _run_with_recovery(self, runner: Runner, tests, connection_config):
        """Retry failed cases once using a new client and merge into the original report."""
        original = await runner.run(tests)
        client = runner.ctx.client
        failed_ids = {r.test_id for r in runner.results if r.verdict in ("FAIL", "ERROR")}
        pending = [r for r in runner.ctx.safety_records
                   if r.get("status") in ("pending", "unverified") or
                   str(r.get("status", "")).startswith("not restored")]
        if (original.get("overall") not in ("FAIL", "ERROR") or not failed_ids or
                runner.ctx.stop_requested or runner.ctx.safety_warnings or pending):
            return original, client
        if not connection_config:
            original["restart_error"] = "The original connection settings are unavailable."
            return original, client

        local_address, local_id = connection_config
        logger.warning("Conformance test failed; restarting BACnet client before one retry.")
        try:
            old_client = client
            client = None
            old_client.close()
            await asyncio.sleep(0.25)
            client = BACnetClient(await create_bacnet_app(local_address=local_address, device_id=local_id))
        except Exception as exc:
            logger.exception("BACnet client restart failed")
            original["restart_error"] = str(exc)
            return original, client
        if runner.ctx.stop_requested:
            original["restart_error"] = "The retry was cancelled after the client restart."
            return original, client

        try:
            retry = Runner(
                client, runner.ctx.iut, runner.out, checklist=runner.ctx.checklist, iut_info=runner.iut_info,
                config=runner.ctx.cfg, device_id=runner.ctx.device_id, interface=runner.interface,
                local_address=local_address, template=runner.template, checklist_path=runner.checklist_path,
                on_progress=runner.on_progress, screenshot=runner.screenshot, merge=True, record_aborted=True,
                include_screenshots=getattr(runner, "include_screenshots", True))
            self.runner = retry
            self.run_dir = runner.out
            if runner.ctx.stop_requested:
                original["restart_error"] = "The retry was cancelled after the client restart."
                return original, client
            blocked_ids = {r.test_id for r in runner.results
                           if r.verdict == "SKIP" and
                           getattr(r, "reason", "").startswith("TC-00 did not complete the property scan")}
            retry_tests = [t for t in tests if t.test_id in failed_ids | blocked_ids]
            self.retrying_ids = sorted(failed_ids)
            logger.warning("Retrying %s and merging into %s; earlier results are retained in the history.",
                           ", ".join(sorted(failed_ids)), runner.out)
            retried = await retry.run(retry_tests)
            retried["automatic_retry"] = {"original_report": str(runner.out), "original_overall": original.get("overall"),
                                          "failed_tests": sorted(failed_ids), "retry_report": str(runner.out)}
            return retried, client
        except Exception as exc:
            logger.exception("Automatic conformance retry failed")
            original["restart_error"] = f"Client restarted, but automatic retry failed: {exc}"
            return original, client

    def on_stop(self) -> None:
        if self.runner:
            self.runner.stop()
            self.status.configure(text="Stopping after the current step...", foreground="orange")

    # called on the BACnet thread -> hand over to the UI thread
    def _progress_from_worker(self, kind: str, data: Any) -> None:
        self.ui.events.put(("call", self._progress, (kind, data)))

    def _progress(self, event) -> None:
        kind, (n, total, obj) = event
        if kind == "report":
            self._show_report_progress(n, total, obj)
            return
        if kind == "start":
            self._close_report_progress()  # an automatic retry starts after the first report
            if self.retrying_ids:
                self.retry_label.configure(
                    text=f"↻ 2nd run (auto retry of FAIL/ERROR): {', '.join(self.retrying_ids)}")
            values = list(self.tree.item(obj.test_id, "values"))
            values[4] = "RUNNING"
            self.tree.item(obj.test_id, values=values, tags=("RUNNING",))
            self.tree.see(obj.test_id)
            self.status.configure(text=f"[{n}/{total}] {obj.test_id} {obj.title}", foreground="blue")
        else:
            self.results[obj.test_id] = obj
            self._refresh_row(obj.test_id)
            self.progress.configure(value=n)

    def _show_report_progress(self, n: int, total: int, label: str,
                              title: str = "Conformance test finished - generating reports",
                              heading: str = "All test cases are finished. Please wait while the reports are generated.",
                              step_text: Optional[str] = None, status: str = "Generating reports",
                              eta: Optional[float] = None) -> None:
        """Modal progress dialog (report generation after a run, or Word → PDF conversion)."""
        dlg = getattr(self, "_report_dlg", None)
        if dlg is None or not dlg["win"].winfo_exists():
            root = self.ui.root
            win = tk.Toplevel(root)
            win.title(title)
            win.transient(root)
            win.resizable(False, False)
            win.protocol("WM_DELETE_WINDOW", lambda: None)  # closes by itself when the work is done
            body = ttk.Frame(win, padding=16)
            body.pack(fill=tk.BOTH, expand=True)
            ttk.Label(body, text=heading, font=("Segoe UI", 10, "bold")).pack(anchor=tk.W)
            step = ttk.Label(body, width=60)
            step.pack(anchor=tk.W, pady=(10, 4))
            bar = ttk.Progressbar(body, length=420, mode="determinate")
            bar.pack(fill=tk.X)
            row = ttk.Frame(body)
            row.pack(fill=tk.X, pady=(4, 0))
            eta_label = ttk.Label(row, foreground="gray")
            eta_label.pack(side=tk.LEFT)
            pct = ttk.Label(row)
            pct.pack(side=tk.RIGHT)
            win.update_idletasks()
            x = root.winfo_rootx() + (root.winfo_width() - win.winfo_width()) // 2
            y = root.winfo_rooty() + (root.winfo_height() - win.winfo_height()) // 3
            win.geometry(f"+{max(x, 0)}+{max(y, 0)}")
            try:
                win.grab_set()
            except tk.TclError:
                pass
            dlg = self._report_dlg = {"win": win, "step": step, "bar": bar, "pct": pct, "eta": eta_label,
                                      "deadline": None, "estimate": None}
        dlg["bar"].configure(maximum=max(total, 1), value=n)
        dlg["pct"].configure(text=f"{round(n * 100 / total) if total else 100}%")
        dlg["step"].configure(text=step_text or f"Step {n}/{total}: {label}")
        self.status.configure(text=f"{status}: {label}", foreground="blue")
        if eta is not None:
            if dlg["estimate"] is None:
                dlg["estimate"] = eta
            ticking = dlg["deadline"] is not None
            dlg["deadline"] = time.monotonic() + eta
            if not ticking:
                self._tick_eta()

    def _tick_eta(self) -> None:
        """Count the estimated remaining time down every second between progress events."""
        dlg = getattr(self, "_report_dlg", None)
        if dlg is None or not dlg["win"].winfo_exists() or dlg["deadline"] is None:
            return
        left = dlg["deadline"] - time.monotonic()
        total = f"estimated total ~{self._duration(dlg['estimate'])}"
        dlg["eta"].configure(text=f"About {self._duration(left)} remaining ({total})" if left >= 1
                             else f"Almost done... ({total})")
        dlg["win"].after(1000, self._tick_eta)

    @staticmethod
    def _duration(seconds: float) -> str:
        seconds = max(int(round(seconds)), 1)
        return f"{seconds // 60} min {seconds % 60:02d} s" if seconds >= 60 else f"{seconds} s"

    def _close_report_progress(self) -> None:
        dlg, self._report_dlg = getattr(self, "_report_dlg", None), None
        if dlg and dlg["win"].winfo_exists():
            try:
                dlg["win"].grab_release()
            except tk.TclError:
                pass
            dlg["win"].destroy()

    def _screenshot_from_worker(self, path: Path) -> Optional[Path]:
        done = threading.Event()
        box: Dict[str, Optional[Path]] = {"path": None}
        test_id = path.stem.split("_rerun_")[0]

        def grab(_):
            try:
                if test_id in self.results:
                    self.tree.selection_set(test_id)
                    self.tree.see(test_id)
                    self.show_steps(test_id)
                self.ui.notebook.select(self.frame)
                root = self.ui.root
                root.update()
                from PIL import ImageGrab

                try:  # the window itself (independent of DPI scaling and position)
                    image = ImageGrab.grab(window=int(root.wm_frame(), 16))
                except Exception:
                    x, y = root.winfo_rootx(), root.winfo_rooty()
                    image = ImageGrab.grab(bbox=(x, y, x + root.winfo_width(), y + root.winfo_height()),
                                           all_screens=True)
                path.parent.mkdir(parents=True, exist_ok=True)
                image.save(path)
                box["path"] = path
            except Exception as exc:
                logger.warning("Screenshot failed: %s", exc)
            finally:
                done.set()

        self.ui.events.put(("call", grab, None))
        done.wait(10)
        return box["path"]

    def _finished(self, summary: Dict[str, Any]) -> None:
        self._close_report_progress()
        retry = summary.get("automatic_retry")
        if retry:
            self.retry_label.configure(
                text=f"↻ 2nd run: {', '.join(retry['failed_tests'])} re-tested after "
                     f"1st run {retry['original_overall']} → now {summary.get('overall')}")
        elif self.retrying_ids:
            self.retry_label.configure(text=f"↻ 2nd run of {', '.join(self.retrying_ids)} did not complete")
        self.retrying_ids = None
        self.runner = None
        self.btn_stop.configure(state=tk.DISABLED)
        self.set_connected(self.ui.client is not None)
        counts = summary.get("counts", {})
        text = f"Overall {summary.get('overall')}  " + "  ".join(f"{k}: {v}" for k, v in counts.items())
        self.status.configure(text=text, foreground="green" if summary.get("overall") == "PASS" else "red")
        docs = summary.get("documents", {})
        message = text + f"\n\nOutput folder:\n{self.run_dir}\n\n" + "\n".join(Path(p).name for p in docs.values())
        if summary.get("documents_error"):
            message += f"\n\nDocument generation failed: {summary['documents_error']}"
        if summary.get("retry_warning"):
            message += f"\n\nRetry warning: {summary['retry_warning']}"
        if summary.get("automatic_retry"):
            retry = summary["automatic_retry"]
            message += (f"\n\nAutomatic retry of: {', '.join(retry['failed_tests'])}"
                        f"\nOriginal result: {retry['original_overall']}"
                        f"\nMerged report: {retry['original_report']}")
        if summary.get("restart_error"):
            message += f"\n\nClient restart / retry: {summary['restart_error']}"
        if summary.get("wire_note"):
            message += f"\n\nWireshark: {summary['wire_note']}"
        if summary.get("safety_warnings"):
            message += ("\n\nSAFETY WARNING: restoration could not be verified. "
                        "Inspect the device and the safety backup before continuing:\n"
                        + "\n".join(summary["safety_warnings"]))
            messagebox.showerror("Conformance test stopped - safety warning", message)
        elif summary.get("restart_error") or summary.get("retry_warning"):
            messagebox.showwarning("Conformance test finished - retry unavailable", message)
        else:
            messagebox.showinfo("Conformance test finished", message)
