"""Convert the generated .docx reports to PDF with LibreOffice (no Microsoft Word needed).

LibreOffice is located via the BACNET_SOFFICE environment variable, PATH or the
default Windows install folders. Convert every Word file under a folder:
    python -m conformance.pdf_export <folder>
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Tuple

PDF_KINDS = ("specification", "procedure", "summary", "evidence")
TIMING_FILE = "pdf_timing.json"
DEFAULT_TIMING = {"startup": 8.0, "per_file": 3.5}  # seconds, refined by every conversion
INSTALL_HINT = ("LibreOffice not found - Word to PDF conversion is unavailable.\n"
                "Install it (free): winget install TheDocumentFoundation.LibreOffice\n"
                "or download from https://www.libreoffice.org/download/\n"
                "or set BACNET_SOFFICE to the full path of soffice.exe")
_CANDIDATES = (
    r"C:\Program Files\LibreOffice\program\soffice.exe",
    r"C:\Program Files (x86)\LibreOffice\program\soffice.exe",
)


def find_soffice() -> Optional[str]:
    env = os.environ.get("BACNET_SOFFICE")
    if env and Path(env).is_file():
        return env
    found = shutil.which("soffice") or shutil.which("soffice.exe")
    if found:
        return found
    return next((c for c in _CANDIDATES if Path(c).is_file()), None)


def _app_dir() -> Path:
    return Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()) / "BACnetTestTool"


def _load_timing() -> Dict[str, float]:
    timing = dict(DEFAULT_TIMING)
    try:
        saved = json.loads((_app_dir() / TIMING_FILE).read_text(encoding="utf-8"))
        timing.update({k: float(saved[k]) for k in DEFAULT_TIMING if k in saved and float(saved[k]) > 0})
    except (OSError, ValueError, TypeError):
        pass
    return timing


def _save_timing(startup: Optional[float], per_file: Optional[float]) -> None:
    """Moving average of the measured LibreOffice start-up and per-file times."""
    timing = _load_timing()
    for key, measured in (("startup", startup), ("per_file", per_file)):
        if measured and measured > 0:
            timing[key] = round(timing[key] * 0.5 + measured * 0.5, 2)
    try:
        _app_dir().mkdir(parents=True, exist_ok=True)
        (_app_dir() / TIMING_FILE).write_text(json.dumps(timing), encoding="utf-8")
    except OSError:
        pass


def estimate_seconds(files: int, batches: int = 1) -> float:
    """Expected conversion time: one LibreOffice start per batch plus a per-file time."""
    timing = _load_timing()
    return batches * timing["startup"] + files * timing["per_file"]


def _soffice(cmd: List[str], timeout: float, on_file: Callable[[], None]) -> Tuple[int, str]:
    """Run LibreOffice; on_file() is called for every 'convert ...' line it prints (one per document)."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            errors="replace", creationflags=flags)
    timer = threading.Timer(timeout, proc.kill)
    timer.start()
    output = []
    try:
        for line in proc.stdout:
            output.append(line)
            if line.startswith("convert "):
                on_file()
        proc.wait()
    finally:
        timer.cancel()
    return proc.returncode, "".join(output)


def convert(paths: Iterable[str], out_dir: Optional[Path] = None, timeout: float = 600,
            on_file: Optional[Callable[[], None]] = None) -> Dict[str, str]:
    """Convert .docx files to PDF in one LibreOffice run; returns {docx path: pdf path}.

    on_file() is called as each document is converted. Raises RuntimeError on failure."""
    sources = [Path(p) for p in paths]
    if not sources:
        return {}
    soffice = find_soffice()
    if not soffice:
        raise RuntimeError(INSTALL_HINT)
    out = Path(out_dir) if out_dir else sources[0].parent
    out.mkdir(parents=True, exist_ok=True)

    def run(profile: Path) -> Tuple[int, str]:
        cmd = [soffice, f"-env:UserInstallation={profile.as_uri()}", "--headless", "--norestore",
               "--convert-to", "pdf", "--outdir", str(out)] + [str(s) for s in sources]
        stamps: List[float] = []
        t0 = time.monotonic()

        def seen() -> None:
            stamps.append(time.monotonic())
            if on_file:
                on_file()

        code, output = _soffice(cmd, timeout, seen)
        if stamps and len(stamps) == len(sources):  # each line is printed when a document is done
            n = len(stamps)
            per_file = (stamps[-1] - stamps[0]) / (n - 1) if n > 1 else None
            startup = (time.monotonic() - t0) - n * (per_file or _load_timing()["per_file"])
            _save_timing(startup if startup > 0 else None, per_file)
        return code, output

    def collect() -> Tuple[Dict[str, str], List[str]]:
        done, missing = {}, []
        for src in sources:
            pdf = out / f"{src.stem}.pdf"
            if pdf.is_file() and pdf.stat().st_mtime >= src.stat().st_mtime - 1:
                done[str(src)] = str(pdf)
            else:
                missing.append(src.name)
        return done, missing

    # A private, reused profile lets conversion run while another LibreOffice window is open and
    # starts much faster than a fresh profile; a throw-away profile is the fallback.
    code, output = run(_app_dir() / "soffice_profile")
    results, missing = collect()
    if missing:
        with tempfile.TemporaryDirectory(prefix="bacnet_soffice_") as profile:
            code, output = run(Path(profile))
        results, missing = collect()
    if missing:
        detail = output.strip()
        raise RuntimeError(f"PDF conversion failed for {', '.join(missing)} (exit {code}) {detail}".strip())
    return results


def export_documents(docs: Dict[str, str]) -> Dict[str, str]:
    """PDFs of the generated reports, keyed like docs (e.g. 'summary')."""
    selected = {kind: docs[kind] for kind in PDF_KINDS if kind in docs}
    converted = convert(selected.values())
    return {kind: converted[str(Path(path))] for kind, path in selected.items()}


def convert_folder(folder: Path, on_progress: Optional[Callable[[int, int, str, float], None]] = None
                   ) -> Tuple[List[str], List[str]]:
    """Convert every .docx under folder (recursively) whose PDF is missing or older.

    One LibreOffice run per sub-folder (reports of different runs share file names).
    on_progress(done, total, next file name, estimated seconds remaining) follows each document.
    Returns (converted pdf paths, up-to-date docx paths)."""
    pending: Dict[Path, List[Path]] = {}
    current: List[str] = []
    for src in sorted(Path(folder).rglob("*.docx")):
        if src.name.startswith("~$"):  # Word lock files
            continue
        pdf = src.with_suffix(".pdf")
        if pdf.is_file() and pdf.stat().st_mtime >= src.stat().st_mtime:
            current.append(str(src))
        else:
            pending.setdefault(src.parent, []).append(src)
    report = on_progress or (lambda done, total, name, eta: None)
    order = [src for sources in pending.values() for src in sources]
    total, timing = len(order), _load_timing()
    state = {"done": 0, "batches_left": len(pending)}

    def eta() -> float:
        return (total - state["done"]) * timing["per_file"] + state["batches_left"] * timing["startup"]

    converted: List[str] = []
    for parent, sources in pending.items():
        report(state["done"], total, sources[0].name, eta())
        state["batches_left"] -= 1
        end = state["done"] + len(sources)

        def file_done() -> None:
            state["done"] = min(state["done"] + 1, end)  # the fallback re-run must not overshoot
            if state["done"] < total:
                report(state["done"], total, order[state["done"]].name, eta())

        converted.extend(convert(sources, parent, on_file=file_done).values())
        state["done"] = end
    report(total, total, "Done", 0.0)
    return converted, current


if __name__ == "__main__":
    done, skipped = convert_folder(Path(sys.argv[1]), lambda n, total, name, eta: print(
        f"[{n}/{total}] {name}  (about {eta:.0f} s remaining)", flush=True))
    print("\n".join(done))
    print(f"{len(done)} converted, {len(skipped)} already up to date")
