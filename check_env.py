"""BACnet Test Tool environment check / install / launch.

    python check_env.py             check (exit 0=OK, 1=warnings only, 2=required item failed,
                                    3=only optional packages missing)
    python check_env.py --install   install / update packages that do not match
    python check_env.py --launch    start the UI with pythonw (no console window)
                                    add --wait to return only when the UI is closed

Version requirements live in REQUIREMENTS below; requirements.txt mirrors them.
"""

import importlib
import os
import re
import socket
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

# ---------------------------------------------------------------- requirements
PYTHON_MIN = (3, 9)
PYTHON_TESTED = "3.12"

REQUIREMENTS = [
    # name, import name, minimum, tested, required, pip spec (tested), fallback spec
    # bacnet_client uses bacpypes3 internals, so the minimum is the tested version.
    ("bacpypes3", "bacpypes3", "0.1.0", "0.1.0", True, "bacpypes3==0.1.0", None),
    # only the trend tab needs it; falls back to >= minimum when the tested version has no wheel
    ("matplotlib", "matplotlib", "3.5", "3.10.8", False, "matplotlib==3.10.8", "matplotlib>=3.5"),
    # only the conformance tab needs it (Word test documents)
    ("python-docx", "docx", "1.1", "1.2.0", False, "python-docx==1.2.0", "python-docx>=1.1"),
]

PROJECT_FILES = ["bacnet_ui.py", "bacnet_client.py", "rw_tab.py", "trend_tab.py", "ui_common.py",
                 "conformance/__init__.py", "conformance/tab.py", "conformance/engine.py",
                 "conformance/checklist.py", "conformance/wire.py", "conformance/docs_report.py"]
ASSET_FILES = ["assets/logo.png", "assets/mark.png", "assets/app.ico"]
BACNET_PORT = 47808

OK, WARN, FAIL = "OK", "WARN", "FAIL"
MARK = {OK: "[ OK ]", WARN: "[WARN]", FAIL: "[FAIL]"}


def pad(text: str, width: int) -> str:
    """ljust by console display width (CJK characters take two columns)."""
    import unicodedata

    shown = sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)
    return text + " " * max(0, width - shown)


def vtuple(text: str):
    return tuple(int(x) for x in re.findall(r"\d+", text)[:4])


def installed_version(dist: str):
    try:
        from importlib.metadata import PackageNotFoundError, version
    except ImportError:  # pragma: no cover - Python < 3.8
        return None
    try:
        return version(dist)
    except PackageNotFoundError:
        return None


# ---------------------------------------------------------------- checks


def check_python(results):
    current = ".".join(map(str, sys.version_info[:3]))
    bits = "64-bit" if sys.maxsize > 2**32 else "32-bit"
    detail = f"{current} ({bits})  {sys.executable}"
    if sys.version_info[:2] < PYTHON_MIN:
        need = ".".join(map(str, PYTHON_MIN))
        results.append((FAIL, "Python", detail, f"Python >= {need} is required, install it from https://www.python.org"))
    elif ".".join(map(str, sys.version_info[:2])) != PYTHON_TESTED:
        results.append((WARN, "Python", detail, f"tested with {PYTHON_TESTED}, other versions should work"))
    else:
        results.append((OK, "Python", detail, ""))


def check_venv(results):
    in_venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix)
    if in_venv:
        results.append((OK, "Environment", f"venv  {sys.prefix}", ""))
    else:
        results.append((WARN, "Environment", "system Python (not a venv)", "start with run_bacnet_tool.bat, it creates .venv automatically"))


def check_tkinter(results):
    try:
        import tkinter

        results.append((OK, "tkinter", f"Tk {tkinter.TkVersion}", ""))
    except Exception as exc:
        results.append((FAIL, "tkinter", str(exc), "reinstall Python with 'tcl/tk and IDLE' ticked"))


def check_packages(results):
    for name, _module, minimum, tested, required, _spec, _fallback in REQUIREMENTS:
        version = installed_version(name)
        level_missing = FAIL if required else WARN
        if version is None:
            used_by = "the conformance tab" if name == "python-docx" else "the trend tab"
            hint = "not installed" + ("" if required else f" (only {used_by} needs it)")
            results.append((level_missing, name, "-", hint))
        elif vtuple(version) < vtuple(minimum):
            results.append((level_missing, name, version, f"too old, >= {minimum} required"))
        elif vtuple(version) != vtuple(tested):
            results.append((WARN, name, version, f"tested with {tested}; install {tested} if something misbehaves"))
        else:
            results.append((OK, name, version, ""))


def check_files(results):
    missing = [f for f in PROJECT_FILES if not (HERE / f).is_file()]
    if missing:
        results.append((FAIL, "Program files", "missing: " + ", ".join(missing), "incomplete copy, copy the whole folder again"))
    else:
        results.append((OK, "Program files", f"all {len(PROJECT_FILES)} present", ""))


def check_assets(results):
    missing = [f for f in ASSET_FILES if not (HERE / f).is_file()]
    if missing:
        results.append((WARN, "Logo assets", "missing: " + ", ".join(missing),
                        "the UI runs without the Delta logo; rebuild with: python assets/make_assets.py"))
    else:
        results.append((OK, "Logo assets", f"all {len(ASSET_FILES)} present", ""))


def check_import(results):
    """Import the client to catch bacpypes3 API changes early."""
    if any(r[0] == FAIL and r[1] in ("bacpypes3", "Program files") for r in results):
        return
    sys.path.insert(0, str(HERE))
    try:
        client = importlib.import_module("bacnet_client")
        from bacpypes3.app import Application

        needed = ["who_is", "who_has", "read_property", "read_property_multiple", "request"]
        lacking = [n for n in needed if not hasattr(Application, n)]
        if lacking:
            raise ImportError("bacpypes3 lacks " + ", ".join(lacking))
        for attr in ("BACnetClient", "create_bacnet_app", "CustomBACnetApp"):
            getattr(client, attr)
        results.append((OK, "bacnet_client import", "API compatible", ""))
    except Exception as exc:
        results.append((FAIL, "bacnet_client import", f"{type(exc).__name__}: {exc}", "incompatible bacpypes3, run the install"))


def check_port(results):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind(("", BACNET_PORT))
        results.append((OK, f"UDP {BACNET_PORT}", "free", ""))
    except OSError:
        results.append(
            (WARN, f"UDP {BACNET_PORT}", "in use by another program",
             "close other BACnet software (e.g. YABE) or use another port in the UI local address (e.g. .../24:47809)")
        )
    finally:
        sock.close()


def check_libreoffice(results):
    """Optional: Word -> PDF conversion of the conformance reports."""
    sys.path.insert(0, str(HERE))
    try:
        from conformance.pdf_export import find_soffice
        soffice = find_soffice()
    except Exception:
        soffice = None
    if soffice:
        results.append((OK, "LibreOffice", soffice, ""))
    else:
        results.append((WARN, "LibreOffice", "not installed",
                        "Word -> PDF is unavailable (reports stay .docx). Install (free): "
                        "winget install TheDocumentFoundation.LibreOffice  "
                        "or https://www.libreoffice.org/download/"))


def run_checks():
    results = []
    check_python(results)
    check_venv(results)
    check_tkinter(results)
    check_packages(results)
    check_files(results)
    check_assets(results)
    check_import(results)
    check_port(results)
    check_libreoffice(results)
    return results


def print_report(results) -> int:
    print("=" * 72)
    print(" BACnet Test Tool - environment check")
    print("=" * 72)
    for level, name, detail, hint in results:
        print(f" {MARK[level]} {pad(name, 20)} {detail}")
        if hint:
            print(f"        -> {hint}")
    print("-" * 72)
    if any(r[0] == FAIL for r in results):
        print(" Result: a required item failed, the tool cannot start")
        return 2
    optional = {r[0] for r in REQUIREMENTS if not r[4]}
    if any(r[0] == WARN and r[1] in optional and r[3].startswith(("not installed", "too old")) for r in results):
        print(" Result: ready, but optional packages are missing")
        return 3
    if any(r[0] == WARN for r in results):
        print(" Result: ready (with warnings)")
        return 1
    print(" Result: all checks passed")
    return 0


# ---------------------------------------------------------------- actions


def install() -> int:
    """Install every package that is missing / too old into the current interpreter."""
    todo = []
    for name, _module, minimum, _tested, _required, spec, fallback in REQUIREMENTS:
        version = installed_version(name)
        if version is None or vtuple(version) < vtuple(minimum):
            todo.append((spec, fallback))
    if not todo:
        # versions look fine but bacnet_client failed to import -> reinstall tested bacpypes3
        todo = [(r[5], r[6]) for r in REQUIREMENTS if r[4]]
    pip = [sys.executable, "-m", "pip", "install", "--disable-pip-version-check"]
    failed = 0
    for spec, fallback in todo:
        print()
        print(f">>> pip install {spec}")
        code = subprocess.call(pip + [spec])
        if code != 0 and fallback:
            print()
            print(f">>> {spec} failed, trying {fallback}")
            code = subprocess.call(pip + [fallback])
        failed += code != 0
    if failed:
        print()
        print("Install failed. If your network needs a proxy, set it first and run again:")
        print("    set HTTPS_PROXY=http://<proxy>:<port>")
    return 1 if failed else 0


def launch() -> int:
    """Start the UI without a console window; stderr goes to logs/ui_console.log."""
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    exe = str(pythonw if pythonw.is_file() else sys.executable)
    log_dir = HERE / "logs"
    log_dir.mkdir(exist_ok=True)
    log = open(log_dir / "ui_console.log", "a", encoding="utf-8")
    flags = 0
    startupinfo = None
    if os.name == "nt":
        flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
        # always show the window, even if this launcher was started hidden
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = 1  # SW_SHOWNORMAL
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    proc = subprocess.Popen(
        [exe, str(HERE / "bacnet_ui.py")],
        cwd=str(HERE), stdout=log, stderr=log, stdin=subprocess.DEVNULL,
        creationflags=flags, env=env, close_fds=True, startupinfo=startupinfo,
    )
    print(f"BACnet Test Tool started  (log: {log_dir / 'ui_console.log'})")
    if "--wait" in sys.argv:
        print("This window closes when the tool is closed.")
        try:
            proc.wait()
        except KeyboardInterrupt:  # Ctrl+C closes only this window, the tool keeps running
            pass
    return 0


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    if "--install" in sys.argv:
        return install()
    if "--launch" in sys.argv:
        return launch()
    return print_report(run_checks())


if __name__ == "__main__":
    sys.exit(main())
