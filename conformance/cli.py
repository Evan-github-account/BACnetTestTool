"""Command line BTL conformance pre-test (run from the bacnet_test_tool folder,
or use conformance\run_conformance.bat).

    python -m conformance --checklist "Test Specification (BTL Functionality Checklist-27.0).docx" ^
        --iut 192.168.1.170:47808 --local 192.168.1.150/24 --tester Evan.Su

    python -m conformance --list                  show all test cases
    python -m conformance ... --tests TC-AI-01,TC-RP-01   run selected cases (TC-00 always runs)
    python -m conformance ... --skip TC-DCC-03            skip the 1-minute DCC duration test
    python -m conformance ... --tests TC-DOB-01 --merge reports61203_140014
                                                  re-run test cases and merge them into an earlier report

Output (folder bacnet_test_tool/reports/<date>_<time>/):
    01_Test_Specification.docx (+ 01a_BTL_Checklist.docx, copy of --checklist), 02_Test_Procedure.docx,
    03_Test_Summary_Report.docx, 04_Test_Logs_Evidence.docx,
    pcap/session.pcapng + one .pcapng per test case, logs/tool_log.txt, results.json
"""

import argparse
import sys
import time
from pathlib import Path

from bacnet_client import BACnetClient, create_bacnet_app, logger

from . import docs_report
from . import __version__
from .checklist import DEFAULT_CHECKLIST_NAME, find_checklist, load_checklist
from .engine import ALL_TESTS, DEFAULT_CONFIG, Runner, tests_for_checklist

TOOL_DIR = Path(__file__).resolve().parent.parent  # bacnet_test_tool


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"BACnet Test Tool {__version__}")
    p.add_argument("--checklist", default=find_checklist(),
                   help="BTL Functionality Checklist .docx (selects the test cases; "
                        "default: conformance/checklists/" + DEFAULT_CHECKLIST_NAME + ")")
    p.add_argument("--no-checklist", action="store_true", help="ignore the checklist and run all test cases")
    p.add_argument("--iut", help="IUT address ip[:port]")
    p.add_argument("--device-id", type=int, help="IUT device instance (default: from I-Am)")
    p.add_argument("--local", default="0.0.0.0", help="local BACnet address IP/mask[:port]")
    p.add_argument("--local-id", type=int, default=599, help="local device instance")
    p.add_argument("--interface", default="auto", help="capture interface name or 'auto' / 'none'")
    p.add_argument("--out", default=str(TOOL_DIR / "reports"), help="output folder")
    p.add_argument("--template", help="Word template (default: conformance/templates/Delta Template.docx)")
    p.add_argument("--tests", help="comma separated test ids to run")
    p.add_argument("--skip", default="", help="comma separated test ids to skip")
    p.add_argument("--tester", default="", help="name for 'Tested By'")
    p.add_argument("--acknowledge-safety", action="store_true",
                   help="acknowledge previous unresolved safety backups after manually restoring the device")
    p.add_argument("--broadcast", default="", help="directed broadcast address, e.g. 192.168.1.255")
    p.add_argument("--dcc-modes", default=",".join(DEFAULT_CONFIG["dcc_modes"]))
    p.add_argument("--merge", metavar="RUN_FOLDER",
                   help="earlier report folder: retain any recorded PASS, otherwise use new results; regenerate documents")
    p.add_argument("--list", action="store_true", help="list the test cases and exit")
    return p.parse_args(argv)


async def main(args) -> int:
    if args.list:
        for t in ALL_TESTS:
            print(f"{t.test_id:10} {t.title:70} {'; '.join(o for _, o in t.items)}")
        return 0
    if not args.iut:
        print("--iut is required", file=sys.stderr)
        return 2
    if args.no_checklist:
        args.checklist = None
    items, info = load_checklist(args.checklist) if args.checklist else ([], {})
    tests = tests_for_checklist(items) if items else list(ALL_TESTS)
    if args.tests:
        wanted = {t.strip() for t in args.tests.split(",")}
        tests = [t for t in ALL_TESTS if t.test_id in wanted or t.test_id == "TC-00"]
    skip = {t.strip() for t in args.skip.split(",") if t.strip()}
    tests = [t for t in tests if t.test_id not in skip]

    out = Path(args.merge) if args.merge else Path(args.out) / time.strftime("%Y%m%d_%H%M%S")
    if args.merge and not (out / "results.json").is_file():
        print(f"{out} has no results.json", file=sys.stderr)
        return 2
    template = args.template or docs_report.find_template(
        Path(args.checklist).parent if args.checklist else None)
    config = {"tester": args.tester, "broadcast": args.broadcast,
              "dcc_modes": [m.strip() for m in args.dcc_modes.split(",") if m.strip()]}

    client = BACnetClient(await create_bacnet_app(args.local, args.local_id))
    runner = Runner(client, args.iut, out, checklist=items, iut_info=info, config=config,
                    device_id=args.device_id,
                    interface={"auto": None, "none": ""}.get(args.interface, args.interface),
                    local_address=args.local, template=template, checklist_path=args.checklist,
                    acknowledge_safety=args.acknowledge_safety,
                    merge=bool(args.merge),
                    on_progress=lambda kind, data: kind == "done" and print(
                        f"[{data[0]:>2}/{data[1]}] {data[2].test_id:10} {data[2].verdict:5} {data[2].title}"
                        + (f"  -- {data[2].reason}" if data[2].reason else ""), flush=True))
    print(f"{len(tests)} test cases -> {out}")
    try:
        try:
            summary = await runner.run(tests)
        except RuntimeError as exc:
            print(str(exc), file=sys.stderr)
            return 2
    finally:
        client.close()
    print(f"\nOverall: {summary['overall']}  {summary['counts']}")
    for kind, path in summary.get("documents", {}).items():
        print(f"  {kind:10} {path}")
    if summary.get("documents_error"):
        print("Document generation failed:", summary["documents_error"])
    if summary.get("safety_warnings"):
        print("SAFETY WARNING: restoration not verified; inspect the device and safety backup:", file=sys.stderr)
        for warning in summary["safety_warnings"]:
            print("  " + warning, file=sys.stderr)
    return 0 if summary["overall"] == "PASS" else 1

