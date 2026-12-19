# BTL Conformance Pre-Test Tool (Conformance Test)

**This is not an official BTL testing tool. Pre-test results are not equivalent to formal BTL certification.**

The `conformance/` folder is a complete test suite. It uses `bacnet_client.py` and the `.venv` of the parent `bacnet_test_tool`.

The tool version is kept in `__version__` in `conformance/__init__.py`; changes are recorded in `CHANGELOG.md`.
Update the version number with every change and write the changelog in English. Reports show the versions of the test tool
and of the report generator; when test cases are re-run, the tool version of each run is kept, and old data without a version shows Unknown.

## Copying the program to another computer

In the project root, run `powershell -NoProfile -ExecutionPolicy Bypass -File .\export_source.ps1`.
It creates the folder `release\BACnetTestTool-source-<version>` and a ZIP of the same name. Copy the folder or unzip the ZIP;
it contains no `.venv`, Python caches, old reports, logs or build output. If a folder for the same version already exists,
the exporter creates a numbered folder and ZIP instead of overwriting.

The target Windows computer needs Python 3.9 or later (3.12 recommended, with tkinter); then run
`run_bacnet_tool.bat`. The first launch creates a new `.venv` and installs the packages from the internet.
Packet capture for the Conformance Test also needs Wireshark and Npcap.

```
conformance/
├── README.md              this document
├── run_conformance.bat    run the tests from the command line
├── run_simulator.bat      start a simulated IUT (to try it without hardware)
├── engine.py              test cases, step verdicts, Wireshark evidence matching, runner
├── wire.py                Wireshark integration (dumpcap capture, tshark decoding)
├── checklist.py           reads the BTL Functionality Checklist (.docx)
├── docs_report.py         generates the Test Specification / Procedure / Summary Report / Logs-Evidence (.docx)
├── tab.py                 the "Conformance Test (BTL)" tab of the main program
├── cli.py, __main__.py    command line (python -m conformance)
├── iut_simulator.py       simulated IUT
├── checklists/Test Specification (BTL Functionality Checklist-27.0).docx   default BTL checklist (loaded at startup)
└── templates/Delta Template.docx   report template (DQA Report header)
```

The tool runs tests against the IUT automatically for the items marked as supported (X / XX) in the **BTL Functionality Checklist (Test Specification .docx)**.
At the same time it captures packets with **Wireshark (dumpcap)**. Every step is judged PASS / FAIL from both the tool's decoded result and the packet content, and four documents are produced at the end.

## Output (one folder per run, `bacnet_test_tool/reports/<date_time>/`)

| Document | Content |
|---|---|
| `01_Test_Specification.docx` | Test Specification: test scope, the BTL pre-test items marked supported (X / XX) in the checklist with their test cases (automatic / MANUAL), pass criteria |
| `01a_BTL_Checklist.docx` | a copy of the input BTL Functionality Checklist (appendix of the Test Specification, when a checklist is loaded) |
| `02_Test_Procedure.docx` | Test Project / Test Procedure: test environment, device configuration (IUT information, object list), test settings, and the purpose, steps and pass criteria of every test case |
| `03_Test_Summary_Report.docx` | Test Summary Report: the result of every supported BTL checklist item, Pass / Fail per test case, failure reasons, DETERMINE PASS/FAIL and sign-off fields |
| `04_Test_Logs_Evidence.docx` | Test Logs / Evidence: expected / actual values and Wireshark evidence for every step, packet lists, screenshots, the tool log and the list of evidence files |
| `pcap/session.pcapng` | Wireshark capture of the whole test session |
| `pcap/TC-xx.pcapng` | capture file of each test case (opens directly in Wireshark) |
| `pcap/session_decoded.txt` | the full protocol tree decoded by tshark (BVLC / NPDU / APDU) |
| `screenshots/TC-xx.png` | screenshot of the tool when each test case finishes (GUI mode) |
| `logs/tool_log.txt` | tool log |
| `results.json` | complete machine-readable results |

The documents use `conformance/templates/Delta Template.docx` (DQA Report header); Subject and Release Date are filled in automatically.

> To add extra screenshots (for example of YABE): put the PNGs in that run's `screenshots/` folder, then run
> `.venv\Scripts\python.exe -m conformance.docs_report reports\<date_time>` (in the bacnet_test_tool folder) to regenerate the documents. They appear under "Additional Screenshots" in the Evidence.

## Requirements

Timing: normally completed steps include a 100 ms settling/observation period before
the next step starts. Each test case also waits 500 ms before capture analysis.
These are pre-test pacing defaults, not BACnet/BTL response-time requirements.
Protocol timeouts and DCC duration waits are unchanged. Packet timing tolerance
never includes the next step's frames.

* Wireshark (with Npcap). The tool looks for `dumpcap.exe` / `tshark.exe` in `C:\Program Files\Wireshark` automatically.
* `python-docx` (installed automatically by `run_bacnet_tool.bat`)

## Using the GUI

1. Start the tool with `run_bacnet_tool.bat`. Under Connection, enter the Local address (e.g. `192.168.1.150/24`) and the Target address
   (e.g. `192.168.1.170:47808`), then press **Start**.
2. Switch to the **Conformance Test (BTL)** tab. The BTL checklist in `conformance/checklists/` is loaded automatically and the test cases for the supported items are ticked (press Browse to use another checklist).
3. Leave the Capture interface at `auto` (the adapter is chosen from the IUT IP) and check Tested by (defaults to the tool author; editable).
4. Press **Run selected tests**. Once a test case finishes, PASS or FAIL, double-click its row to open its capture file in Wireshark; a message is shown if there was no capture or the file is missing. When everything finishes you can also press **Open report folder**.

After a run, **Select FAIL / ERROR / INCOMPLETE / SKIP** ticks the matching test cases of the current session (TC-00 is always included); **Re-run into report...** then merges the results into the original report.

When a GUI run ends with FAIL / ERROR, the BACnet client is restarted and the failed test cases are re-run once automatically (with TC-00) and merged into the original report folder. The old results and re-run details are kept in `results.json` and in the Re-runs section of the report. There is no automatic re-run if the user stopped the test, a restore is unconfirmed, or a safety backup is unresolved. The command line never re-runs automatically.

When reports are merged, if the first run or any completed re-run PASSED, that successful result and its evidence are kept; later failures are still kept in full in the re-run records. Safety restores are judged separately: an old warning is marked RECOVERED only when a later run successfully verifies the same original value for the same device, object, property and priority; writes added later that are not restored still warn. The Summary shows the restore status and the Evidence shows where each backup came from; the original backups are never rewritten.

## Command line

```
conformance\run_conformance.bat ^
    --iut 192.168.1.170:47808 --local 192.168.1.150/24 --tester Evan.Su     (uses the checklist in conformance\checklists by default; --checklist picks another file, --no-checklist runs everything)
conformance\run_conformance.bat --list                    list all test cases
conformance\run_conformance.bat --version                 show the tool version
conformance\run_conformance.bat ... --skip TC-DCC-03      skip the 1-minute DCC duration test
```

(The same as running `.venv\Scripts\python.exe -m conformance ...` in the bacnet_test_tool folder.)

## Test cases and checklist items

| Test case | Checklist item | What is verified |
|---|---|---|
| TC-00 | (prerequisite) | Who-Is/I-Am, Object_List, Property_List, reads every property of every object (as DS-RP-B data-type evidence) |
| TC-BAS-01 | Basic / Base Requirements | wildcard read with Device instance 4194303, Protocol_Version / Revision (compared with the checklist) |
| TC-BAS-02 | EPICS Consistency Tests | unique object names, consistent Object_Type, Property_List rules, Object Types / Services Supported match the checklist |
| TC-SEG-01 | Segmentation Support | Segmentation_Supported / Max_APDU match the I-Am |
| TC-DDB-01 / TC-DOB-01 | DM-DDB-B / DM-DOB-B | no range, exact / full range, lower and upper bounds, inner range, exclusion on both sides (where applicable); DOB by ID / by name with one non-Device object, and a name / ID chosen from a full scan to be non-existent; checks source IP / port and reply content, then confirms communication with ReadProperty |
| TC-xx-01 | Base Requirements of each object | required properties present and readable, Object_Identifier/Type, Status_Flags, unknown-property error |
| TC-DEV-02 | Device Object / Supports Database_Revision property | reads Database_Revision and checks it is a non-negative integer with Unsigned wire encoding; the increment on database changes is not verified |
| TC-xx-02 | Configurable Out_Of_Service | OOS=TRUE → Status_Flags OUT_OF_SERVICE, write a simulated Present_Value, restore |
| TC-AO-03 / TC-BO-03 | Command prioritization | writes at priority 8 / 4, Priority_Array, Current_Command_Priority, Relinquish |
| TC-RP-01 | DS-RP-B Base | unknown-object / unknown-property / array index 0, 1 and out of range |
| TC-RP-02…11 | Contains xxx property values | confirms from the packet's application tag that the IUT really returns that data type |
| TC-RP-12 / TC-WP-07 | Proprietary properties | reads properties ≥ 512 / writes them back with the original value and type |
| TC-WP-01…06 | DS-WP-B | write, read back and restore, unknown-object, unknown-property, write-access-denied, invalid-data-type, BOOLEAN / Enumerated / CharacterString / Commandable |
| TC-DL-01…04 | Data Link IPv4 | BVLC 0x0A / 0x0B, not a Foreign device, Network Port object (IP / Port / Mode); TC-DL-04 checks the timing / UDP port of broadcast requests and I-Am, and accepts limited broadcast and the subnet broadcast computed from the real mask |
| TC-DL-05 | Supports Network Port objects and DHCP | Safe mode: read IPv4 DHCP enable, address/mask/gateway, server and lease properties; validate values and BACnet wire types. DHCP lifecycle verification remains manual and the case remains INCOMPLETE. No network writes or restarts. |
| TC-DCC-01…03 | DM-DCC-B | IUT does not respond while DISABLEd (no reply confirmed from the capture), still responds with DISABLE_INITIATION, no password, recovers automatically after a 1-minute duration |

Supported items without an automatic test are marked **MANUAL** in the Summary Report.

### Scope of the binding / broadcast verdicts

DDB compares the I-Am received in each positive case of this run with freshly read Device properties, rather than the TC-00 cache.
The DOB non-existent-object cases need complete Object_List / Object_Name data; when it is incomplete they are SKIP and the test case is INCOMPLETE,
instead of assuming that a fixed name or identifier does not exist. The extra DDB / DOB boundary cases make the run longer; this is not a long-duration stress test.
To verify the cases added in 1.2, use a new report folder: merged reports still keep earlier PASS results by the existing rules,
which does not mean the older version ran the steps added this time.

If the client misses a packet in binding / TC-DL-04, the Wireshark capture is fully decoded and correlated before the verdict,
and `[INFO] Wireshark verified` with the frame numbers is kept as an informational note. It is not an error and does not change the result.
The actual packet content must still match the expectation for a PASS.
`255.255.255.255` is a limited broadcast; the subnet broadcast is computed from the IUT Network Port's IP / mask when available,
otherwise from the mask of the Local address on the IUT's subnet. A `.255` ending alone is not enough; a directed broadcast with an unknown mask
is never passed directly. Broadcast discovery needs the client and the IUT to use the same BACnet UDP port.

DCC is unchanged in this version: the existing disableInitiation / duration cases are not enough to prove that unsolicited transmissions stop and resume,
so a PASS there does not mean that behaviour has been fully verified.

## Cautions

* The tests **write** IUT properties (restored afterwards) and send **DCC DISABLE**; run them on a test bench.
* Before writing, the original values are saved to `safety_backups\safety_backup*.json` in the report folder, and the restore is confirmed by reading back; testing stops if a restore cannot be confirmed. Backups from older versions stored directly in the report folder are still read. When the same target is tested again and unresolved backups exist under the same report root, they must be checked and restored by hand first.
* The original DCC communication state cannot be read; after the test, ENABLE is sent and communication is confirmed, but an unknown original DCC state cannot be restored.
* The report also lists supported checklist items that were not tested; untested or skipped items do not affect the overall result. A run with unfinished tests or missing required evidence is **INCOMPLETE**; an actual failure or an unconfirmed restore shows **FAIL** first.
* Do not use other tabs during a test.
* `run_simulator.bat` starts a simulated IUT for trying the tool without hardware: set the Local address to `127.0.0.1/8:47808`
  and the Target to `127.0.0.1:47809` (the Loopback capture interface is selected automatically).
