# BACnet Test Tool User Manual

This is an **unofficial tool** for BACnet/IP device discovery, property read/write, trend monitoring,
and BTL conformance pre-testing. It is not an official BTL testing tool or a substitute for formal BTL certification.

![Main window: connection settings, Who-Is / Who-Has discovery and the log](docs/images/screenshot.png)

## 1. Installation and Startup

1. Install Python 3.9 or later on Windows (3.12 recommended), including tkinter, and add Python to PATH.
2. Double-click `run_bacnet_tool.bat`. On first launch, it creates `.venv` and downloads the required packages.
3. Install Wireshark and Npcap separately to capture network traffic.
4. Optional: install LibreOffice (free) to convert the reports to PDF with the **Word → PDF** button. Microsoft Word is not needed.
   - Command Prompt: `winget install TheDocumentFoundation.LibreOffice`
   - Or download it from https://www.libreoffice.org/download/
   - For a non-default install folder, set `BACNET_SOFFICE` to the full path of `soffice.exe`.

   The startup check shows `[WARN] LibreOffice not installed` when it is missing; the tool still runs and the
   reports stay in Word (.docx) format.

If startup fails, run `run_bacnet_tool.bat debug` in Command Prompt to view errors.
The author and tool version appear at the upper right of the window. See `CHANGELOG.md` for changes.

## 2. Connection Setup

In the **Connection** area at the top of the window:

- **Local address**: The local network adapter IP and subnet, such as `192.168.1.150/24`. A port can be added, for example `192.168.1.150/24:47809`.
- **Local device ID**: The BACnet Device ID used by the tool. Avoid IDs already used on the network.
- **Target address**: The device IP and BACnet port, such as `192.168.1.170:47808`.
- **Target device ID**: The target device's BACnet Device ID. Leave blank to let the tool discover it.

Click **Start** to enable the local BACnet connection and **Stop** when finished.
Connected indicates that the local connection is active; it does not guarantee that the target is reachable.

## 3. Discovering Devices and Objects

In **Discovery (Who-Is / Who-Has)**:

1. Set the Who-Is address, device ID range, and wait time as needed. Leave Address blank for a global broadcast.
2. Click **Send Who-Is**. Double-click a device in the results to make it the target.
3. For Who-Has, select Object name or Object ID, then click **Send Who-Has** to see the results.

## 4. Reading and Writing Properties

In **Read / Write Property**:

1. Click **Read Object List** and select an object, or enter its type and instance under **Open object manually**.
2. The selected object's properties appear on the right. Click **Refresh** to read them again, or enter an **Other property** and click **Read**.
3. Double-click a writable value to edit it; press Enter to write or Esc to cancel. A Priority may be specified for `presentValue`; use **Relinquish** to release a priority.
4. Select a property and click **Add to trend** to monitor it.

**Warning: Writing changes device state. Confirm permissions, priority, and effects on the equipment before writing.**

## 5. Device Communication Control

In **DeviceCommunicationControl**, select a mode, enter Duration in minutes and Password if required,
then click **Send DCC**. An empty Duration means indefinite.
`disable` may stop the device from responding to normal communications; select `enable` and send it to restore communications.
Use this feature only in a test environment where communication interruptions are permitted.

## 6. Trend Monitoring

In **Trend (Polling)**, enter the point type, instance, and property, then click **Add point**.
Up to 8 points can be added. Set the Interval in milliseconds and the display Window, then click **Start polling**.
The table shows current, minimum, maximum, and average values, sample counts, and failures.
Use **Export CSV** to export the data or **Clear data** to clear the current data.

## 7. Conformance Test

**Important: Tests write device properties and may send DCC DISABLE. The tool attempts to restore settings, but restoration is not guaranteed if a test is interrupted or the device stops responding. Use an isolated test environment and ensure the device can be safely restored.**

Before each intentional write, the tool records the relevant original value in the run's `safety_backups\safety_backup*.json`.
Occupied priority slots are not overwritten. Restoration is checked by reading the value back; if it cannot be
confirmed, subsequent tests stop and a safety warning identifies the affected values. If an Out_Of_Service
value is left active to avoid reconnecting an unverified Present_Value, inspect both before restoring them manually.
These backups are per-write recovery records, not a complete device configuration backup.

On later runs, unresolved records for the same target in the same report directory require manual inspection and
confirmation before proceeding. An abrupt shutdown may leave records marked `pending`; check the device even if
the application cannot determine whether a write happened. DCC's original communication state cannot be read;
the tool sends ENABLE and verifies communication, but cannot restore an unknown previous DCC state.

1. Configure Connection, click **Start**, and open **Conformance Test (BTL)**.
2. The default checklist loads automatically. Click **Browse** to select another BTL checklist `.docx`. Items marked X / XX select their corresponding test cases.
3. Select a Capture interface (`auto` chooses an interface based on the target IP) and confirm **Tested by**. It defaults to the tool author and can be edited.
4. Review the selected test cases and DCC modes, then click **Run selected tests** and confirm the warning. Do not use other tabs during the test.
5. After completion, click **Open report folder** to view the results. Double-click a test case with a capture file to open it in Wireshark.
   PDFs are not created automatically. With LibreOffice installed, click **Word → PDF** to convert every Word
   document under the Output folder (a progress bar shows the current file and the estimated remaining time); documents whose PDF is already up to date are skipped.
6. To rerun cases, select them, click **Re-run into report...**, and choose an earlier report folder containing `results.json`.
   **Select FAIL / ERROR / INCOMPLETE / SKIP** selects matching results from the current session; TC-00 is always included.

Merged reports retain a PASS and its evidence from the original run or any completed re-run; all later
attempts remain in the history. Safety restoration is evaluated independently: a later verified restoration
of the same original state can mark an earlier record RECOVERED, but a new unresolved write still warns.
Summary shows recovery counts; Evidence retains the backup references without modifying original backups.

In the GUI, after a run ends with failed or errored test cases, the tool restarts the BACnet client and retries
those cases once, including the TC-00 prerequisite. Results are merged into the original report folder;
previous results and retry details remain in `results.json` and the report's Re-runs section. The retry does not
repeat automatically if it also fails. No automatic retry is attempted after a user stop or if restoration
is unverified or a safety backup is unresolved. Client restart does not fix filesystem permission errors.
The command-line runner does not automatically retry.

The default output location is `reports\<date_time>`:

| File | Contents |
|---|---|
| `01_Test_Specification.docx` | Test scope and checklist mappings |
| `01a_BTL_Checklist.docx` | Copy of the loaded checklist |
| `02_Test_Procedure.docx` | Test environment, cases, and steps |
| `03_Test_Summary_Report.docx` | Checklist and test case results |
| `04_Test_Logs_Evidence.docx` | Test logs and evidence |
| `safety_backups\safety_backup*.json` | Original values and restoration status for writes and DCC operations |
| `results.json`, `pcap`, `screenshots`, `logs` | Raw results and available evidence |

Supported items without an automated test are marked **MANUAL**; mapped items not executed are marked **NOT RUN**.
If packet capture is unavailable, review the warnings in the application and reports; missing packet evidence should not be treated as complete verification.
The summary counts supported checklist items with no executed test separately; untested or skipped items do not
change the overall result. Missing required evidence or no completed test yields **INCOMPLETE**; an actual failure
or unverified restoration takes precedence as **FAIL**.
See `conformance\README.md` for detailed test cases and command-line usage.

## 8. Copying and Updating

Run the following command in the project root:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\export_source.ps1
```

The export creates a `release\BACnetTestTool-source-<version>` folder and a matching ZIP archive.
Copy the folder or extract the ZIP on the new computer. The export excludes `.venv`, caches, and old reports;
the environment is recreated on first launch.
If that version has already been exported, numbered outputs are created without overwriting existing files.
Run the export again after making changes.
