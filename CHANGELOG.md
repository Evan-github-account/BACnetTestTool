# Changelog

## 1.2.10 - 2026-12-07

- Convert the Word reports to PDF with LibreOffice (no Microsoft Word required). Conversion is manual only (Word → PDF button); runs no longer convert automatically.
- Locate LibreOffice via BACNET_SOFFICE, PATH or the default install folder; convert a folder from the command line with `python -m conformance.pdf_export <folder>`.
- Conformance tab: "Word → PDF" button converts every Word document under the Output folder, skipping those whose PDF is already up to date. Documents are converted in one LibreOffice run per folder; a progress dialog shows the current file, percentage and an estimated remaining time that counts down.
- PDF conversion reuses a private LibreOffice profile (%LOCALAPPDATA%\BACnetTestTool\soffice_profile) for a faster start, falling back to a temporary profile; measured start-up / per-file times refine the estimate.
- Startup environment check warns when LibreOffice is not installed and shows how to install it.
- The launcher window stays open while the tool runs, so check results remain readable, and closes automatically when the tool is closed.
- Trend (Polling) tab: add a 30 s chart window.
- Read/Write tab: bit strings (protocolServicesSupported, protocolObjectTypesSupported, statusFlags, eventEnable, ...) are decoded into the names of the set bits (e.g. "5/51: subscribe-cov, read-property, ..."); the detail box lists set / not set bits with their numbers, and editing accepts names, bit numbers or a 0/1 list.
- Read/Write tab: table cells show whole lists (no more 8-item / 40-character cut) up to 1000 characters; hovering a value that does not fit shows the full value in a tooltip.
- Conformance tab: a "generating reports" progress dialog (stage, progress bar with percentage) is shown from the end of the last test case until the result message; Word reports are now generated off the BACnet event loop.
- Conformance tab: when FAIL/ERROR cases trigger the automatic 2nd run, an orange note next to the Word → PDF button shows the re-tested cases, and after the run the 1st-run and final results; it is cleared when a new run starts.
- Wireshark: capture and decode BACnet/IP on non-default UDP ports. The IUT and local ports are added to the capture filter and decoded as BVLC (`-d udp.port==<port>,bvlc`) in tshark and when opening captures in Wireshark; previously only UDP 47808 was decoded, so wire checks saw no frames on other ports. The Test Procedure shows the capture filter actually used.
- Read/Write tab: show Network Port addresses as numbers instead of raw bytes, e.g. MAC Address `192.168.1.170:47808`, IP Address, Subnet Mask, Default Gateway, DHCP Server, DNS Server, multicast and IPv6 addresses, FD BBMD Address and BDT entries. Ethernet MAC addresses show as `aa:bb:cc:dd:ee:ff` and other octet strings as hex; the same formats are accepted when editing.

## 1.2.9 - 2026-12-07

- Remove client-missed response recovery explanations from the Test Specification and Test Procedure.
- Keep capture verification behavior, verdicts and recorded evidence unchanged.

## 1.2.8 - 2026-12-07

- Remove the Method column from the Test Specification's BTL Pre-Test Items table.
- Preserve source Listing superscripts and subscripts in checklist coverage, re-runs and generated reports.
- Recover Listing formatting from the source or archived checklist when regenerating older reports.

## 1.2.7 - 2026-12-07

- Show the size of every evidence file, including per-test captures, screenshots and safety backups; mark referenced per-test evidence that no longer exists as Missing.

## 1.2.6 - 2026-12-07

- Remove original test tool and report generator version lines, per-test tool versions and the re-run tool column from generated reports.
- Describe BACnet Test Tool in reports as a Python script built on the bacpypes3 library.

## 1.2.5 - 2026-12-07

- Add TC-DL-05 for the IPv4 Network Port DHCP checklist option, with read-only checks of DHCP enable, address configuration, server and lease properties and their wire types.
- Document manual DHCP lifecycle verification on an isolated network without automatic writes, DHCP enablement, commands or restarts.
- Keep DHCP coverage INCOMPLETE until manual lifecycle verification is completed; report invalid or missing properties as failures.

## 1.2.4 - 2026-12-04

- Bound each step's packet timing tolerance at the next step's start, preventing fast I-Have replies to the next request from failing a preceding silence check.
- Add a 100 ms settling period within each normally completed step's evidence window and increase end-of-case capture settling from 300 ms to 500 ms.
- Preserve explicit scan evidence windows, stop responsiveness, protocol timeouts, DCC waits, and failures for unexpected replies within the tested step.

## 1.2.3 - 2026-12-04

- Retry live capture analysis up to three times when a successful client step disagrees with packet evidence, allowing buffered responses to become visible without resending requests or changing validation criteria.
- Preserve FAIL when the bounded capture wait still finds missing or invalid responses.

## 1.2.2 - 2026-12-04

- Highlight the note: label in yellow in the test-step details without changing note content or test verdicts.

## 1.2.1 - 2026-12-04

- Label successful capture-based binding recovery as an informational Wireshark evidence annotation, retaining frame numbers without error wording or warning severity.
- Keep evidence-source annotations independent of the test verdict; captured values must still satisfy the test expectations.
- Log empty discovery receive counters at INFO level while retaining actual socket and dispatch error diagnostics.

## 1.2 - 2026-12-04

- Expand DDB and DOB coverage with exact/full ranges, inclusive boundaries and both excluded sides when applicable.
- Validate current binding responses against the IUT source endpoint, device/object identifiers, names and fresh Device properties.
- Check a representative non-Device object, choose absent DOB targets from the scanned inventory, and verify ReadProperty still works after binding requests.
- Route TC-DL-04 through request-correlated capture recovery and retain explicit client receive failure notes.
- Validate limited broadcasts and actual subnet broadcasts using Network Port information or the local subnet mask, rather than a .255 suffix.
- Report directed broadcast verification as incomplete when the subnet mask is unavailable.
- Leave DCC behavior unchanged; initiation suppression and finite-duration verification limitations remain.

## 1.1 - 2026-12-04

- Store safety backup JSON files in each report's safety_backups subfolder while continuing to read legacy backups.
- Write version history entries in English.
- Centralized the tool version and displayed it beside the author and in the command line.
- Recorded the tool version in test results and displayed the original test tool and report generator versions in reports.
- Preserved the tool version for each test case and rerun to distinguish results produced by different versions.
- Default the Conformance Test "Tested by" field to the tool author while allowing it to be edited.
- Added a source distribution script that excludes virtual environments, caches, builds, logs, and reports.
- Generate a matching ZIP archive with each source distribution without overwriting existing releases.
- Documented how to copy and run the source distribution on another Windows computer.
- Added an English user manual covering setup, operation, reporting, and distribution.
- Clarified that this is an unofficial tool and does not provide official BTL certification.
- Record pre-write safety backups, verify restoration, and stop testing when recovery cannot be confirmed.
- Protect occupied priority slots and warn about unresolved backups before later tests.
- Report incomplete tests and unavailable packet evidence as INCOMPLETE; count untested supported checklist items separately without changing PASS or FAIL.
- Restart the BACnet client after a failed GUI test run and merge one safe retry into the original report, preserving earlier results.
- Continue after failed tests; scan the configured device even if I-Am is missing and skip tests whose required inventory is unavailable.
- Select FAIL, INCOMPLETE, and SKIP results together for a subsequent run or merged re-run.
- Explain incomplete test results in the test list and summary report, including skipped steps and missing packet evidence.
