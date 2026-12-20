# BACnet Test Tool User Manual

This is an **unofficial tool** for BACnet/IP device discovery, property read/write,
DeviceCommunicationControl and trend monitoring.

## Supported Device Profile: B-ASC

The tool covers the services of the **B-ASC (BACnet Application Specific Controller)** device profile
(ASHRAE 135, Annex L). A B-ASC device must support the five BIBBs below as the server (B side);
the tool is the client (A side) that sends each request and shows the device's reply.

| BIBB (device, B side) | BACnet service | Where in the tool |
|---|---|---|
| DS-RP-B  Data Sharing - ReadProperty | ReadProperty | **Read / Write Property**: object list, property table, **Refresh**, **Other property**; **Trend (Polling)** |
| DS-WP-B  Data Sharing - WriteProperty | WriteProperty (with priority, and relinquish) | **Read / Write Property**: edit a value, **Relinquish** |
| DM-DDB-B  Dynamic Device Binding | Who-Is / I-Am | **Discovery**: **Send Who-Is** |
| DM-DOB-B  Dynamic Object Binding | Who-Has / I-Have | **Discovery**: **Send Who-Has** (by object name or object ID) |
| DM-DCC-B  DeviceCommunicationControl | DeviceCommunicationControl | **DeviceCommunicationControl**: **Send DCC** (enable / disable / disable initiation, duration, password) |

The tool also uses ReadPropertyMultiple to read a whole object faster. B-ASC does not require it: when the device
rejects ReadPropertyMultiple, the tool falls back to ReadProperty, so B-ASC devices without it work normally.

This is a functional check of these services, not a BTL test or certification of the device.

![Main window: connection settings, Who-Is / Who-Has discovery and the log](docs/images/screenshot.png)

## 1. Installation and Startup

1. Install Python 3.9 or later on Windows (3.12 recommended), including tkinter, and add Python to PATH.
2. Double-click `run_bacnet_tool.bat`. On first launch, it creates `.venv` and downloads the required packages.

If startup fails, run `run_bacnet_tool.bat debug` in Command Prompt to view errors.
The author and tool version appear at the upper right of the window.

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

## 7. Copying and Updating

Run the following command in the project root:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\export_source.ps1
```

The export creates a `release\BACnetTestTool-source-<version>` folder and a matching ZIP archive.
Copy the folder or extract the ZIP on the new computer. The export excludes `.venv`, caches, and logs;
the environment is recreated on first launch.
If that version has already been exported, numbered outputs are created without overwriting existing files.
Run the export again after making changes.

## 8. Building a Windows Program

`scripts\build_windows.bat` packs the tool with PyInstaller into `dist\BACnetTestTool\BACnetTestTool.exe`,
so it runs on computers without Python. Run `run_bacnet_tool.bat` once first to create `.venv`.
Distribute the whole `dist\BACnetTestTool` folder, not only the EXE.

## 9. Tests

The client tests run from the project root:

```
.venv\Scripts\python.exe -m unittest discover -s tests -t .
```

## 10. Project Layout

```
run_bacnet_tool.bat      start the tool (creates .venv on first launch)
requirements.txt         Python packages
bacnet_tool/             the program (python -m bacnet_tool)
    app.py               main window: connection, Discovery, DCC and Log
    rw_tab.py            Read / Write Property tab
    trend_tab.py         Trend (Polling) tab
    client.py            BACnet/IP client built on bacpypes3
    common.py            object types, property names and value parsing
    __init__.py          version and author
    assets/              BACnet logo and window icon
scripts/
    check_env.py         environment check, package install and launch (used by run_bacnet_tool.bat)
    build_windows.bat    build a Windows program with PyInstaller
    export_source.ps1    copy the project to release\ as a folder and ZIP
tests/                   client tests
docs/images/             README screenshot
```
