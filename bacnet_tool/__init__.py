"""BACnet Test Tool: BACnet/IP discovery, property read / write, DCC and trend polling.

    app.py        main window (connection bar, Discovery, DCC and Log panes)
    rw_tab.py     Read / Write Property tab
    trend_tab.py  Trend (Polling) tab
    client.py     BACnet/IP client built on bacpypes3
    common.py     object types, property names and value parsing shared by the tabs

Run:  python -m bacnet_tool   (or double-click run_bacnet_tool.bat)
"""

__version__ = "1.3.0"
__author__ = "Evan Su"
