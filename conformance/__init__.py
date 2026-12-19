"""BTL conformance pre-test tool.

    engine.py         test cases, step / wire verdicts, runner
    wire.py           Wireshark integration (dumpcap capture, tshark decoding)
    checklist.py      BTL Functionality Checklist (.docx) reader
    docs_report.py    Test Procedure / Test Summary Report / Test Logs-Evidence (.docx)
    tab.py            "Conformance Test (BTL)" tab of bacnet_ui.py
    cli.py            command line runner        (python -m conformance --help)
    iut_simulator.py  simulated IUT for trying the tool without hardware
    templates/        Delta report template

The package uses bacnet_client.py of the parent folder (bacnet_test_tool).
"""

__version__ = "1.2.10"
__author__ = "Evan Su"
