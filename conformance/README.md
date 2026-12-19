# BTL 一致性預測試工具（Conformance Test）

**本工具非官方 BTL 測試工具，預測試結果不等同正式 BTL 認證。**

本資料夾 `conformance/` 是完整的測試工具套件，使用上層 `bacnet_test_tool` 的 `bacnet_client.py` 與 `.venv`。

工具版本由 `conformance/__init__.py` 的 `__version__` 統一管理，修改紀錄見 `CHANGELOG.md`。
之後每次修改請更新版本號，並以英文撰寫修改紀錄。報告會顯示原始測試工具及報告產生器版本；
重新執行測項時也會保留各次執行的工具版本，舊資料缺少版本時顯示 Unknown。

## 複製程式到另一台電腦

在專案根目錄執行 `powershell -NoProfile -ExecutionPolicy Bypass -File .\export_source.ps1`，
將產生 `release\BACnetTestTool-source-<版本號>` 資料夾及同名 ZIP。複製資料夾或解壓縮 ZIP 即可；
不包含 `.venv`、Python 快取、舊報告、日誌或建置產物。若同版本資料夾已存在，
匯出程式會使用編號建立新資料夾及 ZIP，不會覆蓋既有資料。

目標 Windows 電腦需先安裝 Python 3.9 以上（建議 3.12，包含 tkinter），再執行
`run_bacnet_tool.bat`。首次啟動會建立新的 `.venv` 並從網路安裝套件。
Conformance Test 的封包擷取另需安裝 Wireshark 與 Npcap。

```
conformance/
├── README.md              本說明
├── run_conformance.bat    命令列執行測試
├── run_simulator.bat      啟動模擬 IUT（沒有硬體時試用）
├── engine.py              測試案例、步驟判定、Wireshark 證據比對、執行器
├── wire.py                Wireshark 整合（dumpcap 擷取、tshark 解碼）
├── checklist.py           讀取 BTL Functionality Checklist (.docx)
├── docs_report.py         產生 Test Specification / Procedure / Summary Report / Logs-Evidence (.docx)
├── tab.py                 主程式的「Conformance Test (BTL)」分頁
├── cli.py, __main__.py    命令列（python -m conformance）
├── iut_simulator.py       模擬 IUT
├── checklists/Test Specification (BTL Functionality Checklist-27.0).docx   預設 BTL checklist（啟動時自動載入）
└── templates/Delta Template.docx   報告範本（DQA Report 表頭）
```

依據 **BTL Functionality Checklist（Test Specification .docx）** 中標記為支援（X / XX）的項目，自動對 IUT 執行測試，
同時以 **Wireshark（dumpcap）** 擷取封包，每個步驟同時用「工具解碼結果」與「封包內容」判定 PASS / FAIL，最後產出四份文件。

## 產出（每次執行一個資料夾 `bacnet_test_tool/reports/<日期_時間>/`）

| 文件 | 內容 |
|---|---|
| `01_Test_Specification.docx` | Test Specification：測試範圍、checklist 中支援（X / XX）的 BTL Pre-Test 項目與對應測試案例（自動 / MANUAL）、判定標準 |
| `01a_BTL_Checklist.docx` | 輸入的 BTL Functionality Checklist 原檔複本（Test Specification 附件，有載入 checklist 時） |
| `02_Test_Procedure.docx` | Test Project / Test Procedure：測試環境、設備配置（IUT 資訊、物件清單）、測試設定、每個測試案例的目的、步驟與判定標準 |
| `03_Test_Summary_Report.docx` | Test Summary Report：BTL checklist 每一個支援項目的結果、每個測試案例 Pass / Fail、失敗原因、DETERMINE PASS/FAIL 與簽核欄 |
| `04_Test_Logs_Evidence.docx` | Test Logs / Evidence：每一步驟的預期值 / 實際值 / Wireshark 證據、封包列表、螢幕截圖、工具執行記錄、證據檔案清單 |
| `pcap/session.pcapng` | 整個測試過程的 Wireshark 封包擷取檔 |
| `pcap/TC-xx.pcapng` | 每個測試案例各自的封包檔（可直接用 Wireshark 開啟） |
| `pcap/session_decoded.txt` | tshark 解碼後的完整協定樹（BVLC / NPDU / APDU） |
| `screenshots/TC-xx.png` | 每個測試案例完成時的工具畫面截圖（GUI 模式） |
| `logs/tool_log.txt` | 工具執行記錄 |
| `results.json` | 機器可讀的完整結果 |

文件使用 `conformance/templates/Delta Template.docx`（DQA Report 表頭），Subject 與 Release Date 會自動填入。

> 想加入額外截圖（例如 YABE 畫面）：把 PNG 放進該次的 `screenshots/` 資料夾，再執行
> `.venv\Scripts\python.exe -m conformance.docs_report reports\<日期_時間>`（在 bacnet_test_tool 資料夾執行）重新產生文件，會出現在 Evidence 的「Additional Screenshots」。

## 需求

Timing: normally completed steps include a 100 ms settling/observation period before
the next step starts. Each test case also waits 500 ms before capture analysis.
These are pre-test pacing defaults, not BACnet/BTL response-time requirements.
Protocol timeouts and DCC duration waits are unchanged. Packet timing tolerance
never includes the next step's frames.

* Wireshark（含 Npcap），工具會自動在 `C:\Program Files\Wireshark` 尋找 `dumpcap.exe` / `tshark.exe`
* `python-docx`（`run_bacnet_tool.bat` 會自動安裝）

## GUI 使用方式

1. `run_bacnet_tool.bat` 啟動工具，Connection 填 Local address（例 `192.168.1.150/24`）與 Target address
   （例 `192.168.1.170:47808`），按 **Start**。
2. 切到 **Conformance Test (BTL)** 分頁，預設會自動載入 `conformance/checklists/` 內的 BTL checklist 並勾選支援項目對應的測試案例（要換其他 checklist 可按 Browse）。
3. Capture interface 保持 `auto`（依 IUT IP 自動選網卡），確認 Tested by（預設為工具作者，可修改）。
4. 按 **Run selected tests**。測項完成後，無論 PASS 或 FAIL，都可雙擊該列以 Wireshark 開啟對應封包檔；若沒有擷取或封包檔遺失，會顯示提示。完成後也可按 **Open report folder**。

測試完成後可按 **Select FAIL / ERROR / INCOMPLETE / SKIP** 勾選目前工作階段中符合的測項，TC-00 仍會包含在內；再按 **Re-run into report...** 可合併至原報告。

GUI 測試結束後如有 FAIL / ERROR，會重啟 BACnet client，自動重跑失敗測項一次（含 TC-00），並合併至原報告資料夾；舊結果與重測詳情保留在 `results.json` 及報告的 Re-runs 區段。如果使用者停止測試、還原未確認或安全備份尚未解決，則不會自動重跑。命令列模式不會自動重跑。

合併報告時，首次或任一次完成的 rerun 曾 PASS，即保留該次成功結果與證據；後續失敗仍完整保留於重測紀錄。安全還原獨立判定：同一裝置、物件、屬性及優先權，後續成功驗證相同原始值，才會將舊警告標註為 RECOVERED；之後新增的未還原寫入仍會警告。Summary 顯示還原狀態摘要，詳細備份來源見 Evidence，原始備份不會被改寫。

## 命令列

```
conformance\run_conformance.bat ^
    --iut 192.168.1.170:47808 --local 192.168.1.150/24 --tester Evan.Su     （預設使用 conformance\checklists 的 checklist；--checklist 可指定其他檔，--no-checklist 跑全部）
conformance\run_conformance.bat --list                    列出所有測試案例
conformance\run_conformance.bat --version                 顯示工具版本
conformance\run_conformance.bat ... --skip TC-DCC-03      跳過 DCC 1 分鐘 duration 測試
```

（等同於在 bacnet_test_tool 資料夾執行 `.venv\Scripts\python.exe -m conformance ...`）

## 測試案例與 Checklist 對應

| 測試案例 | Checklist 項目 | 驗證內容 |
|---|---|---|
| TC-00 | （前置） | Who-Is/I-Am、Object_List、Property_List、讀取所有物件的所有屬性（作為 DS-RP-B 資料型別證據） |
| TC-BAS-01 | Basic / Base Requirements | Device instance 4194303 萬用讀取、Protocol_Version / Revision（與 checklist 比對） |
| TC-BAS-02 | EPICS Consistency Tests | 物件名稱唯一、Object_Type 一致、Property_List 規則、Object Types / Services Supported 與 checklist 一致 |
| TC-SEG-01 | Segmentation Support | Segmentation_Supported / Max_APDU 與 I-Am 一致 |
| TC-DDB-01 / TC-DOB-01 | DM-DDB-B / DM-DOB-B | 無範圍、精確 / 全範圍、上下邊界、內部範圍、兩側排除（可適用時）；DOB by ID / by name 與一個非 Device 物件、依完整掃描選擇不存在的名稱 / ID；核對來源 IP / port、回覆內容，最後以 ReadProperty 確認通訊 |
| TC-xx-01 | 各物件 Base Requirements | 必要屬性存在且可讀、Object_Identifier/Type、Status_Flags、unknown-property 錯誤 |
| TC-DEV-02 | Device Object / Supports Database_Revision property | 讀取 Database_Revision，確認為非負整數及 Unsigned 封包編碼；不驗證資料庫變更時的遞增行為 |
| TC-xx-02 | Configurable Out_Of_Service | OOS=TRUE → Status_Flags OUT_OF_SERVICE、寫入模擬 Present_Value、還原 |
| TC-AO-03 / TC-BO-03 | Command prioritization | Priority 8 / 4 寫入、Priority_Array、Current_Command_Priority、Relinquish |
| TC-RP-01 | DS-RP-B Base | unknown-object / unknown-property / 陣列 index 0、1、超出範圍 |
| TC-RP-02…11 | Contains xxx property values | 從封包的 application tag 確認 IUT 真的回傳該資料型別 |
| TC-RP-12 / TC-WP-07 | Proprietary properties | ≥ 512 的屬性讀取 / 以原值原型別寫回 |
| TC-WP-01…06 | DS-WP-B | 寫入並讀回並還原、unknown-object、unknown-property、write-access-denied、invalid-data-type、BOOLEAN / Enumerated / CharacterString / Commandable |
| TC-DL-01…04 | Data Link IPv4 | BVLC 0x0A / 0x0B、非 Foreign device、Network Port 物件（IP / Port / Mode）；TC-DL-04 核對廣播請求與 I-Am 的時序 / UDP port，接受 limited broadcast 與依實際遮罩計算的 subnet broadcast |
| TC-DL-05 | Supports Network Port objects and DHCP | Safe mode: read IPv4 DHCP enable, address/mask/gateway, server and lease properties; validate values and BACnet wire types. DHCP lifecycle verification remains manual and the case remains INCOMPLETE. No network writes or restarts. |
| TC-DCC-01…03 | DM-DCC-B | DISABLE 時 IUT 不回應（封包確認無回應）、DISABLE_INITIATION 仍回應、無密碼、1 分鐘 duration 自動恢復 |

未有自動測試的支援項目，在 Summary Report 標為 **MANUAL**。

### Binding / broadcast 判定範圍

DDB 會比較本次各個正向案例收到的 I-Am 與重新讀取的 Device 屬性，不以 TC-00 快取取代。
DOB 的不存在物件案例需要完整的 Object_List / Object_Name 資料；不足時標為 SKIP，測項為 INCOMPLETE，
不假設固定的名稱或 identifier 一定不存在。DDB / DOB 額外增加的邊界案例會延長執行時間；這不是長時間壓力測試。
驗證 1.2 新增案例時請使用新的報告資料夾；合併報告仍依原有規則保留舊版曾經 PASS 的結果，
不表示舊版已執行本次新增的步驟。

Binding / TC-DL-04 的 client 若漏收，會完整解碼及關聯 Wireshark 封包後再判定，
並保留 `[INFO] Wireshark verified` 與封包編號作為資訊註記，不視為錯誤，也不因註記改變測項結果。
實際封包內容仍必須符合測項預期，才可判定 PASS。
`255.255.255.255` 是 limited broadcast；subnet broadcast 優先依 IUT Network Port 的 IP / mask 計算，
否則使用與 IUT 同網段的 Local address 遮罩。不能只用 `.255` 尾碼判斷；遮罩未知的 directed broadcast
不會直接判 PASS。廣播探索需要 client 與 IUT 使用相同的 BACnet UDP port。

本次未更動 DCC：現有 disableInitiation / duration 案例不足以證明停止及恢復主動發送，
相關 PASS 不代表這部分行為已完整驗證。

## 注意

* 測試會**寫入** IUT 屬性（結束後還原）並送出 **DCC DISABLE**；請在測試台架上執行。
* 寫入前會將相關原值記錄在報告資料夾的 `safety_backups\safety_backup*.json`，並讀回確認還原；未確認還原時停止測試。舊版直接放在報告資料夾的備份仍會讀取。再次測試同一目標時，若同一報告根目錄內有未解決的備份，需先人工確認及復原。
* DCC 原始通訊狀態無法讀取；測試後會送出 ENABLE 並確認通訊，但無法還原未知的原始 DCC 狀態。
* 報告另列尚未測試的支援 checklist 項目；未測或跳過不影響總結果。沒有完成的測試或缺少必要證據時為 **INCOMPLETE**；實際失敗或還原未確認優先顯示 **FAIL**。
* 測試中請勿使用其他分頁。
* `run_simulator.bat` 啟動模擬 IUT，可在沒有硬體時試用：Local address 填 `127.0.0.1/8:47808`、
  Target 填 `127.0.0.1:47809`（擷取介面自動選 Loopback）。
