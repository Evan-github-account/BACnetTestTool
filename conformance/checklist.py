"""Read a BTL Functionality Checklist (.docx) and return its items.

Only the standard library is used (a .docx is a zip of XML files), so the
checklist can be read even where python-docx is not installed.

    items, iut_info = load_checklist("Test Specification (BTL Functionality Checklist-27.0).docx")
    supported = [i for i in items if i.supported]
"""

import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from xml.etree import ElementTree as ET

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"

CHECKLIST_DIR = Path(__file__).resolve().parent / "checklists"
DEFAULT_CHECKLIST_NAME = "Test Specification (BTL Functionality Checklist-27.0).docx"


def find_checklist() -> Optional[str]:
    """The default BTL checklist in conformance/checklists (the named one, else the only/newest .docx)."""
    default = CHECKLIST_DIR / DEFAULT_CHECKLIST_NAME
    if default.is_file():
        return str(default)
    found = sorted((p for p in CHECKLIST_DIR.glob("*.docx") if not p.name.startswith("~$")),
                   key=lambda p: p.stat().st_mtime, reverse=True) if CHECKLIST_DIR.is_dir() else []
    return str(found[0]) if found else None


@dataclass
class ChecklistItem:
    clause: str       # "Objects", "Data Sharing BIBBs", ...
    section: str      # "Analog Input Object", "Data Sharing - ReadProperty - B", ...
    option: str       # "Base Requirements", ...
    listing: str      # R, BTL-R, C1, O, S ...
    support: str      # "", "X" or "XX"
    listing_runs: List[Dict[str, str]] = field(default_factory=list)

    @property
    def supported(self) -> bool:
        return "X" in self.support.upper()

    @property
    def key(self) -> Tuple[str, str]:
        return (self.section, self.option)


def _text(el) -> str:
    return "".join(t.text or "" for t in el.iter(W + "t")).strip()


def _listing_runs(cell) -> List[Dict[str, str]]:
    runs = []
    for run in cell.iter(W + "r"):
        text = "".join(t.text or "" for t in run.iter(W + "t"))
        if not text:
            continue
        alignment = run.find(W + "rPr/" + W + "vertAlign")
        runs.append({"text": text, "vertical_align":
                     alignment.get(W + "val", "baseline") if alignment is not None else "baseline"})
    return runs


def load_checklist(path: str) -> Tuple[List[ChecklistItem], Dict[str, str]]:
    """Return (items in document order, IUT information table)."""
    with zipfile.ZipFile(path) as z:
        root = ET.fromstring(z.read("word/document.xml"))
    body = root.find(W + "body")
    items: List[ChecklistItem] = []
    iut_info: Dict[str, str] = {}
    clause = ""
    for el in body:
        if el.tag == W + "p":
            text = _text(el)
            if text:
                clause = text
            continue
        if el.tag != W + "tbl":
            continue
        rows = [[_text(tc) for tc in tr.findall(W + "tc")] for tr in el.iter(W + "tr")]
        if rows and rows[0][:3] != ["Support", "Listing", "Option"]:
            if clause.startswith("IUT Information") or not items:
                for row in rows:
                    if len(row) >= 2 and row[0]:
                        iut_info[re.sub(r"\d+$", "", row[0]).strip()] = row[1]
            continue
        section = ""
        for row, row_element in zip(rows[1:], list(el.iter(W + "tr"))[1:]):
            if len(row) == 1:
                # one merged cell: a section title or a footnote ("1 At least one ...")
                if row[0] and not row[0][0].isdigit():
                    section = row[0]
                continue
            if len(row) >= 3 and row[2]:
                listing_cell = row_element.findall(W + "tc")[1]
                items.append(ChecklistItem(clause, section, row[2], row[1], row[0],
                                           _listing_runs(listing_cell)))
    return items, iut_info


if __name__ == "__main__":
    import sys

    found, info = load_checklist(sys.argv[1])
    print(info)
    for item in found:
        if item.supported:
            print(f"{item.support:2} {item.listing:5} {item.section} / {item.option}")
