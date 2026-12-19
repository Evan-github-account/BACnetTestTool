"""Constants and small parsing helpers shared by the UI modules."""

from typing import Any, Optional

OBJECT_TYPES = [
    "device",
    "analogInput",
    "analogOutput",
    "analogValue",
    "binaryInput",
    "binaryOutput",
    "binaryValue",
    "multiStateInput",
    "multiStateOutput",
    "multiStateValue",
    "characterstringValue",
    "integerValue",
    "positiveIntegerValue",
    "schedule",
    "calendar",
    "notificationClass",
    "trendLog",
    "file",
    "program",
    "loop",
]

# used when a device has no propertyList and bacpypes3 has no class for the type
PROPERTIES = [
    "objectIdentifier",
    "objectName",
    "objectType",
    "presentValue",
    "description",
    "statusFlags",
    "eventState",
    "reliability",
    "outOfService",
    "units",
    "priorityArray",
    "relinquishDefault",
]


def parse_object_type(text: str) -> Any:
    """'analogValue' -> 'analogValue', '128' -> 128 (proprietary object type)."""
    text = text.strip()
    return int(text) if text.isdigit() else text


def parse_value(text: str) -> Any:
    """Entry text -> Python value (int / float / bool / None / str)."""
    t = text.strip()
    low = t.lower()
    if low in {"true", "false"}:
        return low == "true"
    if low == "null":
        return None
    try:
        return int(t)
    except ValueError:
        pass
    try:
        return float(t)
    except ValueError:
        return t


def optional_int(text: str) -> Optional[int]:
    text = text.strip()
    return int(text) if text else None
