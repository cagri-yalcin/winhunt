# Module: Windows event XML parsing
# Author: cagri-yalcin
#
# Input is the XML that Windows' own tool writes:
#     wevtutil qe Security /f:xml > security.xml
# wevtutil prints <Event> elements one after another with NO root element, so
# the text is wrapped before parsing. Files saved from Event Viewer
# ("Save as XML", root <Events>) work too.
#
# Logs are attacker-influenced data (user names, command lines, script
# blocks). The parser therefore refuses DTDs/entities outright (no XXE, no
# "billion laughs"), caps file size, and never evaluates anything it reads.

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
MAX_BYTES = 512 * 1024 * 1024
_XML_DECL = re.compile(r"^\s*<\?xml[^>]*\?>", re.S)


class UnsafeXML(ValueError):
    """The input contains a DTD or entity declaration - refused."""


@dataclass
class Event:
    event_id: int
    provider: str
    channel: str
    computer: str
    record_id: int
    time: datetime
    data: dict[str, str] = field(default_factory=dict)

    def get(self, key: str, default: str = "") -> str:
        return self.data.get(key, default) or default

    @property
    def ref(self) -> str:
        return f"{self.channel}#{self.record_id} ({self.event_id})"


def _parse_time(value: str) -> datetime:
    # 2026-12-18T19:04:11.1234567Z  -> Python accepts at most 6 fraction digits
    value = value.strip().replace("Z", "+00:00")
    m = re.match(r"(.*?\.\d{6})\d*(.*)", value)
    if m:
        value = m.group(1) + m.group(2)
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return datetime.fromtimestamp(0, timezone.utc)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _event(el: ET.Element) -> Event | None:
    sys_ = el.find(f"{NS}System")
    if sys_ is None:
        return None

    def text(tag: str) -> str:
        node = sys_.find(f"{NS}{tag}")
        return (node.text or "").strip() if node is not None else ""

    try:
        event_id = int(text("EventID"))
    except ValueError:
        return None
    provider = sys_.find(f"{NS}Provider")
    created = sys_.find(f"{NS}TimeCreated")
    data: dict[str, str] = {}
    for section in ("EventData", "UserData"):
        sec = el.find(f"{NS}{section}")
        if sec is None:
            continue
        for i, d in enumerate(sec.iter()):
            if d is sec:
                continue
            name = d.get("Name") or d.tag.split("}")[-1]
            if d.text and d.text.strip():
                data[name if name != "Data" else f"Data{i}"] = d.text.strip()
    try:
        record_id = int(text("EventRecordID") or 0)
    except ValueError:
        record_id = 0
    return Event(
        event_id=event_id,
        provider=provider.get("Name", "") if provider is not None else "",
        channel=text("Channel"),
        computer=text("Computer"),
        record_id=record_id,
        time=_parse_time(created.get("SystemTime", "")) if created is not None else _parse_time(""),
        data=data,
    )


def parse_text(text: str) -> list[Event]:
    if re.search(r"<!(DOCTYPE|ENTITY)", text, re.I):
        raise UnsafeXML("DTD / entity declarations are not allowed in event logs")
    body = _XML_DECL.sub("", text).strip()
    if not body:
        return []
    root = ET.fromstring(f"<WinHuntRoot>{body}</WinHuntRoot>")
    events = [ev for el in root.iter(f"{NS}Event") if (ev := _event(el))]
    return sorted(events, key=lambda e: (e.time, e.record_id))


def parse_file(path: Path) -> list[Event]:
    size = path.stat().st_size
    if size > MAX_BYTES:
        raise ValueError(f"{path}: {size} bytes is larger than the {MAX_BYTES} byte limit")
    raw = path.read_bytes()
    for enc in ("utf-8-sig", "utf-16"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        text = raw.decode("latin-1")
    return parse_text(text)
