# Module: live collection on Windows
# Author: cagri-yalcin
#
# Runs Windows' own "wevtutil qe" (query events) - a read-only command.
# WinHunt never clears, exports to the system, or changes logs or audit
# policy. The Security log needs an administrator prompt; channels that can't
# be read are reported, not silently skipped.

from __future__ import annotations

import os
import shutil
import subprocess

from winhunt.events import Event, parse_text

CHANNELS = (
    "Security",
    "System",
    "Microsoft-Windows-PowerShell/Operational",
    "PowerShellCore/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-Sysmon/Operational",
)
# Only the event IDs the rules use - keeps collection fast on busy machines.
IDS = {
    "Security": (1102, 4624, 4625, 4688, 4698, 4720, 4728, 4732, 4756),
    "System": (104, 7045),
    "Microsoft-Windows-PowerShell/Operational": (4104,),
    "PowerShellCore/Operational": (4104,),
    "Microsoft-Windows-Windows Defender/Operational": (5001, 5007, 5010, 5012),
    "Microsoft-Windows-Sysmon/Operational": (1, 10),
}


def build_query(channel: str, days: int) -> str:
    ids = " or ".join(f"EventID={i}" for i in IDS[channel])
    ms = days * 24 * 3600 * 1000
    return f"*[System[({ids}) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"


def collect(days: int = 7, max_events: int = 50000, runner=subprocess.run) -> tuple[list[Event], dict[str, str]]:
    """Return (events, status per channel). status: 'ok (N events)' or the reason it was skipped."""
    if os.name != "nt" and runner is subprocess.run:
        raise RuntimeError("--live only works on Windows; export logs with wevtutil and pass the XML files instead")
    exe = shutil.which("wevtutil") or "wevtutil"
    events: list[Event] = []
    status: dict[str, str] = {}
    for channel in CHANNELS:
        cmd = [exe, "qe", channel, "/f:xml", "/rd:true", f"/c:{max_events}", f"/q:{build_query(channel, days)}"]
        try:
            proc = runner(cmd, capture_output=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired) as exc:
            status[channel] = f"skipped: {exc}"
            continue
        if proc.returncode != 0:
            err = (proc.stderr or b"").decode("utf-8", "replace").strip().splitlines()
            reason = err[0] if err else f"exit code {proc.returncode}"
            if "access is denied" in reason.lower() or "erişim engellendi" in reason.lower():
                reason = "access denied - run the terminal as Administrator"
            elif "could not be found" in reason.lower() or "bulunamadı" in reason.lower():
                reason = "channel not present on this machine"
            status[channel] = f"skipped: {reason}"
            continue
        found = parse_text(proc.stdout.decode("utf-8", "replace"))
        events.extend(found)
        status[channel] = f"ok ({len(found)} events)"
    events.sort(key=lambda e: (e.time, e.record_id))
    return events, status
