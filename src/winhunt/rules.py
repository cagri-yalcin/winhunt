# Module: detection rules
# Author: cagri-yalcin
#
# Each rule looks at the whole, time-sorted event list and returns findings.
# Rules only report what the events show; every finding lists the exact
# records (channel#record_id) it is based on, so an analyst can open them in
# Event Viewer and check. Thresholds are deliberately conservative: a single
# failed logon is normal life, ten in five minutes from one address is not.

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Callable

from winhunt.events import Event

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    mitre: str  # ATT&CK technique id(s)
    needs: str  # which log / audit policy produces the events
    advice: str  # what to do about it


@dataclass
class Finding:
    rule: Rule
    summary: str
    events: list[Event]
    details: list[str] = field(default_factory=list)
    severity: str | None = None  # override (e.g. escalate)

    @property
    def level(self) -> str:
        return self.severity or self.rule.severity

    def to_dict(self) -> dict:
        times = [e.time for e in self.events]
        return {
            "rule": self.rule.id,
            "title": self.rule.title,
            "severity": self.level,
            "mitre": self.rule.mitre,
            "summary": self.summary,
            "first_seen": min(times).isoformat() if times else None,
            "last_seen": max(times).isoformat() if times else None,
            "event_count": len(self.events),
            "evidence": [e.ref for e in self.events[:25]],
            "details": self.details[:50],
            "advice": self.rule.advice,
            "hosts": sorted({e.computer for e in self.events if e.computer}),
        }


RULES: list[tuple[Rule, Callable[[list[Event]], list[Finding]]]] = []


def rule(**kw):
    info = Rule(**kw)

    def register(fn):
        RULES.append((info, lambda events, _fn=fn: _fn(events, info)))
        return fn

    return register


def _of(events, *ids, channel=None):
    return [e for e in events if e.event_id in ids and (channel is None or e.channel.lower() == channel.lower())]


def _ip(e: Event) -> str:
    ip = e.get("IpAddress") or e.get("WorkstationName") or "-"
    return ip.strip() if ip.strip() not in ("", "-", "::1", "127.0.0.1") else "local"


def _windows(events: list[Event], key, span: timedelta, threshold: int):
    """Group events by key; yield (key, burst) for bursts of >= threshold within span."""
    groups = defaultdict(list)
    for e in events:
        groups[key(e)].append(e)
    for k, evs in groups.items():
        start = 0
        best: list[Event] = []
        for end in range(len(evs)):
            while evs[end].time - evs[start].time > span:
                start += 1
            if end - start + 1 > len(best):
                best = evs[start:end + 1]
        if len(best) >= threshold:
            yield k, best


BRUTE_SPAN, BRUTE_MIN = timedelta(minutes=5), 10
SPRAY_SPAN, SPRAY_USERS = timedelta(minutes=30), 5


@rule(id="WH-001", title="Password brute force", severity="high", mitre="T1110.001",
      needs="Security log, 'Audit Logon' failure auditing (event 4625)",
      advice="Block the source address, enforce an account lockout policy, make sure RDP/SMB are not exposed "
             "to the internet, and check whether any logon from this source later succeeded (WH-003).")
def brute_force(events, info):
    out = []
    fails = _of(events, 4625)
    for (src, user), burst in _windows(fails, lambda e: (_ip(e), e.get("TargetUserName").lower()),
                                       BRUTE_SPAN, BRUTE_MIN):
        out.append(Finding(info, f"{len(burst)} failed logons for '{burst[0].get('TargetUserName')}' from {src} "
                                 f"within {BRUTE_SPAN.seconds // 60} minutes", burst))
    return out


@rule(id="WH-002", title="Password spraying", severity="high", mitre="T1110.003",
      needs="Security log, failed logon auditing (event 4625)",
      advice="One address trying many different accounts is password spraying. Block it, check every targeted "
             "account for a later successful logon, and require MFA for remote access.")
def spraying(events, info):
    out = []
    fails = _of(events, 4625)
    by_src = defaultdict(list)
    for e in fails:
        by_src[_ip(e)].append(e)
    for src, evs in by_src.items():
        for i in range(len(evs)):
            window = [e for e in evs[i:] if e.time - evs[i].time <= SPRAY_SPAN]
            users = {e.get("TargetUserName").lower() for e in window}
            if len(users) >= SPRAY_USERS:
                out.append(Finding(info, f"{src} tried {len(users)} different accounts within "
                                         f"{SPRAY_SPAN.seconds // 60} minutes", window,
                                   details=sorted(users)))
                break
    return out


@rule(id="WH-003", title="Successful logon after repeated failures", severity="critical", mitre="T1110 / T1078",
      needs="Security log, logon success and failure auditing (events 4624, 4625)",
      advice="Treat the account as compromised until proven otherwise: reset its password, end its sessions, "
             "and review what it did after the logon time.")
def success_after_fail(events, info):
    out = []
    fails = _of(events, 4625)
    for ok in _of(events, 4624):
        if ok.get("LogonType") in ("0", "5"):  # system / service logons
            continue
        user, src = ok.get("TargetUserName").lower(), _ip(ok)
        prior = [f for f in fails if f.get("TargetUserName").lower() == user and _ip(f) == src
                 and timedelta(0) <= ok.time - f.time <= timedelta(minutes=30)]
        if len(prior) >= 5:
            out.append(Finding(info, f"'{ok.get('TargetUserName')}' logged on from {src} after {len(prior)} "
                                     f"failed attempts (logon type {ok.get('LogonType')})", prior + [ok]))
    return out


@rule(id="WH-004", title="Audit log cleared", severity="high", mitre="T1070.001",
      needs="Security log (1102) or System log (104)",
      advice="Clearing logs is a classic way to hide an intrusion. Find out who did it (SubjectUserName) and "
             "why; collect logs centrally (SIEM) so a local wipe cannot erase them.")
def log_cleared(events, info):
    hits = [e for e in events if (e.event_id == 1102) or (e.event_id == 104 and "eventlog" in e.provider.lower())]
    return [Finding(info, f"Log cleared by '{e.get('SubjectUserName') or e.get('Data0', '?')}'"
                          f" on {e.computer or 'unknown host'}", [e]) for e in hits]


PRIVILEGED_GROUPS = ("administrators", "domain admins", "enterprise admins", "schema admins",
                     "remote desktop users", "backup operators", "account operators", "yöneticiler")


DEFAULT_GROUPS = ("none", "hiçbiri", "users", "kullanıcılar", "domain users")


@rule(id="WH-005", title="New account or privileged group membership", severity="medium", mitre="T1136.001 / T1098",
      needs="Security log, 'Audit User Account Management' and 'Audit Security Group Management'",
      advice="Confirm the change was planned. An unexpected new administrator is one of the strongest signs "
             "of an intrusion - disable the account and investigate who created it.")
def accounts(events, info):
    out = []
    for e in _of(events, 4720):
        out.append(Finding(info, f"Account '{e.get('TargetUserName')}' created by '{e.get('SubjectUserName')}'",
                           [e]))
    # Local (SAM) group changes log MemberName as "-" and only give the SID; resolve
    # it from other events in the same logs where possible (found on a real Windows VM).
    sid_names = {}
    for e in _of(events, 4720, 4624):
        sid = e.get("TargetSid") or e.get("TargetUserSid")
        if sid and e.get("TargetUserName"):
            sid_names[sid] = e.get("TargetUserName")
    for e in _of(events, 4728, 4732, 4756):
        group = e.get("TargetUserName")
        if group.lower() in DEFAULT_GROUPS:
            continue  # every new local user is put in the built-in "None" group - not a signal
        member = e.get("MemberName", "-")
        if member == "-":
            sid = e.get("MemberSid")
            member = sid_names.get(sid, sid or "?")
        sev = "high" if group.lower() in PRIVILEGED_GROUPS else "medium"
        out.append(Finding(info, f"'{member}' added to group '{group}' by '{e.get('SubjectUserName')}'", [e],
                           severity=sev))
    return out


ENCODED = re.compile(r"(?i)(^|\s)-(e|en|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}")
PS_BAD = [
    (re.compile(r"(?i)FromBase64String"), "decodes Base64 at run time"),
    (re.compile(r"(?i)\b(IEX|Invoke-Expression)\b"), "runs a string as code (Invoke-Expression)"),
    (re.compile(r"(?i)(Net\.WebClient|DownloadString|DownloadFile|Invoke-WebRequest|\biwr\b|Start-BitsTransfer)"),
     "downloads content"),
    (re.compile(r"(?i)(AmsiUtils|amsiInitFailed|AmsiScanBuffer)"), "tampers with AMSI (anti-malware scanning)"),
    (re.compile(r"(?i)(-w(indowstyle)?\s+h(idden)?\b)"), "hides its window"),
    (re.compile(r"(?i)(-nop\b|-noprofile\b).*(-ep\b|-exec|bypass)"), "bypasses the execution policy"),
    (re.compile(r"(?i)(VirtualAlloc|WriteProcessMemory|CreateRemoteThread|DllImport)"),
     "calls native Windows APIs from PowerShell (in-memory loader pattern)"),
    (re.compile(r"(?i)(Add-MpPreference\s+-ExclusionPath|Set-MpPreference\s+-DisableRealtimeMonitoring)"),
     "weakens Microsoft Defender"),
]


@rule(id="WH-006", title="Suspicious PowerShell", severity="high", mitre="T1059.001 / T1027",
      needs="PowerShell Script Block Logging (Microsoft-Windows-PowerShell/Operational 4104) and/or "
            "process creation with command line (Security 4688, Sysmon 1)",
      advice="Decode and read the command. Download-and-run, AMSI tampering or Defender exclusions are rarely "
             "legitimate. Isolate the host if the script reached the network.")
def powershell(events, info):
    out = []
    for e in events:
        if e.event_id == 4104:
            text = e.get("ScriptBlockText")
        elif e.event_id in (4688, 1) and re.search(r"(?i)(powershell|pwsh)(\.exe)?", e.get("NewProcessName") +
                                                   e.get("Image") + e.get("CommandLine")):
            text = e.get("CommandLine")
        else:
            continue
        if not text:
            continue
        reasons = [why for pattern, why in PS_BAD if pattern.search(text)]
        if ENCODED.search(text):
            reasons.insert(0, "uses -EncodedCommand")
        if len(reasons) >= (1 if e.event_id != 4104 else 2) or any("AMSI" in r or "Defender" in r for r in reasons):
            snippet = " ".join(text.split())[:180]
            out.append(Finding(info, "PowerShell " + ", ".join(reasons), [e], details=[snippet]))
    return out


OFFICE = re.compile(r"(?i)\\(winword|excel|powerpnt|outlook|msaccess|onenote|acrord32|acrobat)\.exe$")
SHELLS = re.compile(r"(?i)\\(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)\.exe$")


@rule(id="WH-007", title="Office or PDF reader started a shell", severity="high", mitre="T1204.002 / T1566.001",
      needs="Process creation (Security 4688 with 'Include command line', or Sysmon 1)",
      advice="This is the typical chain of a malicious attachment (macro document -> PowerShell). Find the "
             "document that was open, check where it came from, and isolate the host.")
def office_child(events, info):
    out = []
    for e in _of(events, 4688, 1):
        parent = e.get("ParentProcessName") or e.get("ParentImage")
        child = e.get("NewProcessName") or e.get("Image")
        if OFFICE.search(parent) and SHELLS.search(child):
            out.append(Finding(info, f"{parent.split(chr(92))[-1]} -> {child.split(chr(92))[-1]}", [e],
                               details=[" ".join(e.get("CommandLine").split())[:180]]))
    return out


SUSPICIOUS_PATH = re.compile(r"(?i)(\\temp\\|\\appdata\\|\\users\\public\\|\\programdata\\[^\\]+\.exe|"
                             r"powershell|cmd(\.exe)?\s*/c|mshta|rundll32|regsvr32|\\downloads\\)")


@rule(id="WH-008", title="Suspicious service or scheduled task", severity="high", mitre="T1543.003 / T1053.005",
      needs="System log 7045 (service installed), Security 4698 (scheduled task created)",
      advice="Attackers install services and tasks to survive reboots. Check the binary path, who installed "
             "it, and remove it if it is not known software.")
def persistence(events, info):
    out = []
    for e in _of(events, 7045):
        path = e.get("ImagePath")
        if SUSPICIOUS_PATH.search(path):
            out.append(Finding(info, f"Service '{e.get('ServiceName')}' installed with a suspicious path", [e],
                               details=[path[:200]]))
    for e in _of(events, 4698):
        content = e.get("TaskContent")
        parts = re.findall(r"<(?:Command|Arguments)>(.*?)</(?:Command|Arguments)>", content, re.S)
        cmd = " ".join(p.strip() for p in parts) or content
        if SUSPICIOUS_PATH.search(content):
            out.append(Finding(info, f"Scheduled task '{e.get('TaskName')}' created by '{e.get('SubjectUserName')}'"
                                     " runs from a suspicious location", [e], details=[cmd[:200]], severity="medium"))
    return out


def _public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


@rule(id="WH-009", title="Remote Desktop logon from the internet", severity="medium", mitre="T1133 / T1021.001",
      needs="Security log 4624 (logon type 10)",
      advice="RDP should not be reachable from the internet. Put it behind a VPN or gateway with MFA, and "
             "confirm this logon was the real user.")
def rdp_public(events, info):
    hits = [e for e in _of(events, 4624) if e.get("LogonType") == "10" and _public(e.get("IpAddress"))]
    return [Finding(info, f"RDP logon as '{e.get('TargetUserName')}' from public address {e.get('IpAddress')}",
                    [e]) for e in hits]


@rule(id="WH-010", title="Microsoft Defender protection turned off", severity="high", mitre="T1562.001",
      needs="Microsoft-Windows-Windows Defender/Operational (5001, 5007, 5010, 5012)",
      advice="Turn real-time protection back on, remove unknown exclusions, and find out what changed it.")
def defender(events, info):
    out = []
    for e in events:
        if "defender" not in (e.provider + e.channel).lower():
            continue
        if e.event_id in (5001, 5010, 5012):
            out.append(Finding(info, "Defender protection was disabled (event %d)" % e.event_id, [e]))
        elif e.event_id == 5007 and re.search(r"(?i)Exclusions", e.get("New Value") + e.get("NewValue")):
            out.append(Finding(info, "Defender exclusion added", [e],
                               details=[(e.get("New Value") or e.get("NewValue"))[:200]], severity="medium"))
    return out


@rule(id="WH-011", title="Credential dumping: LSASS memory accessed", severity="critical", mitre="T1003.001",
      needs="Sysmon event 10 (ProcessAccess) with lsass.exe as target",
      advice="Reading LSASS memory is how tools like Mimikatz steal passwords and hashes. Isolate the host, "
             "and reset credentials of everyone who logged on to it.")
def lsass(events, info):
    out = []
    benign = re.compile(r"(?i)\\(MsMpEng|svchost|wininit|csrss|lsm|MRT|taskmgr|vmtoolsd)\.exe$")
    for e in _of(events, 10):
        if not e.get("TargetImage").lower().endswith("\\lsass.exe"):
            continue
        source = e.get("SourceImage")
        access = e.get("GrantedAccess").lower()
        if benign.search(source) or access in ("0x1000", "0x400"):
            continue
        out.append(Finding(info, f"{source.split(chr(92))[-1]} opened lsass.exe (access {access})", [e]))
    return out


def run_rules(events: list[Event], only: set[str] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for info, fn in RULES:
        if only and info.id.lower() not in only:
            continue
        findings.extend(fn(events))
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return sorted(findings, key=lambda f: (order[f.level], f.events[0].time if f.events else 0))
