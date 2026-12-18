<h1 align="center">🔎 WinHunt</h1>

<p align="center">
  <b>Read-only threat hunting in Windows event logs.</b><br>
  Finds brute force, password spraying, new admins, encoded PowerShell, disabled Defender, credential dumping
  and wiped logs – with the exact event records as evidence.
</p>

<p align="center">
  <a href="https://github.com/cagri-yalcin/winhunt/actions/workflows/tests.yml"><img alt="Tests" src="https://img.shields.io/github/actions/workflow/status/cagri-yalcin/winhunt/tests.yml?branch=main&label=tests&logo=github"></a>
  <a href="https://github.com/cagri-yalcin/winhunt/actions/workflows/live-windows.yml"><img alt="Live Windows test" src="https://img.shields.io/github/actions/workflow/status/cagri-yalcin/winhunt/live-windows.yml?branch=main&label=live%20windows%20test&logo=windows"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="Dependencies" src="https://img.shields.io/badge/dependencies-none-success">
  <img alt="MITRE ATT&CK" src="https://img.shields.io/badge/MITRE-ATT%26CK-c0392b">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-blue">
</p>

---

```text
$ winhunt examples/attack-scenario.xml
winhunt 0.1.0 - 31 events from 2026-12-18T19:00 to 2026-12-18T19:26 UTC - hosts: WS-CAGRI

[CRITICAL] WH-003  Successful logon after repeated failures  (T1110 / T1078)
            'administrator' logged on from 203.0.113.50 after 14 failed attempts (logon type 10)
[CRITICAL] WH-011  Credential dumping: LSASS memory accessed  (T1003.001)
            svc.exe opened lsass.exe (access 0x1010)
[HIGH    ] WH-002  Password spraying  (T1110.003)
            203.0.113.50 tried 7 different accounts within 30 minutes
[HIGH    ] WH-005  New account or privileged group membership  (T1136.001 / T1098)
            'CN=support$' added to group 'Administrators' by 'Administrator'
[HIGH    ] WH-006  Suspicious PowerShell  (T1059.001 / T1027)
            PowerShell runs a string as code (Invoke-Expression), downloads content
[HIGH    ] WH-004  Audit log cleared  (T1070.001)
            Log cleared by 'support$' on WS-CAGRI
...
Findings: 2 critical, 8 high, 1 medium
```

The example is a synthetic intrusion story (password spraying → brute force → RDP logon → new hidden admin →
Defender off → download cradle → malicious service → LSASS dump → log wipe), mixed with normal noise such as a
user mistyping their own password once. WinHunt flags the attack and ignores the noise.

<p align="center"><img src="docs/assets/report.png" alt="WinHunt HTML report" width="85%"></p>

## Why

[LogSentry](https://github.com/cagri-yalcin/logsentry) hunts attacks in Linux server logs. Most office
networks, though, run Windows – and the evidence of an intrusion is usually already in the event log; nobody
looked. WinHunt reads the logs Windows writes anyway, applies 11 well-known detection patterns, and points to
the exact records so an analyst can open them in Event Viewer and verify.

| | |
|---|---|
| 🧭 **11 detections, ATT&CK-mapped** | Brute force, spraying, success-after-failures, log clearing, new admins, suspicious PowerShell, Office → shell, malicious services/tasks, public RDP, Defender tampering, LSASS access |
| 🧾 **Evidence, not guesses** | Every finding lists `Channel#RecordID (EventID)`, first/last time, host and what to do next |
| 🎯 **Noise-aware** | Time-window thresholds (10 failures in 5 min, 5 accounts in 30 min), service logons ignored, Defender's own LSASS scans ignored, single weak PowerShell signals ignored |
| 🖥️ **Live or offline** | `--live` reads this PC's logs with Windows' own `wevtutil`; or analyse XML exported from another machine |
| 🛡️ **Read-only and safe parsing** | Only ever runs `wevtutil qe` (query). Logs are attacker-controlled input: DTDs/entities are refused (no XXE / billion laughs), HTML report escapes everything and forbids scripts |
| 📦 **Zero dependencies** | Python 3.10+ standard library. Works on Windows, analyses exports on any OS |

## Quick start

On your own Windows PC (open the terminal **as Administrator** – the Security log needs it):

```bat
git clone https://github.com/cagri-yalcin/winhunt
cd winhunt
pip install .
winhunt --live --days 7 --out report
```

Or export logs from a machine and analyse them anywhere:

```bat
wevtutil qe Security /f:xml /rd:true /c:50000 > security.xml
wevtutil qe "Microsoft-Windows-PowerShell/Operational" /f:xml /c:20000 > powershell.xml
winhunt security.xml powershell.xml --out report
```

Try it without Windows: `winhunt examples/attack-scenario.xml --out report`

| Option | |
|---|---|
| `--live` | read this machine's logs (Security, System, PowerShell, Defender, Sysmon if installed) |
| `--days N` | with `--live`: how far back (1-90, default 7) |
| `--out DIR` | write `report.json` and `report.html` |
| `--only WH-001,WH-006` | run some rules only |
| `--fail-on high` | exit code 1 if a finding of that severity or worse exists (CI) |

## Detections

| ID | Detection | ATT&CK | Needs |
|---|---|---|---|
| WH-001 | Password brute force (≥10 failures / 5 min, same user + source) | T1110.001 | Security 4625 |
| WH-002 | Password spraying (≥5 accounts / 30 min from one source) | T1110.003 | Security 4625 |
| WH-003 | Successful logon after ≥5 failures from the same source | T1110 / T1078 | Security 4624, 4625 |
| WH-004 | Audit log cleared | T1070.001 | Security 1102, System 104 |
| WH-005 | New account; member added to a group (Administrators/RDP users = high) | T1136.001 / T1098 | Security 4720, 4728/4732/4756 |
| WH-006 | Suspicious PowerShell: encoded commands, download-and-run, AMSI or Defender tampering | T1059.001 / T1027 | PowerShell 4104, Security 4688, Sysmon 1 |
| WH-007 | Word/Excel/Outlook/PDF reader starts a shell | T1204.002 / T1566.001 | Security 4688, Sysmon 1 |
| WH-008 | Service or scheduled task running from Temp/AppData/Public or via PowerShell/cmd | T1543.003 / T1053.005 | System 7045, Security 4698 |
| WH-009 | RDP logon from a public IP address | T1133 / T1021.001 | Security 4624 (type 10) |
| WH-010 | Defender real-time protection disabled, exclusion added | T1562.001 | Defender 5001/5007/5010/5012 |
| WH-011 | A process opened LSASS memory (credential dumping) | T1003.001 | Sysmon 10 |

> **No findings ≠ no attack.** Several detections depend on audit policies that are off by default
> (process command lines, script block logging, Sysmon). The HTML report lists which log each rule needs.

## Tested on real Windows

The [**live-windows** workflow](https://github.com/cagri-yalcin/winhunt/actions/workflows/live-windows.yml)
runs on a fresh GitHub Windows Server VM on every push: it creates a throw-away local administrator and runs a
suspicious-looking (harmless) PowerShell command, then runs `winhunt --live` against the VM's own logs and
fails if either is not detected. The report is attached to each run. Real output:

```text
winhunt 0.1.0 - 844 events from 2026-12-18T20:17 to 2026-12-18T20:20 UTC - hosts: runnervm8z2it
[collect] Security: ok (586 events)
[collect] System: ok (3 events)
[collect] Microsoft-Windows-PowerShell/Operational: ok (1 events)
[collect] PowerShellCore/Operational: ok (236 events)
[collect] Microsoft-Windows-Windows Defender/Operational: ok (18 events)
[collect] Microsoft-Windows-Sysmon/Operational: skipped: channel not present on this machine

[HIGH] WH-006  PowerShell decodes Base64 at run time, runs a string as code (Invoke-Expression),
               calls native Windows APIs from PowerShell (in-memory loader pattern)
[HIGH] WH-005  'winhunt_test' added to group 'Administrators' by 'runneradmin'
[MED ] WH-005  Account 'winhunt_test' created by 'runneradmin'
```

The first real run found two things the synthetic tests had missed, both now fixed and covered by a test:
local group changes log the new member only as a SID (`MemberName` is `-`), so WinHunt now resolves the SID from
the account-creation event; and Windows puts every new local user into the built-in `None` group, which is
noise, not a signal.

## Tests

37 tests (95% coverage) on Linux and Windows: parser edge cases (no root element, UTF-16 exports, DTD/XXE
refusal, malformed XML), true positive **and** false-positive cases for every rule, HTML escaping of
attacker-controlled script blocks, and the live collector with a fake `wevtutil` (it must only ever query).

```bash
pip install -e .[dev] && pytest
```

## AI usage

Developed with assistance from Claude (Anthropic). I chose the detections and test scenarios and verified the
results on real Windows logs.

## Türkçe özet

**WinHunt**, Windows olay loglarında saldırı izi arayan, **hiçbir şeyi değiştirmeyen** bir Python aracıdır.
Parola deneme ve püskürtme saldırılarını, çok sayıda başarısız denemeden sonra gelen başarılı girişi, silinen
logları, gizlice eklenen yönetici hesaplarını, şifreli ve indir-çalıştır PowerShell komutlarını, Office'in komut
satırı açmasını, Temp klasöründen çalışan servisleri, internetten RDP girişini, Defender'ın kapatılmasını ve LSASS
belleğine erişimi (parola çalma) bulur. Her bulgu MITRE ATT&CK karşılığı, Olay Görüntüleyicisi'nde açılabilecek
kayıt numaraları ve yapılacaklarla birlikte gelir. `--live` ile kendi bilgisayarındaki logları okur. Gerçek bir
Windows sanal makinesinde GitHub Actions ile her güncellemede test edilir.

## Author

**Çağrı Yalçın** — cybersecurity (purple team) · Python ·
[GitHub](https://github.com/cagri-yalcin) ·
[LinkedIn](https://www.linkedin.com/in/cagri-yalcin/) ·
[Freelancer](https://www.freelancer.com/u/cagriyalcin05)

MIT licensed. Only analyse logs of systems you own or are allowed to investigate.
