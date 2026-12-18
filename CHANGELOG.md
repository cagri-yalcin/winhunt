# Changelog

## 0.1.0

- 11 ATT&CK-mapped detections over Security, System, PowerShell, Defender and Sysmon logs.
- `--live` collection with `wevtutil qe` (read-only), or offline XML exports (UTF-8/UTF-16, with or without root element).
- Safe parsing: DTD/entity declarations refused, size cap; HTML report escaped with a no-script CSP.
- Console, JSON and HTML reports; `--only`, `--fail-on` for CI.
- Local group member SIDs resolved to names; built-in "None" group ignored (found on a real Windows VM).
- PowerShell 7 (PowerShellCore/Operational) log collected too.
- 37 tests on Linux and Windows; live test on a real GitHub Windows VM.
