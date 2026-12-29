# Day 01 — GRC Risk Register

A fully working **Governance, Risk & Compliance (GRC)** risk register in pure Python (no dependencies).

Add risks, score them automatically (**likelihood × impact**), list them by severity, summarise counts by level, and export to CSV for audit reporting. Each risk can be mapped to a control framework such as **ISO/IEC 27001** or **NIST CSF**.

## Run it

```bash
python3 risk_register.py add "Weak passwords" --asset VPN --threat "Credential stuffing" --likelihood 4 --impact 5 --owner IT --control "Enforce MFA" --framework "ISO 27001 A.5.17"
python3 risk_register.py add "Unpatched server" --asset "Web server" --threat "Remote exploit" --likelihood 3 --impact 4 --framework "NIST CSF PR.IP"
python3 risk_register.py list
python3 risk_register.py summary
python3 risk_register.py export risks.csv
```

## GUI (web interface)

```bash
python3 gui.py
```

Then open **http://127.0.0.1:8000** in your browser. Add risks with the form, see them sorted by score with colour-coded levels (Critical / High / Medium / Low), and a live summary. No extra libraries needed.

## Risk levels

| Score | Level |
|---|---|
| 20–25 | Critical |
| 15–19 | High |
| 8–14 | Medium |
| 1–7 | Low |

## Tests

```bash
python3 -m pytest -q
```

## Skills shown

GRC · Risk assessment · ISO/IEC 27001 · NIST CSF · Python · CLI design · CSV reporting
