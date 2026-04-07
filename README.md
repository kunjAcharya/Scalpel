# Scalpel

A command-line malware triage toolkit for static analysis of suspicious files. Built for security analysts who need fast, structured first-pass analysis without running unknown code.

---

## What It Does

Scalpel runs four analysis stages on any file in a single command:

1. **File type detection** — identifies what the file actually is, regardless of its extension
2. **Metadata extraction** — pulls creation timestamps, encoding, MIME type, and flags inconsistencies
3. **Suspicious string extraction** — scans for hardcoded IPs, URLs, commands, registry keys, and known malware keywords
4. **VirusTotal lookup** — hashes the file and checks it against 70+ antivirus engines without uploading the file itself

---

## Tools Used

- `file` — file type identification
- `exiftool` — metadata extraction
- `strings` — readable string extraction
- VirusTotal API v3 — threat intelligence lookup

---

## Setup
```bash
pip install requests
```

Get a free VirusTotal API key at virustotal.com, then open `analyze.py` and `triage.py` and replace `YOUR_API_KEY_HERE` with your key.

---

## Usage

Full analysis:
```bash
python3 analyze.py <filepath>
```

Quick hash check only:
```bash
python3 triage.py <filepath>
```

---

## Example Output

Target : eicar.txt
Time   : 2026-04-07 17:57:59
[1] FILE TYPE
eicar.txt: EICAR virus test files
[2] METADATA (exiftool)
File Size : 68 bytes
File Type : TXT
MIME Type : text/plain
[3] SUSPICIOUS STRINGS
No suspicious strings found
[4] VIRUSTOTAL
THE_API_KEY
Name:       eicar.com-21457
Malicious:  67
Suspicious: 0
Undetected: 2
Harmless:   0
Analysis complete.

---

## Important

Never run unknown malware on your host machine. Always use an isolated VM with no network access for dynamic analysis. Scalpel is designed for static analysis only.

---

## Disclaimer

This tool is for educational and defensive security research purposes only. Only analyse files you have permission to examine.

---

*Built as part of a cybersecurity portfolio — Kunj Acharya, Bachelor of IT (Cybersecurity), CQU Melbourne*
