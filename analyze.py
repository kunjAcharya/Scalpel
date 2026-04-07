import hashlib
import requests
import sys
import os
import subprocess
import json
from datetime import datetime

API_KEY = "YOUR_API_KEY_HERE"

def banner():
    print("""
\033[32m
  ___  _  _  ___  _    _  _  ___  ___ 
 / _ \| \| |/ _ \| |  | \| |/ _ \/ __|
| (_) | .` | (_) | |__| .` | (_) \__ |
 \___/|_|\_|\___/|____|_|\_|\___/|___/
 
 Malware Triage Tool — by Kunj Acharya
\033[0m""")

def run_command(cmd):
    result = subprocess.run(cmd, capture_output=True, text=True)
    return result.stdout.strip()

def get_hash(filepath):
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)
    return sha256.hexdigest()

def check_virustotal(file_hash):
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": API_KEY}
    response = requests.get(url, headers=headers)
    if response.status_code == 200:
        data = response.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]
        name = data["data"]["attributes"].get("meaningful_name", "Unknown")
        return {
            "name": name,
            "malicious": stats["malicious"],
            "suspicious": stats["suspicious"],
            "undetected": stats["undetected"],
            "harmless": stats["harmless"]
        }
    elif response.status_code == 404:
        return {"error": "Not found in VirusTotal — file may be new or unknown"}
    else:
        return {"error": f"VirusTotal error: {response.status_code}"}

def extract_suspicious_strings(filepath):
    result = subprocess.run(["strings", filepath], capture_output=True, text=True)
    all_strings = result.stdout.splitlines()
    keywords = ["http", "cmd", "powershell", "reg", "HKEY", "wget", "curl",
                "exec", "eval", "base64", "socket", "connect", "download",
                "payload", "inject", "shell", "bypass"]
    hits = [s for s in all_strings if any(k.lower() in s.lower() for k in keywords)]
    return hits[:20]

def analyze(filepath):
    banner()
    print(f"Target : {filepath}")
    print(f"Time   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-" * 60)

    print("\n[1] FILE TYPE")
    file_type = run_command(["file", filepath])
    print(f"    {file_type}")

    print("\n[2] METADATA (exiftool)")
    exif = run_command(["exiftool", filepath])
    for line in exif.splitlines():
        print(f"    {line}")

    print("\n[3] SUSPICIOUS STRINGS")
    hits = extract_suspicious_strings(filepath)
    if hits:
        for h in hits:
            print(f"    \033[31m>> {h}\033[0m")
    else:
        print("    No suspicious strings found")

    print("\n[4] VIRUSTOTAL")
    file_hash = get_hash(filepath)
    print(f"    SHA256: {file_hash}")
    vt = check_virustotal(file_hash)
    if "error" in vt:
        print(f"    {vt['error']}")
    else:
        print(f"    Name:       {vt['name']}")
        print(f"    \033[31mMalicious:  {vt['malicious']}\033[0m")
        print(f"    Suspicious: {vt['suspicious']}")
        print(f"    Undetected: {vt['undetected']}")
        print(f"    Harmless:   {vt['harmless']}")

    print("\n" + "-" * 60)
    print("Analysis complete.")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 analyze.py <filepath>")
        sys.exit(1)
    filepath = sys.argv[1]
    if not os.path.exists(filepath):
        print(f"File not found: {filepath}")
        sys.exit(1)
    analyze(filepath)
