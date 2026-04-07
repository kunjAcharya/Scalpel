import hashlib
import requests
import sys
import os

API_KEY = "SHA256:ZIFhqlwxmZgWAI8+Xvw41iSccKGBCmPRMBnHNEJheZk"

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
        print(f"\nFile: {name}")
        print(f"Hash: {file_hash}")
        print(f"Malicious:  {stats['malicious']}")
        print(f"Suspicious: {stats['suspicious']}")
        print(f"Undetected: {stats['undetected']}")
        print(f"Harmless:   {stats['harmless']}")
    elif response.status_code == 404:
        print(f"\nHash not found in VirusTotal: {file_hash}")
        print("File has never been seen before or is brand new.")
    else:
        print(f"Error: {response.status_code}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 triage.py <filepath>")
        sys.exit(1)
    filepath = sys.argv[1]
    if not os.path.exists(filepath):
        print(f"File not found: {filepath}")
        sys.exit(1)
    file_hash = get_hash(filepath)
    print(f"Scanning {filepath}...")
    check_virustotal(file_hash)
