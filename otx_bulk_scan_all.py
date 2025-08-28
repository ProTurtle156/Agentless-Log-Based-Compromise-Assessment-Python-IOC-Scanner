import os, re, json, requests
from glob import glob

OTX_API_KEY = "1cfa22f3e594f27dff8a672b0d9aef6224d7ca4f49b7953e62efc8df45ce72cc"
HEADERS = {"X-OTX-API-KEY": OTX_API_KEY}
OTX_BASE = "https://otx.alienvault.com/api/v1/indicators"
LOG_DIR = "./json_logs"

ioc_extractors = {
    "IPv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "domain": re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I),
    "hostname": re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b"),
    "url": re.compile(r"https?://[^\s\"']+"),
    "file": re.compile(r"\b[A-Fa-f0-9]{32}\b|\b[A-Fa-f0-9]{40}\b|\b[A-Fa-f0-9]{64}\b"),
    "email": re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
    "cve": re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
}

ioc_type_to_otx_endpoint = {
    "IPv4": "IPv4",
    "domain": "domain",
    "hostname": "hostname",
    "url": "url",
    "file": "file",
    "email": "email",
    "cve": "cve"
}

def otx_lookup(ioc_type, value):
    endpoint = ioc_type_to_otx_endpoint[ioc_type]
    url = f"{OTX_BASE}/{endpoint}/{value}/general"
    try:
        res = requests.get(url, headers=HEADERS, timeout=5)
        if res.status_code != 200:
            return None
        data = res.json()
        pulse_count = data.get("pulse_info", {}).get("count", 0)
        return pulse_count
    except:
        return None

def extract_iocs_from_dict(obj, ioc_map):
    if isinstance(obj, dict):
        for v in obj.values():
            extract_iocs_from_dict(v, ioc_map)
    elif isinstance(obj, list):
        for item in obj:
            extract_iocs_from_dict(item, ioc_map)
    elif isinstance(obj, str):
        for ioc_type, pattern in ioc_extractors.items():
            for match in pattern.findall(obj):
                ioc_map.setdefault(ioc_type, set()).add(match)

def scan_local_json_logs():
    seen = {key: set() for key in ioc_extractors}
    for file_path in glob(os.path.join(LOG_DIR, "*.json")):
        with open(file_path, "r") as f:
            try:
                logs = json.load(f)
                if isinstance(logs, dict):
                    logs = [logs]
                for log in logs:
                    iocs = {}
                    extract_iocs_from_dict(log, iocs)
                    for ioc_type, values in iocs.items():
                        for value in values:
                            if value not in seen[ioc_type]:
                                seen[ioc_type].add(value)
                                count = otx_lookup(ioc_type, value)
                                if count:
                                    print(f"🚨 {ioc_type.upper()} - {value} is MALICIOUS (found in {count} pulses)")
                                elif count == 0:
                                    print(f"✅ {ioc_type.upper()} - {value} is clean")
            except Exception as e:
                print(f"❌ Error reading {file_path}: {e}")

if __name__ == "__main__":
    scan_local_json_logs()

