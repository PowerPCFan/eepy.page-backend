#!/usr/bin/env python3

# ruff: noqa: EXE001, S310, PLR2004

# =====================================================================================================================
# Important Setup
# =====================================================================================================================

# Set this as a crontab:

# 1. Run `crontab -e`
# 2. Add this on a new line: */5 * * * * /usr/bin/python3 /home/<user>/ddns.py >> /home/<user>/ddns.log 2>&1

# It will run every 5 minutes and output the results to ~/ddns.log
# Make sure to replace <user> with your username!

# Also, make sure to fill in your eepy.page API key below, and your desired domain.

# =====================================================================================================================

import ipaddress
import json
import urllib.request
from pathlib import Path

domain = "YOUR_DOMAIN.eepy.page"
api_key = "YOUR_API_KEY"
cache = Path.home() / ".cache" / "eepy-ddns-ip"

ip = urllib.request.urlopen("https://ipv4.myip.wtf/text", timeout=10).read().decode().strip()
ip = str(ipaddress.IPv4Address(ip))

if cache.exists() and cache.read_text().strip() == ip:
    raise SystemExit(0)

req = urllib.request.Request(
    "https://api.eepy.page/api/domain",
    data=json.dumps({"domain": domain, "type": "A", "values": [ip]}).encode(),
    method="PATCH",
    headers={
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    },
)

with urllib.request.urlopen(req, timeout=15) as resp:
    assert resp.status == 200, resp.read().decode()

cache.parent.mkdir(parents=True, exist_ok=True)
cache.write_text(ip + "\n")
print(f"Updated: {domain} -> {ip}")
