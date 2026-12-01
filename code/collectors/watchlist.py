"""Client watchlist (FR-19): which client runs which product.

The file is code/watchlist/clients.yml, mounted read-only at /watchlist in the container.
"""
import os
import re
from pathlib import Path

import yaml

WATCHLIST_FILE = Path(os.environ.get("WATCHLIST_FILE", "/watchlist/clients.yml"))


def norm(s):
    """Same normalization as the Logstash pipelines: lower case, letters and digits only."""
    return re.sub(r"[^a-z0-9]", "", str(s or "").lower())


def load(path=WATCHLIST_FILE):
    data = yaml.safe_load(Path(path).read_text()) or {}
    clients = []
    for c in data.get("clients", []):
        products = []
        for p in c.get("products", []):
            vendor = norm(p.get("vendor"))
            if not vendor:
                continue
            products.append({"vendor": vendor, "product": norm(p.get("product")) or None})
        clients.append({
            "name": c["name"],
            "domains": [d.lower() for d in c.get("domains", [])],
            "products": products,
        })
    return clients


def match(clients, vendors, pairs):
    """Return {client name: [matched "vendor:product" or "vendor:*"]} for one CVE.

    vendors: normalized vendors affected by the CVE
    pairs:   normalized "vendor:product" pairs affected by the CVE
    """
    vendors, pairs = set(vendors or []), set(pairs or [])
    result = {}
    for c in clients:
        hits = []
        for p in c["products"]:
            if p["product"] is None:
                if p["vendor"] in vendors:
                    hits.append(f"{p['vendor']}:*")
            elif f"{p['vendor']}:{p['product']}" in pairs:
                hits.append(f"{p['vendor']}:{p['product']}")
        if hits:
            result[c["name"]] = hits
    return result
