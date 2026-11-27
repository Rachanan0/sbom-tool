"""Enrich pip components with license data from the PyPI JSON API."""
import json
import re
import urllib.request


def _fetch(name, version):
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    try:
        with urllib.request.urlopen(url, timeout=20) as r:
            return json.load(r)["info"]
    except Exception:
        return None


def _license_for(info):
    expr = (info.get("license_expression") or "").strip()
    if expr:
        if re.search(r"\s(OR|AND|WITH)\s", expr):
            return {"expression": expr}
        return {"license": {"id": expr}}
    for c in info.get("classifiers") or []:
        if c.startswith("License ::") and not c.endswith("OSI Approved"):
            return {"license": {"name": c.split("::")[-1].strip()}}
    lic = (info.get("license") or "").strip()
    if lic and len(lic) <= 100 and "\n" not in lic:
        return {"license": {"name": lic}}
    return None


def enrich(bom):
    found = missing = 0
    for comp in bom["components"]:
        purl = comp.get("purl", "")
        if not purl.startswith("pkg:pypi/") or not comp.get("version") or comp.get("licenses"):
            continue
        info = _fetch(comp["name"], comp["version"])
        lic = _license_for(info) if info else None
        if lic:
            comp["licenses"] = [lic]
            found += 1
        else:
            missing += 1
    return found, missing
