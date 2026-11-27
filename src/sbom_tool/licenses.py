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


SPDX = {
    "MIT": "MIT", "MIT License": "MIT",
    "Apache Software License": "Apache-2.0", "Apache 2.0": "Apache-2.0",
    "Apache License 2.0": "Apache-2.0", "Apache-2.0": "Apache-2.0",
    "BSD License": "BSD-3-Clause", "BSD": "BSD-3-Clause",
    "BSD-3-Clause": "BSD-3-Clause", "BSD-2-Clause": "BSD-2-Clause",
    "ISC License (ISCL)": "ISC", "ISC": "ISC",
    "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "GNU General Public License v3 (GPLv3)": "GPL-3.0-only",
    "GNU General Public License v2 (GPLv2)": "GPL-2.0-only",
    "GNU Lesser General Public License v3 (LGPLv3)": "LGPL-3.0-only",
    "Python Software Foundation License": "PSF-2.0",
    "The Unlicense (Unlicense)": "Unlicense",
}


def _entry(name):
    spdx = SPDX.get(name)
    return {"license": {"id": spdx}} if spdx else {"license": {"name": name}}


def _license_for(info):
    expr = (info.get("license_expression") or "").strip()
    if expr:
        if re.search(r"\s(OR|AND|WITH)\s", expr):
            return {"expression": expr}
        return _entry(expr)
    for c in info.get("classifiers") or []:
        if c.startswith("License ::") and not c.endswith("OSI Approved"):
            return _entry(c.split("::")[-1].strip())
    lic = (info.get("license") or "").strip()
    if lic and len(lic) <= 100 and "\n" not in lic:
        return _entry(lic)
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
