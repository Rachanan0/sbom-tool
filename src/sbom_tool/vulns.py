"""Check a CycloneDX SBOM against OSV.dev.  Usage: python -m sbom_tool.vulns bom.json"""
import json
import sys
import urllib.request

OSV = "https://api.osv.dev/v1"


def _post(url, payload):
    req = urllib.request.Request(url, json.dumps(payload).encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def _get(url):
    with urllib.request.urlopen(url, timeout=30) as r:
        return json.load(r)


def check(bom):
    comps = [c for c in bom["components"] if c.get("version") and c.get("purl")]
    skipped = len(bom["components"]) - len(comps)
    findings = []
    for i in range(0, len(comps), 100):
        batch = comps[i:i + 100]
        res = _post(f"{OSV}/querybatch",
                    {"queries": [{"package": {"purl": c["purl"]}} for c in batch]})
        for comp, r in zip(batch, res["results"]):
            for v in r.get("vulns", []):
                d = _get(f"{OSV}/vulns/{v['id']}")
                findings.append({
                    "component": f"{comp['name']}@{comp['version']}",
                    "id": v["id"],
                    "aliases": [a for a in d.get("aliases", []) if a.startswith("CVE-")],
                    "summary": d.get("summary", "(no summary)"),
                    "severity": (d.get("database_specific") or {}).get("severity", "UNKNOWN"),
                })
    merged = {}
    for f in findings:
        key = (f["component"], f["aliases"][0] if f["aliases"] else f["id"])
        cur = merged.setdefault(key, {**f, "ids": []})
        cur["ids"].append(f["id"])
        if cur["summary"] == "(no summary)":
            cur["summary"] = f["summary"]
        if cur["severity"] == "UNKNOWN":
            cur["severity"] = f["severity"]
    order = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    out = sorted(merged.values(), key=lambda x: (order.get(x["severity"], 4), x["component"]))
    return out, skipped


def main():
    if len(sys.argv) != 2:
        print("usage: python -m sbom_tool.vulns <bom.json>", file=sys.stderr)
        return 2
    bom = json.load(open(sys.argv[1]))
    findings, skipped = check(bom)
    for f in findings:
        ids = ", ".join(dict.fromkeys(f["ids"] + f["aliases"]))
        print(f"[{f['severity']}] {f['component']:<26} {ids}\n    {f['summary'][:110]}")
    print(f"\n{len(findings)} advisories found; {skipped} unpinned component(s) skipped",
          file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
