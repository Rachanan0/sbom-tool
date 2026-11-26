"""Scanners return (components, deps, direct).

components: {bom_ref: component_dict}
deps:       {bom_ref: set(bom_ref)}
direct:     set(bom_ref) depended on by the project itself
"""
import base64
import json
import re
from pathlib import Path
from urllib.parse import quote

HASH_ALGS = {"sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}


# ── helpers ────────────────────────────────────────────────────
def npm_purl(name, version):
    if name.startswith("@") and "/" in name:
        ns, n = name.split("/", 1)
        return f"pkg:npm/{quote(ns, safe='')}/{quote(n, safe='')}@{quote(version, safe='')}"
    return f"pkg:npm/{quote(name, safe='')}@{quote(version, safe='')}"


def sri_to_hash(sri):
    if not sri:
        return None
    algo, _, b64 = sri.split()[0].partition("-")
    if algo not in HASH_ALGS:
        return None
    try:
        return {"alg": HASH_ALGS[algo], "content": base64.b64decode(b64).hex()}
    except Exception:
        return None


def license_entry(lic):
    if not isinstance(lic, str) or not lic:
        return None
    if re.search(r"\s(OR|AND|WITH)\s", lic):
        return {"expression": lic}
    return {"license": {"name": lic}}


# ── npm ────────────────────────────────────────────────────────
def scan_package_lock(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    components, deps, direct = {}, {}, set()

    if "packages" in data:  # lockfileVersion 2/3
        pk = data["packages"]
        refs = {}
        for key, info in pk.items():
            if key == "" or info.get("link"):
                continue
            version = info.get("version")
            if not version:
                continue
            name = info.get("name") or key.split("node_modules/")[-1]
            purl = npm_purl(name, version)
            refs[key] = purl
            comp = components.setdefault(purl, {
                "type": "library", "bom-ref": purl, "name": name,
                "version": version, "purl": purl, "scope": "required",
            })
            if info.get("dev") or info.get("optional") or info.get("devOptional"):
                comp["scope"] = "optional"
            h = sri_to_hash(info.get("integrity"))
            if h and "hashes" not in comp:
                comp["hashes"] = [h]
            lic = license_entry(info.get("license"))
            if lic and "licenses" not in comp:
                comp["licenses"] = [lic]

        def resolve(frm, dep):
            base = frm
            while True:
                cand = f"{base}/node_modules/{dep}" if base else f"node_modules/{dep}"
                if cand in refs:
                    return refs[cand]
                if not base:
                    return None
                i = base.rfind("/node_modules/")
                base = base[:i] if i >= 0 else ""

        for key, ref in refs.items():
            info = pk[key]
            s = deps.setdefault(ref, set())
            for field in ("dependencies", "optionalDependencies"):
                for d in (info.get(field) or {}):
                    r = resolve(key, d)
                    if r:
                        s.add(r)

        root = pk.get("", {})
        for field in ("dependencies", "devDependencies", "optionalDependencies"):
            for d in (root.get(field) or {}):
                r = resolve("", d)
                if r:
                    direct.add(r)

    elif "dependencies" in data:  # lockfileVersion 1 (components only, no graph)
        def walk(tree):
            for name, info in tree.items():
                version = info.get("version")
                if version:
                    purl = npm_purl(name, version)
                    comp = components.setdefault(purl, {
                        "type": "library", "bom-ref": purl, "name": name,
                        "version": version, "purl": purl,
                        "scope": "optional" if info.get("dev") else "required",
                    })
                    h = sri_to_hash(info.get("integrity"))
                    if h and "hashes" not in comp:
                        comp["hashes"] = [h]
                walk(info.get("dependencies") or {})
        walk(data["dependencies"])
        direct = set(components)

    return components, deps, direct


# ── pip ────────────────────────────────────────────────────────
_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")


def _norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _logical_lines(text):
    buf = ""
    for raw in text.splitlines():
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
            continue
        yield buf + raw
        buf = ""
    if buf:
        yield buf


def scan_requirements(path, _seen=None):
    path = Path(path).resolve()
    _seen = _seen if _seen is not None else set()
    components, deps, direct = {}, {}, set()
    if path in _seen:
        return components, deps, direct
    _seen.add(path)

    for raw in _logical_lines(path.read_text(encoding="utf-8")):
        line = re.sub(r"(^|\s)#.*$", "", raw).strip()
        if not line:
            continue
        if line.startswith(("-r ", "--requirement ", "--requirement=")):
            target = re.split(r"[=\s]+", line, maxsplit=1)[1].strip()
            c, d, di = scan_requirements(path.parent / target, _seen)
            components.update(c); deps.update(d); direct |= di
            continue
        if line.startswith("-") or re.match(r"^(https?:|git\+|file:)", line):
            continue

        hashes = []
        for algo, hexd in re.findall(r"--hash=(\w+):([0-9a-fA-F]+)", line):
            if algo.lower() in HASH_ALGS:
                hashes.append({"alg": HASH_ALGS[algo.lower()], "content": hexd.lower()})
        line = re.sub(r"\s--hash=\S+", "", line)

        spec = line.split(";")[0].strip()
        m = _REQ.match(spec)
        if not m:
            continue
        name = _norm(m.group(1))
        rest = m.group(3).strip()
        pin = re.fullmatch(r"===?\s*([^\s,*]+)", rest)

        if pin:
            version = pin.group(1)
            purl = f"pkg:pypi/{name}@{quote(version, safe='')}"
        else:
            version = None
            purl = f"pkg:pypi/{name}"

        comp = {"type": "library", "bom-ref": purl, "name": name, "purl": purl, "scope": "required"}
        if version:
            comp["version"] = version
        else:
            comp["properties"] = [{"name": "sbom-tool:unpinned-specifier", "value": rest or "*"}]
        if hashes:
            comp["hashes"] = hashes
        components[purl] = comp
        direct.add(purl)

    return components, deps, direct
