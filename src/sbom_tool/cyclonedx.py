import uuid
from datetime import datetime, timezone

from . import __version__


def build_bom(project_name, results):
    components, deps, direct = {}, {}, set()
    for c, d, di in results:
        for ref, comp in c.items():
            components.setdefault(ref, comp)
        for ref, s in d.items():
            deps.setdefault(ref, set()).update(s)
        direct |= di

    root_ref = f"root-{project_name}"
    dependencies = [{"ref": root_ref, "dependsOn": sorted(direct)}]
    for ref in sorted(components):
        dependencies.append({"ref": ref, "dependsOn": sorted(deps.get(ref, set()))})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": {"components": [
                {"type": "application", "name": "sbom-tool", "version": __version__}
            ]},
            "component": {"type": "application", "bom-ref": root_ref, "name": project_name},
        },
        "components": [components[r] for r in sorted(components)],
        "dependencies": dependencies,
    }
