"""Identify installation directory and PAK collisions."""


def apply_conflicts(visible):
    groups: dict[str, set[str]] = {}
    for e in visible:
        install = e["installName"]
        paths = [install]
        if e["release"]["asset"].endswith(".pak"):
            paths.append(e["release"]["asset"])
        for path in paths:
            groups.setdefault(path.casefold(), set()).add(e["id"])
    collisions: dict[str, set[str]] = {e["id"]: set() for e in visible}
    for group in groups.values():
        for key in group:
            collisions[key].update(group - {key})
    for e in visible:
        e["incompatible"] = sorted(collisions[e["id"]])
