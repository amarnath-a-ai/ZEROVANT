"""Classify changes in retained workflow inventories."""

from collections import defaultdict


def changed_workflows(baseline, target):
    before = {row["file_path"]: row["content_digest"] for row in baseline}
    after = {row["file_path"]: row["content_digest"] for row in target}
    common = before.keys() & after.keys()
    removed = before.keys() - after.keys()
    added = after.keys() - before.keys()
    old_paths, new_paths = defaultdict(list), defaultdict(list)
    for path, digest in before.items():
        old_paths[digest].append(path)
    for path, digest in after.items():
        new_paths[digest].append(path)
    renamed = []
    for digest, old in old_paths.items():
        new = new_paths.get(digest, [])
        if digest and len(old) == len(new) == 1 and old[0] in removed and new[0] in added:
            removed.remove(old[0])
            added.remove(new[0])
            renamed.append({"from": old[0], "to": new[0]})
    return {
        "added": sorted(added), "removed": sorted(removed),
        "edited": sorted(path for path in common if before[path] and after[path] and before[path] != after[path]),
        "unverified": sorted(path for path in common if not before[path] or not after[path]),
        "renamed": sorted(renamed, key=lambda item: item["from"]),
    }
