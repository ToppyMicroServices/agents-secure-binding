"""Emit exclusions only for a complete, nonempty Git diff of known paths."""

import os
import subprocess
import sys


def git(*args):
    return subprocess.check_output(["git", *args])


def exclusions(kind, event, base, head):
    if event == "pull_request":
        bases = git("merge-base", "--all", base, head).splitlines()
        if len(bases) != 1:
            return set()
        base = bases[0].decode()
    elif event != "push":
        return set()

    # Include both names of moves, even when they cross the scope boundary.
    raw = git("diff", "--name-only", "-z", "--no-renames",
              "--ignore-submodules=none", base, head, "--")
    if not raw.endswith(b"\0"):
        return set()
    paths = set(os.fsdecode(raw[:-1]).split("\0"))
    if kind == "formal":
        models = {"proverif", "quint", "tamarin", "tla"}
        prefixes = tuple(f"formal/{model}/" for model in models)
        if all(path.startswith(prefixes) for path in paths):
            return models - {path.split("/")[1] for path in paths}
    if kind == "discovery":
        if all(path.startswith("formal/")
               or (path.startswith("docs/") and path.endswith(".md"))
               or path in {"README.md", "CHANGELOG.md", "CONTRIBUTING.md"}
               for path in paths):
            return {"heavy"}
    return set()


if __name__ == "__main__":
    skip = exclusions(sys.argv[1], os.environ["GITHUB_EVENT_NAME"],
                      os.environ["BASE"], os.environ["HEAD_SHA"])
    if skip:
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            out.write("".join(f"{key}=skip\n" for key in sorted(skip)))
