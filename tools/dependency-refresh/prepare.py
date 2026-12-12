#!/usr/bin/env python3
"""Stage a pinned dependency build from a Git revision and verified archives."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
from urllib.request import Request, urlopen


def git(*args):
    return subprocess.run(["git", *args], check=True, text=True, stdout=subprocess.PIPE).stdout.strip()


def verify(path, expected):
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
            raise SystemExit(f"Archive checksum mismatch: {path.name}")


def main():
    recipe = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path, help="New directory for the staged source and build")
    parser.add_argument("--source", default=str(recipe.parents[1]), help="Git checkout or bundle")
    parser.add_argument("--revision", default="HEAD", help="Source commit contained in --source")
    parser.add_argument("--archives", type=Path, help="Directory of already downloaded archives")
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    sources = work / "sources"
    sources.mkdir()

    manifest = json.loads((recipe / "sources.json").read_text(encoding="utf-8"))
    for item in manifest["archives"]:
        name = item["name"]
        if args.archives:
            path = args.archives / name
        else:
            cache = work / "archives"
            cache.mkdir(exist_ok=True)
            path = cache / name
            request = Request(item["url"], headers={"User-Agent": "Discrete-dependency-build"})
            with urlopen(request, timeout=120) as response, path.open("wb") as stream:
                shutil.copyfileobj(response, stream)
        verify(path, item["sha256"])
        unpack = sources / (item["directory"] + "-archive")
        unpack.mkdir()
        with tarfile.open(path) as archive:
            archive.extractall(unpack, filter="data")
        children = list(unpack.iterdir())
        if len(children) != 1 or not children[0].is_dir():
            raise SystemExit(f"Unexpected archive structure: {name}")
        children[0].rename(sources / item["directory"])
        unpack.rmdir()

    core = sources / "core"
    git("clone", "--no-checkout", "--no-hardlinks", args.source, str(core))
    git("-C", str(core), "config", "core.autocrlf", "false")
    revision = git("-C", str(core), "rev-parse", "--verify", args.revision + "^{commit}")
    git("-C", str(core), "checkout", "--detach", revision)
    external = core / "external"
    originals = work / "originals"
    originals.mkdir()
    replacements = {
        "liboqs": sources / "liboqs",
        "miniupnpc": sources / "miniupnpc" / "miniupnpc",
        "gtest": sources / "googletest",
        "parallel_hashmap": sources / "parallel-hashmap" / "parallel_hashmap",
    }
    for name, source in replacements.items():
        (external / name).rename(originals / name)
        shutil.copytree(source, external / name, symlinks=True)

    # MiniUPnPc links to a license outside the installed subtree.
    upnp_license = external / "miniupnpc" / "LICENSE"
    if upnp_license.is_symlink():
        upnp_license.unlink()
    shutil.copy2(sources / "miniupnpc" / "LICENSE", upnp_license)
    shutil.copy2(sources / "parallel-hashmap" / "LICENSE", external / "parallel_hashmap" / "LICENSE")
    shutil.copytree(external / "liblmdb", originals / "liblmdb")
    shutil.copytree(sources / "lmdb" / "libraries" / "liblmdb", external / "liblmdb", dirs_exist_ok=True)

    for name in ("build-compat.patch", "oqs-deterministic.patch", "oqs-static-namespace.patch", "lmdb-format-guard.patch"):
        git("-C", str(core), "apply", "--check", str(recipe / name))
        git("-C", str(core), "apply", str(recipe / name))
    manifest["revision"] = revision
    (work / "source-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Prepared {revision} in {core}")


if __name__ == "__main__":
    main()
