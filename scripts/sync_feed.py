"""Mirror the published shared catalog without executing code from another repository."""
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
from zipfile import ZipFile

INDEX = Path(__file__).resolve().parents[1] / "repo.json"


def version(item):
    value = item["AssemblyVersion"]
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}", value):
        raise ValueError(f"Invalid assembly version: {value}")
    return tuple(map(int, value.split(".")))


def catalog(entries):
    if not isinstance(entries, list):
        raise ValueError("Expected a plugin array")
    plugins = {}
    for item in entries:
        name = item["InternalName"]
        if not name or name in plugins:
            raise ValueError(f"Missing or duplicate plugin name: {name}")
        plugins[name] = item
    # LithiumXIV's publisher reads this entry before publishing the next release.
    if "LithiumXIV" not in plugins:
        raise ValueError("Missing LithiumXIV release entry")
    return plugins


def verify_release(item):
    """Derive release coordinates from the entry, independent of plugin and tag naming."""
    name = item["InternalName"]
    url = item["DownloadLinkInstall"]
    match = re.fullmatch(
        r"https://github\.com/(FirstMelody/[\w.-]+)/releases/download/([\w.+-]+)/([^/?#]+\.zip)", url)
    if not match or item["DownloadLinkUpdate"] != url:
        raise ValueError(f"Unexpected download links for {name}")
    repo, tag, filename = match.groups()
    if item["RepoUrl"] != f"https://github.com/{repo}":
        raise ValueError(f"Unexpected repository for {name}")
    release = json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/releases/tags/{tag}"]))
    asset, = [a for a in release["assets"] if a["name"] == filename]
    if release["draft"] or release["tag_name"] != tag or asset["state"] != "uploaded" or asset["browser_download_url"] != url:
        raise ValueError(f"Unpublished release for {name}")
    data = subprocess.check_output(["curl", "-fsSL", "--retry", "2", "--max-time", "180", "--proto", "=https", url])
    if len(data) != asset["size"] or "sha256:" + hashlib.sha256(data).hexdigest() != asset["digest"]:
        raise ValueError(f"Invalid release asset for {name}")
    with ZipFile(io.BytesIO(data)) as package:
        manifest = json.loads(package.read(name + ".json"))
        if not package.getinfo(name + ".dll").file_size:
            raise ValueError(f"Empty plugin DLL for {name}")
        for key in ("InternalName", "Name", "AssemblyVersion", "DalamudApiLevel"):
            if item[key] != manifest[key]:
                raise ValueError(f"Package mismatch for {name}: {key}")


def sync(index, shared):
    previous = catalog(json.loads(index.read_bytes()))
    current = catalog(shared)
    for name, item in current.items():
        old = previous.get(name)
        number = version(item)
        if old and number < version(old):
            # The shared feed itself reads LithiumXIV releases from this file.
            if name != "LithiumXIV":
                raise ValueError(f"Refusing rollback of {name}")
            current[name] = old
            print("Waiting for the shared catalog to catch up with LithiumXIV")
        elif item != old:
            verify_release(item)
        print(name, current[name]["AssemblyVersion"])
    entries = list(current.values())
    if entries != list(previous.values()):
        index.write_text(json.dumps(entries, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    raw = subprocess.check_output([
        "gh", "api", "repos/FirstMelody/DalamudPlugins/contents/pluginmaster.json?ref=main",
        "-H", "Accept: application/vnd.github.raw+json",
    ])
    sync(INDEX, json.loads(raw))
