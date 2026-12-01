#!/usr/bin/env python3
"""Prune the ImageFS archive without following or rewriting filesystem links."""
import hashlib
import json
import pathlib
import posixpath
import sys
import tarfile

base_path, assets_dir, output_path, report_path = map(pathlib.Path, sys.argv[1:5])
# These three packages are extracted at the ImageFS root before the guest starts.
# OpenGL, PulseAudio, ALSA and CPU runtimes have separate/conditional destinations.
ROOT_OVERLAYS = {"wrapper", "layers", "extra_libs"}
# Never remove multimedia libraries, even if another package contains them.
PROTECTED = (
    "libavcodec", "libavformat", "libavutil", "libavfilter", "libavdevice",
    "libswscale", "libswresample", "libpostproc", "libvpx", "libgst",
    "libgstreamer", "libmp3lame", "libopus", "libvorbis", "libogg",
    "libx264", "libx265", "libdav1d", "libaom", "libsndfile",
    "libfdk", "libtheora", "libwebp", "libfreetype",
)

def norm(name):
    name = posixpath.normpath(name.lstrip("/"))
    if name == ".." or name.startswith("../"):
        raise ValueError(f"Unsafe archive path: {name}")
    return name

def sha(tar, entry):
    with tar.extractfile(entry) as file:
        return hashlib.file_digest(file, "sha256").hexdigest()

def fingerprint(tar, entry):
    if entry.isfile():
        return ("file", entry.size, sha(tar, entry))
    if entry.issym():
        return ("symlink", entry.linkname)
    return None

def is_protected(path):
    # Keep all GStreamer plugins as well as the FFmpeg libraries.
    return ("gstreamer" in path.lower() or
            posixpath.basename(path).startswith(PROTECTED))

def is_development(path, entry):
    if path == "usr/include" or path.startswith("usr/include/"):
        return True
    if path == "usr/share/man" or path.startswith("usr/share/man/"):
        return True
    if entry.isfile() and path.startswith("usr/lib/") and path.endswith(".a"):
        return True
    return False

def index(tar):
    result = {}
    for entry in tar:
        path = norm(entry.name)
        if path in result and not (entry.isdir() and result[path].isdir()):
            raise ValueError(f"Duplicate archive entry: {path}")
        result[path] = entry
    return result

assets = {}
for archive in sorted(assets_dir.glob("*.tar")):
    with tarfile.open(archive, "r:") as tar:
        assets[archive.stem] = {
            path: value for path, entry in index(tar).items()
            if (value := fingerprint(tar, entry)) is not None
        }
if not ROOT_OVERLAYS <= assets.keys():
    raise ValueError("Missing required root overlays")

with tarfile.open(base_path, "r:") as base:
    entries = index(base)
    remove = {}
    overlaps = []
    multimedia = []
    for path, entry in entries.items():
        if is_protected(path) and not entry.isdir():
            multimedia.append({"path": path, "bytes": entry.size,
                               "link": entry.linkname if entry.issym() else None})
            continue
        if is_development(path, entry):
            remove[path] = "development-only"
            continue
        matches = [name for name, manifest in assets.items() if path in manifest]
        if not matches:
            continue
        current = fingerprint(base, entry)
        if current is None:
            continue
        equal = [name for name in matches if assets[name][path] == current]
        overlaps.append({"path": path, "bytes": entry.size,
                         "assets": matches, "identical": equal})
        if ROOT_OVERLAYS.intersection(equal):
            remove[path] = "identical-root-overlay"

    # Preserve hardlink targets and the targets of any surviving symlinks unless
    # the exact same file is restored by a root overlay. A retained hardlink must
    # always be resolvable at extraction time, before any overlay.
    changed = True
    while changed:
        changed = False
        for path, entry in entries.items():
            if path in remove or not (entry.islnk() or entry.issym()):
                continue
            if entry.islnk():
                target = norm(entry.linkname)
            elif entry.linkname.startswith("/"):
                target = norm(entry.linkname)
            else:
                target = norm(posixpath.join(posixpath.dirname(path), entry.linkname))
            if target in remove and (entry.islnk() or
                                      remove[target] != "identical-root-overlay"):
                del remove[target]
                changed = True
        # Keep directory entries for any retained child of a pruned directory.
        for path in entries:
            if path in remove:
                continue
            parent = posixpath.dirname(path)
            while parent and parent != ".":
                if parent in remove:
                    del remove[parent]
                    changed = True
                parent = posixpath.dirname(parent)

    with tarfile.open(output_path, "w:", format=tarfile.PAX_FORMAT) as out:
        for entry in base.getmembers():
            path = norm(entry.name)
            if path in remove:
                continue
            if entry.isfile():
                with base.extractfile(entry) as stream:
                    out.addfile(entry, stream)
            else:
                out.addfile(entry)

    # Verify inventory, link destinations, permissions and file sizes after repack.
    with tarfile.open(output_path, "r:") as out:
        remaining = index(out)
        assert set(remaining) == set(entries) - set(remove)
        for path, entry in remaining.items():
            original = entries[path]
            assert (entry.type, entry.size, entry.mode, entry.uid, entry.gid,
                    entry.linkname) == (original.type, original.size, original.mode,
                                       original.uid, original.gid, original.linkname), path
            if entry.isfile():
                assert sha(out, entry) == sha(base, original), path

    report = {
        "original_entries": len(entries),
        "remaining_entries": len(entries) - len(remove),
        "removed_payload_bytes": sum(entries[p].size for p in remove),
        "removed": [{"path": p, "bytes": entries[p].size, "reason": reason}
                    for p, reason in sorted(remove.items())],
        "asset_overlaps": sorted(overlaps, key=lambda row: -row["bytes"]),
        "preserved_multimedia": multimedia,
    }
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    print("Removed", len(remove), "entries,", report["removed_payload_bytes"], "payload bytes")
    for reason in sorted(set(remove.values())):
        paths = [p for p, r in remove.items() if r == reason]
        print(reason, len(paths), sum(entries[p].size for p in paths), "bytes")
    print("Largest asset overlaps (including retained differences):")
    for row in report["asset_overlaps"][:40]:
        print(row)
