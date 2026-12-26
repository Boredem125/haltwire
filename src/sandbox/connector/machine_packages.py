"""Offline wheel verification. RECORD detects damage, not a pre-compromised source.

Anyone able to edit the original installation could also have edited RECORD or
the installer itself. Only elevate an installation from a trusted source.
"""
from __future__ import annotations

import base64
import csv
import io
import hashlib
import importlib.metadata as metadata
import json
import os
import tomllib
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

# Direct runtime imports, including optional rendering and Windows support.
# Resolve version constraints, markers, extras and transitive imports from METADATA.
ROOTS = ("pydantic>=2.9", "structlog>=24.4", "rich", "attrs", "aiofiles>=24.1",
         "pynacl>=1.5", "click>=8.1", "packaging>=24", "httpx>=0.27", "google-genai>=1",
         "colorama; sys_platform == 'win32'")


def closure(roots):
    pending = [(Requirement(text), "") for text in roots]
    seen = set()
    while pending:
        req, extra = pending.pop()
        if req.marker and not req.marker.evaluate({"extra": extra}):
            continue
        key = canonicalize_name(req.name)
        dist = metadata.distribution(key)
        if req.url or not req.specifier.contains(dist.version, prereleases=True):
            raise ValueError(f"installed {key} {dist.version} does not satisfy {req}")
        for feature in {"", *req.extras}:
            if (key, feature) in seen:
                continue
            if feature == "" and (key, "") not in seen:
                yield dist
            seen.add((key, feature))
            pending.extend((Requirement(text), feature) for text in dist.requires or [])


def wheel(dist):
    record = dist.read_text("RECORD")
    if not record:
        raise ValueError(f"missing RECORD for {dist.name}")
    # Distribution.files silently omits missing files on some versions.
    for item, checksum, size in csv.reader(io.StringIO(record), strict=True):
        path = Path(item)
        if path.suffix == ".pyc" or path.name == "RECORD" or ".." in path.parts:
            continue  # generated caches, RECORD itself and external command wrappers
        if path.anchor or ":" in str(path) or path.suffix == ".pth":
            raise ValueError(f"unsafe RECORD path {path}")
        algorithm, _, expected = checksum.partition("=")
        if algorithm not in ("sha256", "sha384", "sha512"):
            raise ValueError(f"missing strong RECORD hash for {path}")
        data = Path(dist.locate_file(item)).read_bytes()
        actual = hashlib.new(algorithm, data).digest()
        if base64.urlsafe_b64encode(actual).rstrip(b"=").decode() != expected or (size and int(size) != len(data)):
            raise ValueError(f"RECORD mismatch for {path}")
        yield path, data


def installed(package):
    try:
        dist = metadata.distribution("haltwire")
    except metadata.PackageNotFoundError:
        return None
    direct = json.loads(dist.read_text("direct_url.json") or "{}")
    if direct.get("dir_info", {}).get("editable"):
        return None
    if Path(dist.locate_file("sandbox")).resolve() == package and dist.read_text("RECORD"):
        return dist
    return None


def payload(from_source, report):
    package = Path(__file__).resolve().parents[1]
    dist = installed(package)
    report(f"haltwire from {package}")
    if dist:
        files = dict(wheel(dist))
        version = dist.version
        if Path("sandbox/connector/machine_launcher.py") not in files:
            raise ValueError("launcher missing from RECORD")
    else:
        if not from_source:
            raise ValueError("no installed haltwire RECORD. Review the source and use --from-source")
        report("WARNING: --from-source copies unverified haltwire source")
        config = package.parents[1] / "pyproject.toml"
        version = tomllib.loads(config.read_text("utf-8"))["project"]["version"]
        files = {}
        for root, dirs, names in os.walk(package):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            for name in names:
                path = Path(root) / name
                if path.is_symlink() or not path.resolve().is_relative_to(package):
                    raise ValueError(f"unsafe source {path}")
                if path.suffix != ".pyc":
                    files[path.relative_to(package.parent)] = path.read_bytes()
    for dep in closure(ROOTS):
        report(f"{dep.name} {dep.version} from {dep.locate_file('')}")
        for path, raw in wheel(dep):
            if path in files:
                raise ValueError(f"duplicate package file {path}")
            files[path] = raw
    return version, files
