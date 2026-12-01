#!/usr/bin/env python3
"""Collect and verify the platform artifacts for a signed GitHub release."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess


def require(condition, message):
    if not condition:
        raise ValueError(message)


def release_version(tag):
    require(re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", tag),
            "expected a stable release tag such as v0.3.22")
    return tag[1:]


def public_key():
    key = os.environ["MYOWNMESH_RELEASE_PUBKEY"]
    decoded = base64.b64decode(key, validate=True)
    require(len(decoded) == 42 and decoded.startswith(b"Ed"), "invalid minisign public key")
    return key


def verify_tag(tag):
    import tomllib

    version = release_version(tag)
    versions = {
        tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"],
        tomllib.loads(Path("gui/src-tauri/Cargo.toml").read_text(encoding="utf-8"))["package"]["version"],
        json.loads(Path("gui/package.json").read_text(encoding="utf-8"))["version"],
    }
    require(versions == {version}, f"manifest versions do not match {tag}: {sorted(versions)}")
    commit = os.environ["GITHUB_SHA"]
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    require(head == commit, f"checkout {head} differs from workflow commit {commit}")
    ref = f"refs/tags/{tag}"
    peeled = ref + "^{}"
    refs = subprocess.check_output(["git", "ls-remote", "--exit-code", "origin", ref, peeled], text=True)
    commits = {name: sha for sha, name in (line.split() for line in refs.splitlines())}
    require(commits.get(peeled, commits.get(ref)) == commit, f"remote tag {tag} must resolve to {commit}")
    public_key()


def bundles(version):
    product = f"MyOwnMesh_{version}"
    return {
        "linux-x86_64": {f"{product}_amd64.AppImage", f"{product}_amd64.deb", f"MyOwnMesh-{version}-1.x86_64.rpm"},
        "linux-aarch64": {f"{product}_aarch64.AppImage", f"{product}_arm64.deb", f"MyOwnMesh-{version}-1.aarch64.rpm"},
        "macos-aarch64": {f"{product}_aarch64.dmg", "MyOwnMesh_aarch64.app.tar.gz"},
        "macos-x86_64": {f"{product}_x64.dmg", "MyOwnMesh_x64.app.tar.gz"},
        "windows-x86_64": {f"{product}_x64-setup.exe", f"{product}_x64_en-US.msi"},
    }


def collect_bundles(tag, platform, root, destination):
    allowed = bundles(release_version(tag))[platform]
    root = root.resolve()
    sources = set()
    for raw_path in json.loads(os.environ["TAURI_ARTIFACT_PATHS"]):
        source = Path(raw_path)
        # tauri-action reports the .app directory before it creates its archive.
        if source.name == "MyOwnMesh.app" and platform.startswith("macos-"):
            source = source.with_suffix(".app.tar.gz")
        sources.add(source)
    found = {}
    for source in sorted(sources):
        name = source.name
        if name == "MyOwnMesh.app.tar.gz" and platform.startswith("macos-"):
            architecture = {"macos-aarch64": "aarch64", "macos-x86_64": "x64"}[platform]
            name = f"MyOwnMesh_{architecture}.app.tar.gz"
        require(name in allowed and name not in found, f"unexpected or duplicate Tauri artifact: {name}")
        require(source.resolve().is_relative_to(root), f"Tauri artifact outside bundle directory: {source}")
        found[name] = source
    verify_names(found, allowed, platform)
    destination.mkdir(exist_ok=True)
    for name, source in found.items():
        require_file(source)
        shutil.copyfile(source, destination / name)


def expected_builds(tag):
    desktop = bundles(release_version(tag))
    appliance = {"linux-riscv64", "linux-aarch64-musl", "linux-armv7-musl"}
    builds = {}
    for platform in sorted(desktop.keys() | appliance):
        extension = "zip" if platform.startswith("windows-") else "tar.gz"
        portable = {f"myownmesh-{platform}.{extension}"}
        if platform in desktop:
            portable.add(f"myownmesh-gui-{platform}.{extension}")
        builds[platform] = (portable | desktop.get(platform, set()), portable)
    return builds


def verify_names(actual, expected, label):
    actual = set(actual)
    require(actual == expected, f"{label}: missing {sorted(expected - actual)}, unexpected {sorted(actual - expected)}")


def require_file(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size > 0, f"invalid release file: {path}")


def digest(path):
    require_file(path)
    hasher = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_checksums(root, portable):
    for name in sorted(portable):
        sidecar = root / f"{name}.sha256"
        require_file(sidecar)
        fields = sidecar.read_text(encoding="ascii").strip().split(maxsplit=1)
        require(len(fields) == 2 and fields[1].lstrip("*") == name and fields[0].lower() == digest(root / name),
                f"invalid SHA-256 sidecar for {name}")


def assemble(tag, artifacts, destination):
    builds = expected_builds(tag)
    verify_names((item.name for item in artifacts.iterdir()), {f"release-{platform}" for platform in builds}, "builds")
    destination.mkdir()
    for platform, (payloads, portable) in builds.items():
        source = artifacts / f"release-{platform}"
        names = payloads | {f"{name}.sha256" for name in portable}
        verify_names((item.name for item in source.iterdir()), names, platform)
        verify_checksums(source, portable)
        for name in sorted(names):
            require_file(source / name)
            shutil.copyfile(source / name, destination / name)


def verify_signed(tag, local, remote=None):
    builds = expected_builds(tag)
    payloads = set().union(*(build[0] for build in builds.values()))
    portable = set().union(*(build[1] for build in builds.values()))
    names = payloads | {f"{name}.sha256" for name in portable} | {f"{name}.minisig" for name in payloads}
    verify_names((item.name for item in local.iterdir()), names, "signed artifacts")
    verify_checksums(local, portable)
    key = public_key()
    for name in sorted(payloads):
        payload, signature = local / name, local / f"{name}.minisig"
        require_file(payload)
        require_file(signature)
        subprocess.run(["minisign", "-Vm", str(payload), "-x", str(signature), "-P", key], check=True)
    if remote is not None:
        verify_names((item.name for item in remote.iterdir()), names, "GitHub draft")
        for name in sorted(names):
            require(digest(remote / name) == digest(local / name), f"GitHub draft differs for {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("verify-tag")
    binary = commands.add_parser("verify-key")
    binary.add_argument("binary", type=Path)
    collect = commands.add_parser("collect-bundles")
    collect.add_argument("platform")
    collect.add_argument("root", type=Path)
    collect.add_argument("destination", type=Path)
    assembly = commands.add_parser("assemble")
    assembly.add_argument("artifacts", type=Path)
    assembly.add_argument("destination", type=Path)
    verify = commands.add_parser("verify-signed")
    verify.add_argument("local", type=Path)
    verify.add_argument("--remote", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "verify-key":
            require(public_key().encode("ascii") in args.binary.read_bytes(), f"missing release key in {args.binary}")
            return
        tag = os.environ["TAG"]
        if args.command == "verify-tag":
            verify_tag(tag)
        elif args.command == "collect-bundles":
            collect_bundles(tag, args.platform, args.root, args.destination)
        elif args.command == "assemble":
            assemble(tag, args.artifacts, args.destination)
        else:
            verify_signed(tag, args.local, args.remote)
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"release validation failed: {error}\n")


if __name__ == "__main__":
    main()
