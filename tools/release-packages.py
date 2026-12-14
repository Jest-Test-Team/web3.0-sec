#!/usr/bin/env python3
"""Build and publish the reviewed npm and crates.io release inventories."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request

NPM = {
    "sdk-typescript": "crypto-intel-sdk",
    "evidence": "ceg-evidence",
    "intent": "ceg-intent",
    "signing": "ceg-signing",
    "mcp-server": "crypto-intel-mcp",
    "investigation-mcp": "crypto-investigation-mcp",
}
NPM_DEPS = {
    "crypto-intel-mcp": {"crypto-intel-sdk"},
    "crypto-investigation-mcp": {"ceg-evidence", "crypto-intel-mcp", "crypto-intel-sdk"},
}
CRATES = {
    "ceg-types": set(),
    "ceg-wasm-abi": {"ceg-types"},
    "ceg-signing": {"ceg-jcs"},
    "ceg-evidence": {"ceg-jcs", "ceg-signing", "ceg-types"},
    "ceg-evidence-verifier": {"ceg-jcs", "ceg-signing", "ceg-evidence", "ceg-types"},
    "ceg-intent": {"ceg-jcs", "ceg-signing"},
    "ceg-policy": {"ceg-jcs", "ceg-signing"},
    "ceg-forensic": set(),
    "ceg-supply-chain": set(),
    "ceg-attest": set(),
}
NPM_REGISTRY = "https://registry.npmjs.org"


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def output(*args):
    return run(*args, stdout=subprocess.PIPE, text=True).stdout.strip()


def fail(message):
    if os.environ.get("GITHUB_ACTIONS") == "true":
        # One annotation per message; escape so multi-line text stays in the annotation.
        message = "::error::" + message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    raise SystemExit(message)


def need(condition, message):
    if not condition:
        fail(message)


def scoped(name):
    return f"@jef-ai/{name}"


def read_json(path):
    return json.loads(path.read_text())


def npm_archive(directory, name, version):
    return directory / f"jef-ai-{name}-{version}.tgz"


def check_npm_files(archive, package, name):
    with tarfile.open(archive) as tar:
        files = set()
        for member in tar:
            path = PurePosixPath(member.name)
            need(member.isfile() and len(path.parts) >= 2 and path.parts[0] == "package"
                 and not {"..", "security-test", "node_modules"}.intersection(path.parts)
                 and (path.parts[1] in {"dist", "examples"} or member.name in {
                     "package/package.json", "package/README.md", "package/README.zh-TW.md", "package/LICENSE",
                 }) and member.name not in files, f"{name}: unexpected tar entry {member.name}")
            files.add(member.name)
        need({"package/package.json", "package/LICENSE", "package/README.md"} <= files,
             f"{name}: missing package metadata, README or license")
        for entry in package["exports"].values():
            targets = entry.values() if isinstance(entry, dict) else [entry]
            for target in targets:
                need(f"package/{target.removeprefix('./')}" in files, f"{name}: missing {target}")
        for target in package.get("bin", {}).values():
            need(f"package/{target.removeprefix('./')}" in files, f"{name}: missing CLI {target}")
        files.discard("package/package.json")
        return files


def scope_npm_docs(stage, manifest):
    names = "|".join(re.escape(name) for name in NPM.values())
    for readme in (stage / "README.md", stage / "README.zh-TW.md"):
        if not readme.is_file():
            continue
        text = readme.read_text()
        text = re.sub(rf'(from ["\'])({names})(?=["\'/])', lambda match: match[1] + scoped(match[2]), text)
        text = re.sub(rf"(npm (?:install|i) )({names})(?![\w-])",
                      lambda match: match[1] + scoped(match[2]), text)
        for binary in manifest.get("bin", {}):
            text = re.sub(rf"(npx(?: -y)? )({re.escape(binary)})(?![\w-])",
                          rf"\1--package={manifest['name']} \2", text)
        readme.write_text(text)

    desktop = stage / "examples" / "claude-desktop.json"
    if desktop.is_file():
        config = read_json(desktop)
        for server in config["mcpServers"].values():
            if server["command"] == "npx" and server["args"][1] in manifest.get("bin", {}):
                server["args"].insert(1, f"--package={manifest['name']}")
        desktop.write_text(json.dumps(config, indent=2) + "\n")


def check_npm_version(version):
    manifests = {Path("packages") / path / "package.json": name for path, name in NPM.items()}
    versions = {path: read_json(path)["version"] for path in manifests}
    mismatches = [
        f"{scoped(manifests[path])} ({path}): expected version {expected} from the manifest, "
        f"received {version} as the release input."
        for path, expected in versions.items() if version != expected
    ]
    if not mismatches:
        return
    manifest_versions = set(versions.values())
    if len(manifest_versions) == 1:
        expected, = manifest_versions
        version_input = f"version={expected}"
    else:
        mismatches.append("Align all six npm manifest versions and their workspace dependency ranges on main first.")
        version_input = "version set to the shared manifest version"
    mismatches.append(f"Dispatch release-packages.yml with channel=npm and {version_input}, "
                      "or change the manifests on main to the intended release version first.")
    fail("\n".join(mismatches))


def npm_build(version, directory):
    check_npm_version(version)
    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)
        installed = scratch / "node_modules" / "@jef-ai"
        installed.mkdir(parents=True)
        earlier = set()
        for path, name in NPM.items():
            source = Path("packages") / path
            manifest = read_json(source / "package.json")
            need(manifest["name"] == name and not manifest.get("private"),
                 f"{path}: unexpected package name or visibility")
            need(not any(manifest.get("scripts", {}).get(key) for key in (
                "preinstall", "install", "postinstall", "prepublish", "prepare", "prepublishOnly",
            )), f"{name}: review lifecycle scripts")
            need(not any(manifest.get(key) for key in (
                "optionalDependencies", "peerDependencies", "bundleDependencies", "bundledDependencies",
            )), f"{name}: review additional dependency fields")
            deps = {dep: f"workspace:^{version}" for dep in NPM_DEPS.get(name, set())}
            need(manifest.get("dependencies", {}) == deps and deps.keys() <= earlier,
                 f"{name}: unexpected workspace dependencies or publish order")

            pnpm_pack = scratch / f"{name}-{version}.tgz"
            run("pnpm", "--dir", str(source), "pack", "--pack-destination", str(scratch))
            with tarfile.open(pnpm_pack) as tar:
                packed = json.load(tar.extractfile("package/package.json"))
                need(packed.get("dependencies", {}) == {dep: f"^{version}" for dep in deps},
                     f"{name}: pnpm did not resolve workspace dependencies")
                for entry in packed["exports"].values():
                    if isinstance(entry, dict):
                        entry.pop("ceg-source", None)
                files = check_npm_files(pnpm_pack, packed, name)
                stage = installed / name
                stage.mkdir()
                for filename in sorted(files):
                    target = stage / filename.removeprefix("package/")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with tar.extractfile(filename) as contents, target.open("wb") as copy:
                        shutil.copyfileobj(contents, copy)
                    target.chmod(tar.getmember(filename).mode & 0o777)

            packed["name"] = scoped(name)
            packed["publishConfig"] = {"access": "public", "registry": NPM_REGISTRY}
            packed.pop("scripts", None)
            packed.pop("devDependencies", None)
            if deps:
                # Keep the compiled import specifiers and bind each to the scoped release.
                packed["dependencies"] = {dep: f"npm:{scoped(dep)}@{version}" for dep in sorted(deps)}
                aliases = stage / "node_modules"
                aliases.mkdir()
                for dep in deps:
                    (aliases / dep).symlink_to(installed / dep, target_is_directory=True)
            (stage / "package.json").write_text(json.dumps(packed, indent=2) + "\n")
            scope_npm_docs(stage, packed)
            run("npm", "pack", "--ignore-scripts", "--pack-destination", str(directory), cwd=stage)
            artifact = npm_archive(directory, name, version)
            need(files == check_npm_files(artifact, packed, name), f"{name}: repacking changed the file list")
            with tarfile.open(artifact) as tar:
                need(json.load(tar.extractfile("package/package.json")) == packed,
                     f"{name}: packaged manifest differs from staged manifest")
            run("node", "--input-type=module", "-e", "await import(process.argv[1])", scoped(name), cwd=scratch)
            run("npm", "publish", str(artifact), "--dry-run", "--ignore-scripts", "--access=public",
                "--registry", NPM_REGISTRY, "--provenance=false", cwd=scratch)
            earlier.add(name)


def registry(url, allow_missing=False):
    request = urllib.request.Request(url, headers={
        "User-Agent": "web3.0-sec-release-preflight (https://github.com/Jest-Test-Team/web3.0-sec)",
        "Cache-Control": "no-cache",
    })
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            need(response.status == 200 and response.url == url, f"Unexpected registry response for {url}")
            return response.read()
    except urllib.error.HTTPError as error:
        if allow_missing and error.code == 404 and error.url == url:
            return None
        raise


def npm_publish(version, directory):
    need(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("GITHUB_REF") == "refs/heads/main"
         and os.environ.get("GITHUB_REPOSITORY") == "Jest-Test-Team/web3.0-sec",
         "npm publication requires the approved GitHub-hosted release job")
    pending = []
    for name in NPM.values():
        package = scoped(name)
        url = f"{NPM_REGISTRY}/{urllib.parse.quote(package, safe='@')}"
        record = registry(url, allow_missing=True)
        need(record is not None, f"{package}: registry has no public package record. Verify ownership and bootstrap first.")
        doc = json.loads(record)
        need(doc["name"] == package and isinstance(doc["versions"], dict), f"{package}: invalid registry record")
        artifact = npm_archive(directory, name, version)
        integrity = "sha512-" + base64.b64encode(hashlib.sha512(artifact.read_bytes()).digest()).decode()
        if version in doc["versions"]:
            need(doc["versions"][version]["dist"]["integrity"] == integrity,
                 f"{package}@{version}: existing version has different bytes")
            print(f"{package}@{version}: already present with matching integrity", flush=True)
        else:
            pending.append(artifact)
    for artifact in pending:
        run("npm", "publish", str(artifact), "--ignore-scripts", "--access=public",
            "--registry", NPM_REGISTRY, "--provenance")


def crate_index(name, allow_missing=False):
    url = f"https://index.crates.io/{name[:2]}/{name[2:4]}/{name}"
    data = registry(url, allow_missing=allow_missing)
    if data is None:
        return None
    versions = {}
    for line in data.splitlines():
        record = json.loads(line)
        need(record["name"] == name and record["vers"] not in versions, f"{name}: invalid sparse index record")
        versions[record["vers"]] = record
    need(versions, f"{name}: empty sparse index record")
    return versions


def crate_build(version, directory):
    metadata = json.loads(output("cargo", "metadata", "--locked", "--format-version=1", "--no-deps"))
    packages = {pkg["name"]: pkg for pkg in metadata["packages"]}
    earlier = {"ceg-jcs"}
    for name, dependencies in {"ceg-jcs": set(), **CRATES}.items():
        pkg = packages[name]
        need(pkg["version"] == version, f"{name}: Cargo.toml has version {pkg['version']}, but the release input is "
             f"{version}. Dispatch channel=rust with version={pkg['version']} or update the workspace version first.")
        need(pkg["publish"] is None, f"{name}: Cargo.toml restricts publishing ({pkg['publish']}).")
        need(not any(target["kind"] == ["custom-build"] for target in pkg["targets"]), f"{name}: review build script")
        actual = {dep["name"]: dep["req"] for dep in pkg["dependencies"] if dep.get("path")}
        need(actual == {dep: f"^{version}" for dep in dependencies} and dependencies <= earlier,
             f"{name}: unexpected local crate dependencies or publish order")
        earlier.add(name)
    args = [arg for name in ("ceg-jcs", *CRATES) for arg in ("-p", name)]
    run("cargo", "package", "--locked", "--target-dir", str(directory / "cargo"), *args)
    commit = output("git", "rev-parse", "HEAD")
    checksums = {}
    for name in ("ceg-jcs", *CRATES):
        base = f"{name}-{version}"
        archive = directory / "cargo" / "package" / f"{base}.crate"
        with tarfile.open(archive) as tar:
            entries = {member.name for member in tar if member.isfile() and PurePosixPath(member.name).parts[0] == base
                       and not {"..", "security-test"}.intersection(PurePosixPath(member.name).parts)}
            need(len(entries) == len(tar.getmembers()) and f"{base}/Cargo.toml" in entries
                 and f"{base}/Cargo.lock" in entries, f"{name}: unexpected crate file list")
        shutil.copyfile(archive, directory / archive.name)
        checksums[name] = hashlib.sha256(archive.read_bytes()).hexdigest()
    # Cargo 1.100 omits .cargo_vcs_info.json in this SHA-256 checkout.
    release = {"commit": commit, "version": version, "sha256": checksums}
    (directory / "release.json").write_text(json.dumps(release, indent=2) + "\n")


def crate_plan(version, directory):
    release = read_json(directory / "release.json")
    need(release["commit"] == output("git", "rev-parse", "HEAD") and release["version"] == version,
         "Rust artifacts belong to a different release")
    for name in ("ceg-jcs", *CRATES):
        checksum = hashlib.sha256((directory / f"{name}-{version}.crate").read_bytes()).hexdigest()
        need(release["sha256"][name] == checksum, f"{name}: Rust artifact checksum mismatch")
    # ceg-jcs is shared with the N2 release path. Whichever workflow runs first publishes it; this one
    # uploads it before its dependents, and a copy already on the registry must match the verified bytes.
    pending = []
    for name in ("ceg-jcs", *CRATES):
        records = crate_index(name, allow_missing=True)
        need(records is not None, f"{name}: registry has no crate record. Verify ownership and bootstrap first.")
        if version not in records:
            pending.append(name)
            continue
        need(not records[version]["yanked"] and records[version]["cksum"] == release["sha256"][name],
             f"{name}@{version}: existing crate is yanked or has different bytes")
        print(f"{name}@{version}: already present with matching checksum", file=sys.stderr)
    for name in pending:
        print(name)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("npm-check-version", "npm-build", "npm-publish", "crate-build", "crate-plan"))
    parser.add_argument("version")
    parser.add_argument("directory", type=Path, nargs="?")
    args = parser.parse_args()
    need(re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", args.version), "Use a stable X.Y.Z version")
    if args.command == "npm-check-version":
        if args.directory is not None:
            parser.error("npm-check-version does not take a directory")
        check_npm_version(args.version)
        return
    if args.directory is None:
        parser.error(f"{args.command} requires a directory")
    directory = args.directory.resolve()
    if args.command.endswith("-build"):
        need(Path.cwd().resolve() not in (directory, *directory.parents), "Use an output directory outside the checkout")
        directory.mkdir(parents=True, exist_ok=True)
    commands = {
        "npm-build": npm_build, "npm-publish": npm_publish, "crate-build": crate_build, "crate-plan": crate_plan,
    }
    commands[args.command](args.version, directory)


if __name__ == "__main__":
    main()
