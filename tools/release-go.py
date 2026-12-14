#!/usr/bin/env python3
"""Verify Go modules with disposable tags and publish the real refs atomically."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from difflib import unified_diff
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

REPO = "github.com/Jest-Test-Team/web3.0-sec"
REMOTE = f"https://{REPO}.git"
PROXY = "https://proxy.golang.org"
MODULES = (
    "go/cegtypes", "go/wasmhost", "go/intel-sdk", "go/evidence", "go/intent",
    "go/signing", "go/travelrule", "go/invest-eval", "go/invest-eval/anthropic",
    "go/intel-collector", "agents/siem-connector", "services/payment-gateway", "go/custody-chaos",
    "go/forensic", "go/supplychain", "services/temporal-intel", "go/risk-diff", "go/timeline",
    "services/stablecoin-risk", "agents/crosschain-monitor", "go/travelrule-fuzzer",
    "agents/runtime-attestation", "go/ceg",
)


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def output(*args, **kwargs):
    return run(*args, stdout=subprocess.PIPE, text=True, **kwargs).stdout.strip()


def fail(message):
    if os.environ.get("GITHUB_ACTIONS") == "true":
        # One annotation per message; escape so multi-line text stays in the annotation.
        message = "::error::" + message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    raise SystemExit(message)


def need(condition, message):
    if not condition:
        fail(message)


def download(module, revision, env):
    result = subprocess.run(("go", "mod", "download", "-json", f"{REPO}/{module}@{revision}"),
                            stdout=subprocess.PIPE, text=True, env=env)
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        data = {}
    need(result.returncode == 0 and not data.get("Error"),
         f"{module}@{revision} ({env['GOPROXY']}): {data.get('Error') or f'go mod download exited {result.returncode}'}")
    return data


def public_probe(revision, sha=None, hint=""):
    with tempfile.TemporaryDirectory() as scratch, ThreadPoolExecutor(max_workers=4) as workers:
        env = {
            **os.environ, "GOWORK": "off", "GOFLAGS": "", "GOPRIVATE": "",
            "GONOPROXY": "none", "GONOSUMDB": "none", "GOSUMDB": "sum.golang.org",
        }

        def probe(module):
            # Each module gets its own caches: parallel direct downloads that share one VCS cache
            # race on `git fetch --unshallow` ("shallow file has changed since we read it").
            cache = f"{scratch}/{module.replace('/', '_')}"
            direct = download(module, revision, {**env, "GOMODCACHE": f"{cache}/direct", "GOPROXY": "direct"})
            proxy = download(module, revision, {**env, "GOMODCACHE": f"{cache}/proxy", "GOPROXY": PROXY})
            need(direct["Origin"]["Hash"] == (sha or revision)
                 and direct["Origin"]["Subdir"] == module, f"{module}: unexpected direct source")
            if sha:
                need(direct["Version"] == revision and direct["Origin"].get("Ref") == f"refs/tags/{module}/{revision}",
                     f"{module}: direct download did not resolve the expected release tag")
            need(direct["Version"] == proxy["Version"] and direct["Sum"] == proxy["Sum"]
                 and direct["GoModSum"] == proxy["GoModSum"], f"{module}: direct and public proxy disagree")
            print(f"{module}: direct and public proxy agree on {proxy['Version']}", flush=True)

        def attempt(module):
            try:
                probe(module)
            except SystemExit as error:
                return str(error).removeprefix("::error::").replace("%0A", "\n").replace("%25", "%")

        errors = [error for error in workers.map(attempt, MODULES) if error]
        need(not errors, "\n".join(errors + [hint] if hint else errors))


def verify(version, sha, refs):
    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)
        bare = scratch / "release.git"
        source = scratch / "source"
        run("git", "clone", "--quiet", "--shared", "--bare", ".", str(bare))
        run("git", "clone", "--quiet", "--shared", "--no-checkout", ".", str(source))
        run("git", "-C", str(source), "checkout", "--quiet", "--detach", sha)
        run("git", "-C", str(bare), "update-ref", "--stdin", text=True,
            input="".join(f"update {ref} {sha}\n" for ref in refs))
        env = {
            **os.environ, "GOWORK": "off", "GOFLAGS": "", "GOPRIVATE": "",
            "GONOPROXY": REPO, "GONOSUMDB": REPO, "GOPROXY": PROXY,
            "GOMODCACHE": str(scratch / "modules"), "GIT_ALLOW_PROTOCOL": "file:https",
            "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"url.{bare.as_uri()}.insteadOf",
            "GIT_CONFIG_VALUE_0": f"https://{REPO}", "GIT_TERMINAL_PROMPT": "0",
        }
        changed = []
        for module in MODULES:
            cwd = source / module
            original_mod = (cwd / "go.mod").read_bytes()
            manifest = json.loads(output("go", "mod", "edit", "-json", cwd=cwd, env=env))
            need(manifest["Module"]["Path"] == f"{REPO}/{module}" and not manifest.get("Replace")
                 and not manifest.get("Exclude"), f"{module}: review module path, replacements or exclusions")
            for dependency in manifest.get("Require") or []:
                path = dependency["Path"]
                if path.startswith(f"{REPO}/"):
                    sibling = path.removeprefix(f"{REPO}/")
                    need(sibling in MODULES[:MODULES.index(module)],
                         f"{module}: requires {sibling}, which is not released before it in MODULES")
                    need(dependency["Version"] == version,
                         f"{module}: requires {sibling} {dependency['Version']}, but the release version is {version}. "
                         f"Dispatch channel=go with version={dependency['Version'].removeprefix('v')} "
                         "or update the sibling requirements and go.work first.")
            print(f"Verifying {module}@{version}", flush=True)
            packed = download(module, version, env)
            need(packed["Version"] == version and packed["Origin"]["Hash"] == sha
                 and packed["Origin"].get("Ref") == f"refs/tags/{module}/{version}",
                 f"{module}: wrong synthetic tag or source: {packed['Origin']}")
            run("go", "test", "-mod=mod", "./...", cwd=cwd, env=env)
            updated_mod = (cwd / "go.mod").read_bytes()
            if updated_mod != original_mod:
                changed.append(module)
                print("".join(unified_diff(
                    original_mod.decode().splitlines(keepends=True), updated_mod.decode().splitlines(keepends=True),
                    f"{module}/go.mod", f"{module}/go.mod (standalone)",
                )), flush=True)

            # A separate consumer builds the downloaded module rather than the checkout.
            consumer = scratch / "consumer" / module
            consumer.mkdir(parents=True)
            (consumer / "go.mod").write_text(f"module release-consumer.invalid/check\n\ngo 1.27.1\n\n"
                                             f"require {REPO}/{module} {version}\n")
            run("go", "build", "-mod=mod", f"{REPO}/{module}/...", cwd=consumer, env=env)
        need(not changed, f"Standalone tests require go.mod updates in: {', '.join(changed)}")


def publish(version, sha, refs):
    remote = output("git", "-c", "protocol.version=2", "ls-remote", REMOTE, "HEAD", *refs)
    seen = {ref: value for value, ref in (line.split() for line in remote.splitlines())}
    need(re.fullmatch(r"[0-9a-f]{64}", seen.get("HEAD", "")), "Remote did not advertise a SHA-256 HEAD")
    existing = {ref: seen[ref] for ref in refs if ref in seen}
    if existing:
        need(existing == dict.fromkeys(refs, sha), "Go tag set is mixed or points to a different commit. Reconcile manually.")
        # Once tagged, Go resolves the bare commit to the tag, while the proxy may keep the
        # earlier pseudo-version, so a rerun only checks discovery of the tagged version.
        print("All Go tags already point at the release commit.", flush=True)
    else:
        public_probe(sha)
        leases = [f"--force-with-lease={ref}:" for ref in refs]
        refspecs = [f"{sha}:{ref}" for ref in refs]
        git = ("git", "-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential")
        run(*git, "push", "--dry-run", "--atomic", *leases, REMOTE, *refspecs)
        run(*git, "push", "--atomic", *leases, REMOTE, *refspecs)
    public_probe(version, sha, hint=(
        f"All Go tags for {version} point at {sha}. proxy.golang.org and sum.golang.org can serve a cached "
        "'unknown revision' for a while after the tags appear. Keep the tags and rerun the failed go job later."))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("verify", "probe", "publish"))
    parser.add_argument("version")
    parser.add_argument("sha")
    args = parser.parse_args()
    need(re.fullmatch(r"v[01]\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", args.version),
         "Use v0.MINOR.PATCH or v1.MINOR.PATCH for the existing unsuffixed modules")
    need(re.fullmatch(r"[0-9a-f]{64}", args.sha), "Supply a full SHA-256 commit")
    if args.command == "probe":
        public_probe(args.sha)
        return
    need(output("git", "rev-parse", "--show-object-format") == "sha256"
         and output("git", "rev-parse", "HEAD") == args.sha, "Release source is not the requested SHA-256 checkout")
    refs = [f"refs/tags/{module}/{args.version}" for module in MODULES]
    if args.command == "verify":
        verify(args.version, args.sha, refs)
    else:
        need(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("GITHUB_SHA") == args.sha
             and os.environ.get("GITHUB_REF") == "refs/heads/main" and os.environ.get("GITHUB_REPOSITORY") == REPO[11:]
             and os.environ.get("GH_TOKEN"), "Go publication requires the approved GitHub-hosted release job")
        publish(args.version, args.sha, refs)


if __name__ == "__main__":
    main()
