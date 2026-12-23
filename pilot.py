"""
BEAR pilot: inherited dependency risk for Go modules.

Follow-up to ossf/wg-bear#95, where deps.dev returned no resolved dependency graph for any of the 8 Go roots.
This pilot builds each Go root's graph locally with the Go toolchain (`go get` + `go mod graph` + `go list -m`),
then joins it with deps.dev (repo mapping), OpenSSF Scorecard and OSV, using the same thresholds as #95.

Usage:
    python pilot.py roots.txt out/
"""

import csv
import json
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import requests

WEAK_BELOW = 5.0  # same threshold as wg-bear#95
STRONG_FROM = 7.0  # same threshold as wg-bear#95
DEPSDEV = "https://api.deps.dev/v3/systems/go/packages"
SCORECARD = "https://api.securityscorecards.dev/projects"
OSV_BATCH = "https://api.osv.dev/v1/querybatch"

session = requests.Session()


# ---------- small helpers ----------


def get_json(url, retries=3):
    """GET a URL and return (status_code, json or None). Retries on network errors and 429/5xx."""
    for attempt in range(retries):
        try:
            r = session.get(url, timeout=30)
            if r.status_code in (429, 500, 502, 503, 504):
                time.sleep(2 * (attempt + 1))
                continue
            return r.status_code, (r.json() if r.ok else None)
        except requests.RequestException:
            time.sleep(2 * (attempt + 1))
    return None, None


def run(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=True).stdout


# ---------- step 1: resolve the Go graph locally ----------


def parse_mod_graph(text):
    """Turn `go mod graph` output ("a@v1 b@v2" per line) into {path: set(child paths)}."""
    edges = defaultdict(set)
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        parent, child = (p.split("@")[0] for p in parts)
        if child in ("go", "toolchain"):
            continue
        edges[parent].add(child)
    return edges


def depths_from(root, edges):
    """Breadth-first search: shortest depth of every module reachable from the root (root itself excluded)."""
    depth = {root: 0}
    queue = deque([root])
    while queue:
        node = queue.popleft()
        for child in edges.get(node, ()):
            if child not in depth:
                depth[child] = depth[node] + 1
                queue.append(child)
    depth.pop(root)
    return depth


def resolve_root(root_spec):
    """Resolve one root (e.g. 'github.com/spf13/cobra' or '...@v1.8.1') in a throwaway module."""
    path, _, version = root_spec.partition("@")
    with tempfile.TemporaryDirectory() as tmp:
        run(["go", "mod", "init", "bearpilot.local/tmp"], tmp)
        run(["go", "get", f"{path}@{version or 'latest'}"], tmp)
        # Also fetch what ALL of the root's packages need, so `go list` below can load every package.
        # Without this, only the root package's needs are downloaded and other packages fail to load.
        get_all = subprocess.run(["go", "get", f"{path}/...@{version or 'latest'}"], cwd=tmp,
                                 capture_output=True, text=True)
        graph = run(["go", "mod", "graph"], tmp)
        listing = run(["go", "list", "-m", "-json", "all"], tmp)
        # Direct requirements of the root: entries in its own go.mod NOT marked "// indirect".
        root_info = json.loads(run(["go", "mod", "download", "-json", f"{path}@{version or 'latest'}"], tmp))
        root_mod = json.loads(run(["go", "mod", "edit", "-json", root_info["GoMod"]], tmp))
        direct = {r["Path"] for r in root_mod.get("Require") or [] if not r.get("Indirect")}
        # Modules actually compiled when building ALL non-test packages of the root ("root/..."). Tests excluded.
        # Each line: "<module path>|<E if the package failed to load>". Load errors are counted, never hidden.
        fmt = "{{with .Module}}{{.Path}}{{end}}|{{if .Error}}E{{end}}"
        compiled_out = run(["go", "list", "-e", "-deps", "-f", fmt, f"{path}/..."], tmp)
        compiled, load_errors = set(), 0
        for line in compiled_out.splitlines():
            mod, _, err = line.partition("|")
            if err:
                load_errors += 1
            elif mod:
                compiled.add(mod)
    build = {"load_errors": load_errors, "get_all_ok": get_all.returncode == 0,
             "get_all_error": get_all.stderr.strip()[-200:] if get_all.returncode else ""}
    # `go list -m -json all` prints a stream of JSON objects: the versions Go actually selected (MVS).
    selected = {}
    decoder, pos = json.JSONDecoder(), 0
    while pos < len(listing.rstrip()):
        mod, end = decoder.raw_decode(listing, pos)
        pos = end + (len(listing[end:]) - len(listing[end:].lstrip()))
        if not mod.get("Main"):
            selected[mod["Path"]] = mod["Version"]
    depth = depths_from(path, parse_mod_graph(graph))
    deps = {p: (selected.get(p), d, p in direct, p in compiled) for p, d in depth.items()}
    return selected[path], deps, build


# ---------- step 2: enrich with deps.dev, Scorecard and OSV ----------


def depsdev_dependencies_status(path, version):
    """Re-check the wg-bear#95 gap: does deps.dev return a resolved graph for this Go root?"""
    code, body = get_json(f"{DEPSDEV}/{quote(path, safe='')}/versions/{quote(version, safe='')}:dependencies")
    nodes = len(body.get("nodes", [])) if body else 0
    return f"HTTP {code}, {nodes} nodes"


def source_repo(path, version):
    """Map a module to its GitHub repo. deps.dev first, then the module path itself. Returns (repo, how)."""
    code, body = get_json(f"{DEPSDEV}/{quote(path, safe='')}/versions/{quote(version, safe='')}")
    if body:
        for rel in body.get("relatedProjects", []):
            key = rel.get("projectKey", {}).get("id", "")
            if rel.get("relationType") == "SOURCE_REPO" and key.startswith("github.com/"):
                return key, "deps.dev"
    if path.startswith("github.com/"):
        return "/".join(path.split("/")[:3]), "module path"
    return None, "unmapped"


def scorecard(repo, cache):
    if repo not in cache:
        code, body = get_json(f"{SCORECARD}/{repo}")
        if body and "score" in body:
            failing = [c["name"] for c in body.get("checks", []) if 0 <= c.get("score", -1) < 5]
            cache[repo] = {"score": body["score"], "date": body.get("date"), "failing": failing}
        else:
            cache[repo] = None
    return cache[repo]


def osv_counts(modules):
    """Count known OSV advisories per (path, version). OSV's Go versions have no leading 'v'."""
    counts = {}
    keys = list(modules)
    for i in range(0, len(keys), 500):
        batch = keys[i : i + 500]
        queries = [{"package": {"ecosystem": "Go", "name": p}, "version": v.lstrip("v")} for p, v in batch]
        r = session.post(OSV_BATCH, json={"queries": queries}, timeout=60)
        r.raise_for_status()
        for key, result in zip(batch, r.json()["results"]):
            counts[key] = len(result.get("vulns", []))
    return counts


# ---------- step 3: run, then write the snapshot, CSV and summary ----------


def main(roots_file, out_dir):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    roots = [l.strip() for l in Path(roots_file).read_text().splitlines() if l.strip() and not l.startswith("#")]
    snapshot = {"taken_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "roots": {}}
    sc_cache = {}

    for spec in roots:
        path = spec.split("@")[0]
        print(f"resolving {spec} ...", flush=True)
        try:
            root_version, deps, build = resolve_root(spec)
        except subprocess.CalledProcessError as e:
            snapshot["roots"][path] = {"error": e.stderr.strip()[-300:]}
            continue
        root_repo, _ = source_repo(path, root_version)
        snapshot["roots"][path] = {
            "version": root_version,
            "depsdev_dependencies": depsdev_dependencies_status(path, root_version),
            "repo": root_repo,
            "scorecard": scorecard(root_repo, sc_cache) if root_repo else None,
            "build": build,
            "deps": {},
        }
        for dep, (version, depth, is_direct, is_compiled) in deps.items():
            repo, how = source_repo(dep, version)
            sc = scorecard(repo, sc_cache) if repo else None
            status = "scored" if sc else ("no_scorecard" if repo else "no_repo")
            snapshot["roots"][path]["deps"][dep] = {
                "version": version, "depth": depth, "direct": is_direct, "compiled": is_compiled,
                "repo": repo, "repo_source": how,
                "status": status, "score": sc["score"] if sc else None,
                "failing": sc["failing"] if sc else [],
            }

    all_mods = {(d, info["version"]) for r in snapshot["roots"].values() for d, info in r.get("deps", {}).items()}
    vulns = osv_counts(all_mods)
    for r in snapshot["roots"].values():
        for d, info in r.get("deps", {}).items():
            info["osv_advisories"] = vulns.get((d, info["version"]), 0)

    (out / "snapshot.json").write_text(json.dumps(snapshot, indent=2))
    write_csv(snapshot, out / "deps.csv")
    (out / "summary.md").write_text(summarize(snapshot))
    print(f"done: {out.resolve()}")


def write_csv(snapshot, path):
    cols = ["root", "dep", "version", "depth", "direct", "compiled", "repo", "repo_source", "status", "score",
            "weak", "osv_advisories"]
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for root, r in snapshot["roots"].items():
            for dep, i in r.get("deps", {}).items():
                weak = i["score"] is not None and i["score"] < WEAK_BELOW
                w.writerow([root, dep, i["version"], i["depth"], i["direct"], i["compiled"], i["repo"],
                            i["repo_source"], i["status"], i["score"], weak, i["osv_advisories"]])


def summarize(snapshot):
    lines = [f"# Go pilot summary (snapshot {snapshot['taken_at']})", "",
             f"Weak = Scorecard < {WEAK_BELOW}; strong root = Scorecard >= {STRONG_FROM} (same as wg-bear#95).", "",
             "| Root | Version | Root score | deps.dev :dependencies | Direct | In root go.mod | All | Compiled "
             "| Package load errors | Scored | Weak / scored | Weak and compiled | With OSV advisories "
             "| Weak with OSV advisories |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    shared_weak = Counter()
    shared_weak_compiled = Counter()
    failing = Counter()
    weak_total = weak_with_osv = weak_compiled_total = weak_for_compiled = 0
    unreliable = []
    for root, r in snapshot["roots"].items():
        if "error" in r:
            lines.append(f"| {root} | error: {r['error'][:60]} | | | | | | | | | | | | |")
            continue
        deps = r["deps"].values()
        scored = [d for d in deps if d["status"] == "scored"]
        weak = [d for d in scored if d["score"] < WEAK_BELOW]
        for name, d in r["deps"].items():
            if d["status"] == "scored" and d["score"] < WEAK_BELOW:
                shared_weak[name] += 1
                if d["compiled"] and r["build"]["load_errors"] == 0:
                    shared_weak_compiled[name] += 1
            failing.update(d["failing"])
        root_score = r["scorecard"]["score"] if r["scorecard"] else "n/a"
        share = f"{len(weak)}/{len(scored)}" if scored else "0/0"
        weak_osv = sum(d["osv_advisories"] > 0 for d in weak)
        weak_total += len(weak)
        weak_with_osv += weak_osv
        # Compiled counts are only trusted when every package loaded; otherwise show n/a and leave them out.
        reliable = r["build"]["load_errors"] == 0
        if reliable:
            weak_compiled = sum(d["compiled"] for d in weak)
            weak_compiled_total += weak_compiled
            weak_for_compiled += len(weak)
            compiled_cell = sum(d["compiled"] for d in deps)
        else:
            weak_compiled = compiled_cell = "n/a"
            unreliable.append(root)
        lines.append(f"| {root} | {r['version']} | {root_score} | {r['depsdev_dependencies']} | "
                     f"{sum(d['direct'] for d in deps)} | {sum(d['depth'] == 1 for d in deps)} | {len(r['deps'])} | "
                     f"{compiled_cell} | {r['build']['load_errors']} | "
                     f"{len(scored)} | {share} | {weak_compiled} | "
                     f"{sum(d['osv_advisories'] > 0 for d in deps)} | {weak_osv} |")
    failed_get = [f"{root} ({r['build']['get_all_error']})" for root, r in snapshot["roots"].items()
                  if "build" in r and not r["build"]["get_all_ok"]]
    if failed_get:
        lines += ["", "`go get <root>/...` failed for: " + "; ".join(failed_get)]
    lines += ["", f"Weak-dependency inheritances with at least one OSV advisory: {weak_with_osv}/{weak_total} "
              "(wg-bear#95 found 0/251 for npm and PyPI).", "",
              f"Weak-dependency inheritances that are actually compiled (non-test build of the root): "
              f"{weak_compiled_total}/{weak_for_compiled}"
              + (f", excluding roots with package load errors: {', '.join(unreliable)}." if unreliable else "."), ""]
    lines += ["", "## Weak modules shared by the most roots", "",
              "| Module | Roots (module graph) | Roots where it is compiled |", "|---|---|---|"]
    lines += [f"| {m} | {n} | {shared_weak_compiled[m]} |" for m, n in shared_weak.most_common(10)]
    lines += ["", "## Most common failing checks (score < 5) across scored dependencies", "",
              "| Check | Dependencies |", "|---|---|"]
    lines += [f"| {c} | {n} |" for c, n in failing.most_common(10)]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    if sys.argv[1] == "--summarize":
        # Rebuild summary.md and deps.csv from an existing snapshot, without calling any API again.
        out = Path(sys.argv[2])
        snap = json.loads((out / "snapshot.json").read_text())
        write_csv(snap, out / "deps.csv")
        (out / "summary.md").write_text(summarize(snap))
        print(f"rebuilt summary from {out / 'snapshot.json'}")
    else:
        main(sys.argv[1], sys.argv[2])
