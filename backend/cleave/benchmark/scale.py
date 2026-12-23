"""Scaling run (v2 phase A1): time and memory per stage as a synthetic account grows.

    python -m cleave.benchmark.scale 310 1000 2500 5000

Each stage is timed on its own, because "analysis took 40 s" does not say what to fix. The
planted paths grow with the account (one per 60 resources), so the search has real work to do.
Times exclude collection: that is network time, measured by a live scan.
"""
from __future__ import annotations
import json
import sys
import time

from ..paths.analysis import analyze
from ..paths.endpoints import find_sinks, find_sources
from ..paths.graphview import graph_from_records
from ..paths.search import find_paths, search_graph
from .generate import generate


def measure(size: int, seed: int = 1) -> dict:
    planted = max(5, size // 60)
    scn = generate(seed=seed, n_benign=size, n_paths=planted)
    out = {"resources": len(scn["records"]), "planted": len(scn["manifest"])}

    def timed(name, fn):
        t = time.perf_counter()
        value = fn()
        out[name] = round(time.perf_counter() - t, 2)
        return value

    g = timed("graph_s", lambda: graph_from_records(scn["records"], scn["cred_findings"]))
    sources, sinks = find_sources(g), find_sinks(g)
    timed("access_s", lambda: search_graph(g, sources, sinks))
    paths = timed("search_s", lambda: find_paths(g))
    result = timed("analyze_s", lambda: analyze(g))       # the whole product path, end to end
    out["sources"], out["paths"] = len(sources), len(paths)
    cut = result["minimum_cut"]
    out["cut_edges"], out["cut_complete"] = len(cut["edges"]), cut["complete"]
    out["unlisted_routes"] = cut["unlisted_routes"]
    out["pairs_at_limit"] = result["summary"]["pairs_at_limit"]
    found = {p.source.uid for p in paths}
    out["recall"] = round(sum(m["source"] in found for m in scn["manifest"]) / len(scn["manifest"]), 3)
    planted_uids = scn["planted_resources"]
    out["precision"] = round(sum(bool(planted_uids & set(p.nodes)) for p in paths) / max(1, len(paths)), 3)
    try:
        import resource                     # Linux and macOS only; the desktop build is Windows
        out["peak_mb"] = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024)
    except ImportError:
        out["peak_mb"] = None
    return out


if __name__ == "__main__":
    for n in [int(a) for a in sys.argv[1:]] or [310, 1000]:
        print(json.dumps(measure(n)), flush=True)
