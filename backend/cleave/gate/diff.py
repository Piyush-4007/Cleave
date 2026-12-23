"""The merge gate (Phase 9) — a set difference, nothing more.

G_before = the live account graph. G_after = live + the planned changes. The finding is
`paths_new = paths(G_after) - paths(G_before)`: routes this PR would CREATE that do not
exist today. Reporting "this PR touches IAM" is what a linter does; reporting "this change
opens a route that wasn't there before" is the Semester 8 differentiator.

Reuses the whole engine: build_records applies the plan, graph_from_records + find_paths do
the rest. If you are writing new graph code here, you have gone wrong (handbook).
"""
from __future__ import annotations
from ..paths.cut import minimum_cut
from ..paths.graphview import graph_from_records
from ..paths.endpoints import find_sinks, find_sources
from ..paths.search import exists_in, find_paths, route_through, search_graph
from .plan import build_records, parse_plan


def _sig(p) -> tuple:
    return (p.source.uid, p.sink.uid, tuple(p.nodes))


def _graphs(records: list[dict], creds):
    g = graph_from_records(records, creds)
    sources, sinks = find_sources(g), find_sinks(g)
    return g, sources, sinks, search_graph(g, sources, sinks)


def _new_paths(before, after, listed: list) -> list:
    """Routes in `after` that could not be walked in `before`.

    The search lists only a few routes per (source, sink), so comparing two lists is wrong
    both ways on a busy account: removing a listed route lets an old one take its place (not
    new), and a new route can be crowded out by older ones (missed). Hence the two checks."""
    _, old_sources, old_sinks, old = before
    g, sources, sinks, sub = after
    ends = {s.uid for s in old_sources}, {s.uid for s in old_sinks}

    def is_old(p) -> bool:
        return p.source.uid in ends[0] and p.sink.uid in ends[1] and exists_in(old, p.nodes)

    new = [p for p in listed if not is_old(p)]
    covered = {(h.frm, h.to) for p in new for h in p.hops}

    def rels(graph, a, b):
        return {c["rel"] for c in graph[a][b]["candidates"]} if graph.has_edge(a, b) else set()

    for a, b in sorted(sub.edges()):
        if (a, b) in covered or rels(sub, a, b) <= rels(old, a, b):
            continue
        p = route_through(g, sub, sources, sinks, (a, b))
        if p and not is_old(p):
            new.append(p)
            covered |= {(h.frm, h.to) for h in p.hops}
    return new


def gate(live_records: list[dict], plan: dict, account: str,
         live_cred_findings=()) -> dict:
    """Diff the attack-path sets of the live account and the account-with-plan-applied.

    Returns the new paths (compact views + narration), the minimum cut that would stop them
    with a Phase-8 Terraform fix per edge (the "scoped alternative"), and counts. `blocked`
    is True iff the PR introduces at least one path — the status check's fail signal.
    """
    before_state = _graphs(live_records, live_cred_findings)
    before = find_paths(before_state[0], *before_state[1:3], sub=before_state[3])
    after_records = build_records(live_records, parse_plan(plan, account), account)
    after_state = _graphs(after_records, live_cred_findings)
    after_graph = after_state[0]
    after = find_paths(after_graph, *after_state[1:3], sub=after_state[3])

    before_sigs = {_sig(p) for p in before}
    new = _new_paths(before_state, after_state, after)
    removed = len(before_sigs - {_sig(p) for p in after})

    fixes = []
    if new:
        from ..remediation.generate import generate
        cut = minimum_cut(new)
        fixes = [generate(e, after_graph).to_dict() for e in cut["edges"]]

    return {
        "blocked": bool(new),
        "introduced": len(new),
        "paths_before": len(before),
        "paths_after": len(after),
        "paths_removed": removed,
        "new_paths": [_path_view(p) for p in new],
        "new_paths_narrated": [p.narrate() for p in new],
        "remediation": fixes,
    }


def _path_view(p) -> dict:
    """A compact, JSON-safe view of a new path for the status check / PR comment."""
    return {
        "source": {"uid": p.source.uid, "kind": p.source.kind},
        "sink": {"uid": p.sink.uid, "kind": p.sink.kind},
        "length": p.length,
        "confidence": p.confidence,
        "hops": [{"frm": h.frm, "to": h.to, "rel": h.rel, "reason": h.reason,
                  "confidence": h.confidence} for h in p.hops],
        "narration": p.narrate(),
    }
