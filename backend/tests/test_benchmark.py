"""Phase 10 — the benchmark scenario generator: ground truth must be exact.

The generator's contract is that the benign noise forms NO real path, so Cleave finds
exactly the planted paths — recall and precision both 1.0 on a clean generation. If either
drops, it's a generator bug (benign noise leaking a path) or an engine regression, and the
benchmark numbers would be meaningless. This pins it.
"""
import pytest
from cleave.benchmark.generate import generate
from cleave.paths.graphview import graph_from_records
from cleave.paths.search import find_paths


@pytest.mark.parametrize("seed", [1, 7, 42])
def test_cleave_recall_and_no_benign_path(seed):
    scn = generate(seed=seed, n_benign=160, n_paths=5)
    g = graph_from_records(scn["records"], scn["cred_findings"])
    paths = find_paths(g)
    planted_res = scn["planted_resources"]

    # recall: every planted path's intended route reaches admin
    found_sources = {p.source.uid for p in paths}
    planted_sources = {m["source"] for m in scn["manifest"]}
    assert planted_sources <= found_sources, planted_sources - found_sources

    # precision (vulnerability level): EVERY reported path traverses a planted resource —
    # i.e. no path is formed purely from benign noise. (A public-bucket path is reachable
    # from many principals, which is correct; they all go through the planted bucket.)
    for p in paths:
        assert planted_res & set(p.nodes), \
            f"benign-only path from {p.source.uid}: {p.nodes}"


def test_the_settings_credential_plant_is_found_by_its_intended_route():
    scn = generate(seed=3, n_benign=160, n_paths=6)
    m = next(m for m in scn["manifest"] if m["template"] == "settings_cred")
    paths = find_paths(graph_from_records(scn["records"], scn["cred_findings"]))
    assert m["hops"] in [[h.rel for h in p.hops] for p in paths if p.source.uid == m["source"]]
    from cleave.benchmark.generate import to_terraform
    tf = "\n".join(to_terraform(scn).values())
    assert 'resource "aws_codebuild_project"' in tf and "AWS_SECRET_ACCESS_KEY" in tf


def test_scale_and_manifest_shape():
    scn = generate(seed=1, n_benign=250, n_paths=5)
    assert len(scn["records"]) >= 200                 # a realistically-sized account
    assert len(scn["manifest"]) == 5
    assert {m["template"] for m in scn["manifest"]}   # templates recorded
    for m in scn["manifest"]:
        assert m["source"] and m["sink"] == "admin" and m["hops"]


# ---- metrics harness -------------------------------------------------------------------

def test_metrics_headline_numbers():
    from cleave.benchmark.metrics import evaluate
    from cleave.paths.analysis import analyze
    scn = generate(seed=1, n_benign=200, n_paths=5)
    m = evaluate(scn, analyze(graph_from_records(scn["records"], scn["cred_findings"])))
    assert m["recall"] == 1.0 and m["precision"] == 1.0      # exact on a clean generation
    assert m["ttfp_paths_rank"] == 1                          # first real path ranked top
    assert m["ttfp_findings_rank"] == 1                       # first real finding ranked top
    assert m["triage_reduction"] > 5                          # many findings -> few paths
    assert m["total_findings"] > m["planted_paths"]
    assert 0 < m["best_single_fix_cut"] <= 1.0


# ---- gate corpus -----------------------------------------------------------------------

def test_gate_corpus_detection_and_false_positive_rates():
    from cleave.benchmark.corpus import evaluate_gate, corpus
    c = corpus()
    assert sum(1 for _l, b, _p in c if b) == 15 and sum(1 for _l, b, _p in c if not b) == 15
    r = evaluate_gate()
    assert r["detection_rate"] == 1.0           # every path-introducing PR is blocked
    assert r["false_positive_rate"] == 0.0      # no benign-but-similar PR is blocked
    assert r["false_negatives"] == 0 and r["false_positives"] == 0


def test_benchmark_runner_produces_tables():
    from cleave.benchmark.run import run
    res = run()
    assert len(res["metrics"]) >= 3
    assert all(m["recall"] == 1.0 and m["precision"] == 1.0 for m in res["metrics"])
    assert res["gate"]["detection_rate"] == 1.0 and res["gate"]["false_positive_rate"] == 0.0


# ---- terraform emitter -----------------------------------------------------------------

def test_to_terraform_emits_deployable_blocks():
    from cleave.benchmark.generate import generate, to_terraform
    scn = generate(seed=1, n_benign=20, n_paths=5)
    files = to_terraform(scn)
    assert "providers.tf" in files and "main.tf" in files
    tf = files["main.tf"]
    # the planted-path resource kinds are present
    for block in ('resource "aws_iam_user"', 'resource "aws_iam_role"',
                  'resource "aws_iam_policy"', 'resource "aws_s3_bucket"',
                  'resource "aws_iam_access_key"', 'resource "aws_s3_object"'):
        assert block in tf, block
    # a public bucket allows its policy; the cred object interpolates the real key id
    assert "block_public_policy     = false" in tf
    assert "${aws_iam_access_key.cred_0.id}" in tf
    # AWS-managed admin is referenced by ARN, never recreated
    assert 'resource "aws_iam_policy" "AdministratorAccess"' not in tf
    assert "arn:aws:iam::aws:policy/AdministratorAccess" in tf
