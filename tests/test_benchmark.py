"""The benchmark doubles as a regression test: detection must not drop and secure twins must stay silent."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from benchmark import run_benchmark  # noqa: E402


def test_benchmark_recall_precision_and_regression_diff():
    rep = run_benchmark.run()
    w = rep["with_policy"]
    assert w["tp"] == len(run_benchmark.POSITIVES), [r for r in w["rows"] if not r["detected"]]
    assert w["fp"] == 0 and w["confirmed_wrong"] == 0, w["unmatched"]
    assert all(r["clean"] for r in w["negatives"]), [r for r in w["negatives"] if not r["clean"]]
    # documented limitations must stay documented: if H2/H3 start passing, update the README claim as well
    assert {r["id"] for r in w["hard"] if r["detected"]} >= {"H1", "H4"}
    # without a declared policy nothing is over-claimed
    assert rep["no_policy"]["confirmed_total"] < w["confirmed_total"] and rep["no_policy"]["fp"] == 0
    assert rep["regression"]["control_regressions"] == []
    assert {t for t, _, _ in rep["regression"]["after_regressions"]} == {"REGRESSION_SECRET_EXPOSURE", "REGRESSION_TRUST_INCREASE"}
