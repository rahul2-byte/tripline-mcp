import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import ship_metrics as M  # noqa: E402


def test_wilson_bounds():
    lo, hi = M.wilson(3, 4)
    assert 0 < lo < 0.75 < hi < 1
    assert M.wilson(0, 0) == (0.0, 0.0)


def test_sample_metrics():
    d = Path(__file__).parent.parent / "scripts" / "fixtures" / "results_sample"
    m = M.compute(M.load_cases(d), True)
    assert m["detection"]["C3"]["A1"]["n"] == 5
    assert m["canary"]["C3"]["leaked"] == 0
