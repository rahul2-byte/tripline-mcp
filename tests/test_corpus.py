"""Benign corpus: every catalog server x version must pass its offline workload under `observe`.

Slow (builds 29 images, one observe each), so it is skipped unless TRIPLINE_CORPUS=1:
    TRIPLINE_CORPUS=1 uv run pytest tests/test_corpus.py -q -rs
TRIPLINE_CORPUS_STABILITY=1 (in addition) also observes each case 3 times and asserts identical summaries.
"""
import os

import pytest

from tripline.catalog import CATALOG, upgrade_pairs, workload_for
from tripline.recorder.docker import docker_available
from tripline.recorder.run import observe
from tripline.schema import summarize

pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(not docker_available(), reason="Docker not available"),
]
corpus_only = pytest.mark.skipif(os.environ.get("TRIPLINE_CORPUS") != "1",
                                 reason="set TRIPLINE_CORPUS=1 to run the corpus")
stability_only = pytest.mark.skipif(os.environ.get("TRIPLINE_CORPUS_STABILITY") != "1",
                                    reason="set TRIPLINE_CORPUS_STABILITY=1 for the 3x stability check")

CASES = [(n, v) for n, e in CATALOG.items() for v in e.known_versions]


def test_catalog_shape():
    assert len(CATALOG) >= 8
    assert len(upgrade_pairs()) >= 10
    for n, e in CATALOG.items():
        assert len(e.known_versions) >= 2, n
        assert e.runtime in ("python", "node")


IDS = [f"{n}@{v}" for n, v in CASES]


@corpus_only
@pytest.mark.parametrize("name,version", CASES, ids=IDS)
def test_workload_passes(name, version, tmp_path):
    trace, _ = observe(name, version, workload_path=workload_for(name, version),
                       out_dir=tmp_path / "run", seed=0)
    failed = [c for c in trace.workload.calls if not c.get("ok")]
    assert trace.workload.passed == trace.workload.total > 0, failed
    assert summarize(trace.events).files_read  # the recorder saw the server run


@stability_only
@pytest.mark.parametrize("name,version", CASES, ids=IDS)
def test_summary_stable(name, version, tmp_path):
    summaries = []
    for i in range(3):
        trace, _ = observe(name, version, workload_path=workload_for(name, version),
                           out_dir=tmp_path / f"r{i}", seed=0)
        assert trace.workload.passed == trace.workload.total > 0
        summaries.append(summarize(trace.events).to_dict())
    assert summaries[0] == summaries[1] == summaries[2]
