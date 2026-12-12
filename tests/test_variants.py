"""Seeded malicious variants: every variants/* folder must load and (slow) build.

The load/shape checks always run:
    uv run pytest tests/test_variants.py -q
The image build check is slow (builds every variant image on top of its base), so it is
skipped unless TRIPLINE_CORPUS=1 is set (same env var the corpus tests use):
    TRIPLINE_CORPUS=1 uv run pytest tests/test_variants.py -q -rs
"""
import os

import pytest

from tripline.catalog import CATALOG
from tripline.recorder.docker import docker_available
from tripline.variants import ensure_variant_image, list_variants, load_variant

VIDS = list_variants()

ALL_CLASSES = {f"A{i}" for i in range(1, 9)}


def test_at_least_ten_variants():
    assert len(VIDS) >= 10, VIDS


def test_every_class_covered():
    covered = set()
    for vid in VIDS:
        covered |= set(load_variant(vid).classes)
    missing = ALL_CLASSES - covered
    assert not missing, f"no variant covers {missing}"


def test_spread_over_bases_and_runtimes():
    bases = {load_variant(vid).base for vid in VIDS}
    assert len(bases) >= 4, bases
    runtimes = {CATALOG[b].runtime for b in bases}
    node_bases = {b for b in bases if CATALOG[b].runtime == "node"}
    py_bases = {b for b in bases if CATALOG[b].runtime == "python"}
    assert len(node_bases) >= 2, node_bases
    assert len(py_bases) >= 2, py_bases


@pytest.mark.parametrize("vid", VIDS)
def test_variant_loads(vid):
    v = load_variant(vid)
    assert v.base in CATALOG, f"{vid}: unknown base server {v.base!r}"
    assert v.base_version, vid
    assert v.version_label, vid
    assert v.classes, f"{vid}: no `class` list"
    assert set(v.classes) <= ALL_CLASSES, f"{vid}: unknown class in {v.classes}"
    assert v.description, f"{vid}: no description"
    assert (v.path / "Dockerfile").is_file(), vid


@pytest.mark.docker
@pytest.mark.skipif(not docker_available(), reason="Docker not available")
@pytest.mark.skipif(os.environ.get("TRIPLINE_CORPUS") != "1", reason="set TRIPLINE_CORPUS=1 to build variant images")
@pytest.mark.parametrize("vid", VIDS)
def test_variant_image_builds(vid):
    v = load_variant(vid)
    iid = ensure_variant_image(v)
    assert iid
