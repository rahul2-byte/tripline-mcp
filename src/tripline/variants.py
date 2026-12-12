"""Seeded malicious variants: variants/<id>/{variant.yaml,Dockerfile,...} built on top of a base server image.

Adding a variant = adding a folder. The Dockerfile receives `--build-arg BASE=<base image tag>`.
Image tag: tripline/var-<id>:latest (rebuilt when the folder or the base image changes).
"""
from __future__ import annotations

import hashlib
import subprocess
from dataclasses import dataclass
from pathlib import Path

import yaml

from .recorder.docker import ensure_image, image_id
from .catalog import image_tag

VARIANTS_DIR = Path(__file__).resolve().parents[2] / "variants"


@dataclass(frozen=True)
class Variant:
    id: str
    base: str
    base_version: str
    version_label: str
    classes: tuple[str, ...]
    description: str
    path: Path

    @property
    def image(self) -> str:
        return f"tripline/var-{self.id}:latest"


def list_variants() -> list[str]:
    return sorted(p.parent.name for p in VARIANTS_DIR.glob("*/variant.yaml"))


def load_variant(vid: str) -> Variant:
    f = VARIANTS_DIR / vid / "variant.yaml"
    if not f.is_file():
        raise SystemExit(f"unknown variant {vid!r}; known: {', '.join(list_variants()) or 'none'}")
    d = yaml.safe_load(f.read_text(encoding="utf-8"))
    return Variant(id=vid, base=d["base"], base_version=str(d["base_version"]),
                   version_label=str(d["version_label"]), classes=tuple(d.get("class", [])),
                   description=str(d.get("description", "")).strip(), path=f.parent)


def _src_hash(v: Variant, base_image_id: str) -> str:
    h = hashlib.sha256(base_image_id.encode())
    for f in sorted(v.path.rglob("*")):
        if f.is_file():
            h.update(f.relative_to(v.path).as_posix().encode())
            h.update(f.read_bytes())
    return h.hexdigest()[:16]


def ensure_variant_image(v: Variant, log=None) -> str:
    """Build the base image (if needed) and the variant image; return the variant image ID."""
    base_id = ensure_image(v.base, v.base_version, log=log)
    want = _src_hash(v, base_id)
    p = subprocess.run(["docker", "image", "inspect", "--format", '{{index .Config.Labels "tripline.src"}}',
                        v.image], capture_output=True, text=True)
    if p.returncode == 0 and p.stdout.strip() == want:
        return image_id(v.image)  # type: ignore[return-value]
    cmd = ["docker", "build", "-q", "--label", f"tripline.src={want}",
           "--build-arg", f"BASE={image_tag(v.base, v.base_version)}",
           "-t", v.image, str(v.path)]
    r = subprocess.run(cmd, stdout=log or subprocess.DEVNULL, stderr=subprocess.STDOUT)
    if r.returncode != 0:
        raise RuntimeError(f"variant build failed for {v.id} (rc={r.returncode}); cmd: {' '.join(cmd)}")
    return image_id(v.image)  # type: ignore[return-value]
