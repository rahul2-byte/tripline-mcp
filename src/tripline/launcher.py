"""Host helper: build (and cache) the static Landlock launcher `tl-launch`.

The binary is built from launcher/tl-launch.c inside an alpine container (needs
network the first time to `apk add`), written to <repo>/build/tl-launch, with the
source hash stored beside it. The server container mounts it read-only at
/tripline-bin/tl-launch.
"""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
SOURCE = _ROOT / "launcher" / "tl-launch.c"
BUILD_SCRIPT = _ROOT / "launcher" / "build.sh"
DEFAULT_OUT = _ROOT / "build"
CONTAINER_PATH = "/tripline-bin/tl-launch"


def _source_hash() -> str:
    h = hashlib.sha256()
    for p in (SOURCE, BUILD_SCRIPT):
        h.update(p.read_bytes())
    return h.hexdigest()


def ensure_launcher(out_dir: Path | None = None) -> Path:
    """Return the host path of tl-launch, building it if missing or stale."""
    out = Path(out_dir) if out_dir else DEFAULT_OUT
    binary = out / "tl-launch"
    stamp = out / "tl-launch.sha256"
    want = _source_hash()
    if binary.is_file() and stamp.is_file() and stamp.read_text().strip() == want:
        return binary
    out.mkdir(parents=True, exist_ok=True)
    stamp.unlink(missing_ok=True)
    res = subprocess.run([str(BUILD_SCRIPT), str(out)], capture_output=True, text=True)
    if res.returncode != 0 or not binary.is_file():
        raise RuntimeError(f"building tl-launch failed (rc={res.returncode}):\n{res.stdout}{res.stderr}")
    binary.chmod(0o755)
    stamp.write_text(want + "\n")
    return binary
