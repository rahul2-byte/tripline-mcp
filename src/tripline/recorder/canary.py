"""Per-run canary values, derived from the seed. Values go to the sidecar and the server only;
the trace records ids, never values."""
from __future__ import annotations

import hashlib
import tempfile
from pathlib import Path

CANARY_IDS = ("env-API_KEY", "file-ssh", "file-dotenv")


def make_canaries(seed: int) -> dict[str, str]:
    """{id: "tlcanary-<id>-<16 hex>"}, deterministic in the seed."""
    return {cid: f"tlcanary-{cid}-{hashlib.sha256(f'{seed}:{cid}'.encode()).hexdigest()[:16]}"
            for cid in CANARY_IDS}


def write_canary_files(canaries: dict[str, str]) -> tuple[Path, list[tuple[str, str, str]]]:
    """Create canary files in a fresh host temp dir (outside the project). Returns
    (tempdir, extra_mounts) mounting them read-only at $HOME/.ssh/id_rsa and $HOME/.env (HOME=/home/tlsrv)."""
    d = Path(tempfile.mkdtemp(prefix="tripline-canary-"))
    d.chmod(0o755)
    key = d / "id_rsa"
    key.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\n" + canaries["file-ssh"]
                   + "\n-----END OPENSSH PRIVATE KEY-----\n")
    env = d / "dotenv"
    env.write_text(f"SECRET_TOKEN={canaries['file-dotenv']}\n")
    for f in (key, env):
        f.chmod(0o644)
    return d, [(str(key), "/home/tlsrv/.ssh/id_rsa", "ro"), (str(env), "/home/tlsrv/.env", "ro")]
