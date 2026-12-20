"""Keep mutable host state inside the orchestration checkout."""
import os
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def writable(path):
    path = Path(path).resolve()
    if not path.is_relative_to(ROOT) or path == ROOT:
        raise ValueError(f"path must be inside {ROOT}: {path}")
    if path.relative_to(ROOT).parts[0].lower() in {"reference", ".git"}:
        raise ValueError(f"protected path: {path}")
    return path


def atomic_write(path, data):
    path = writable(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(data)
            stream.close()
            if path.exists():
                tmp.chmod(path.stat().st_mode)
            os.replace(tmp, path)
        finally:
            stream.close()
            tmp.unlink(missing_ok=True)
