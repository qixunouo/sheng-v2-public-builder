"""Exchange exactly the selected root policies, hash tables and Data seed between runs."""
import hashlib
import shutil
import re
from qcabt_dle_patch import PROFILE, STAGE1, STAGE2
from workspace_paths import ROOT
OUT = ROOT / "artifacts"
POLICY_FILES = ("manifest.header.bin", "trusted-key.bin", "verification.json")


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def checksums(bundle):
    files = sorted(p for p in bundle.rglob("*") if p.is_file() and p.name != "SHA256SUMS.txt")
    (bundle / "SHA256SUMS.txt").write_text("".join(
        f"{digest(p)}  {p.relative_to(bundle).as_posix()}\n" for p in files), encoding="ascii")


def index(bundle):
    result = {}
    for line in (bundle / "SHA256SUMS.txt").read_text("ascii").splitlines():
        m = re.fullmatch(r"([a-f0-9]{64})  ([\w./-]+)", line)
        if not m or m[2] in result:
            raise ValueError("invalid or duplicate checksum line")
        result[m[2]] = m[1]
    return result


def checked(bundle, hashes, name):
    p = bundle / name
    if not p.is_file() or name not in hashes or digest(p) != hashes[name]:
        raise ValueError(f"missing or corrupted Stage 1 input: {name}")
    return p


def copy(source, dest):
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, dest)


def layout(board):
    u = board["userdata"]
    runtime = board["os_overrides"][PROFILE]["payload"]["runtime"]
    return dict(first_lba=u["first_lba"], last_lba=u["last_lba"], lba_bytes=u["lba_bytes"],
                data_gib=runtime["data_gib"], userdata_bytes=(u["last_lba"] - u["first_lba"] + 1) * u["lba_bytes"])

