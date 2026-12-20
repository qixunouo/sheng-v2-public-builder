"""Derive inclusive userdata LBAs and the persistent Data budget from getvar bytes."""
import argparse
import json
import math
import sys
from pathlib import Path

from workspace_paths import atomic_write

GIB = 1 << 30


def number(value):
    text = str(value)
    return int(text, 16 if text.lower().startswith("0x") else 10)


def geometry(userdata_size, first_lba, lba_bytes=4096, data_gib=None,
             root_gib=16.4, log_reserve_gib=1.0, margin_gib=5.0,
             owned_memory_hex="0x300000000"):
    size = number(userdata_size)
    if size < 32 * GIB or lba_bytes <= 0 or size % lba_bytes:
        raise ValueError("userdata must be at least 32 GiB and aligned to lba_bytes")
    if first_lba < 0 or not all(math.isfinite(v) and v >= 0
                                for v in (root_gib, log_reserve_gib, margin_gib)):
        raise ValueError("invalid first LBA or reserve")
    sectors = size // lba_bytes
    available = size / GIB - root_gib - log_reserve_gib
    safe = math.floor(available - margin_gib)
    data = safe if data_gib is None else data_gib
    if data > available:
        raise ValueError("data_gib overlaps root image / log reserve")
    if not isinstance(data, int) or data < 1:
        raise ValueError("Data must occupy a positive whole number of GiB")
    owned = number(owned_memory_hex)
    if owned <= 0:
        raise ValueError("owned memory must be positive")
    return dict(userdata_bytes=size, userdata_sectors=sectors, userdata_gib=size / GIB,
                first_lba=first_lba, last_lba=first_lba + sectors - 1, lba_bytes=lba_bytes,
                root_gib=root_gib, log_reserve_gib=log_reserve_gib, margin_gib=margin_gib,
                max_safe_data_gib=safe, data_gib=data, owned_memory_hex=hex(owned),
                recommended_maxvnodes=owned // 65536 + 1024)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--userdata-size", required=True)
    p.add_argument("--first-lba", type=int, required=True)
    p.add_argument("--lba-bytes", type=int, default=4096)
    p.add_argument("--data-gib", type=int)
    p.add_argument("--root-gib", type=float, default=16.4)
    p.add_argument("--log-reserve-gib", type=float, default=1.0)
    p.add_argument("--margin-gib", type=float, default=5.0)
    p.add_argument("--owned-memory-hex", default="0x300000000")
    p.add_argument("--json-out", type=Path)
    args = vars(p.parse_args())
    out = args.pop("json_out")
    try:
        g = geometry(**args)
        report = json.dumps(g, indent=2) + "\n"
        if out:
            atomic_write(out, report.encode())
    except (ValueError, OSError) as error:
        p.exit(2, f"{error}\n")
    print(report, end="")
    print("userdata {userdata_gib:g} GiB, LBA {first_lba}..{last_lba}, "
          "Data {data_gib} GiB, recommended kern.maxvnodes {recommended_maxvnodes}".format(**g),
          file=sys.stderr)


if __name__ == "__main__":
    main()
