"""Verify patched macOS 27.3 bluetoothd, Mach-O VA words, NGPUADD2 payload, and trust-cache CDHash."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import zlib

PINNED_NATIVE_INPUT_SHA256 = "82e244d5dcafbc150e820416ac7037debc9def106eae043ee51ed4e2c84e7721"
LE_WAIT_FOR_LENGTH_CHECK_VA = 0x10023a6cc
EXPECTED_PATCHED_WORDS = [0xb9408a68, 0x7100051f, 0xd503201f]

CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64E = 2
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
LC_SEGMENT_64 = 0x19

UNXNFAT1_MAGIC = b"UNXNFAT1"
UNXNFAT1_CHUNK = 1024 * 1024


def _select_arm64_slice(blob):
    if len(blob) < 32:
        raise ValueError("Mach-O file is truncated")
    be_magic = struct.unpack_from(">I", blob, 0)[0]
    if be_magic not in (FAT_MAGIC, FAT_MAGIC_64):
        return 0, len(blob)
    nfat = struct.unpack_from(">I", blob, 4)[0]
    is_64 = be_magic == FAT_MAGIC_64
    entry_fmt = ">IIQQII" if is_64 else ">IIIII"
    entry_size = struct.calcsize(entry_fmt)
    if 8 + nfat * entry_size > len(blob):
        raise ValueError("Truncated fat Mach-O header")
    arm64_slices = []
    for idx in range(nfat):
        cputype, cpusubtype, offset, size, _align = struct.unpack_from(
            entry_fmt, blob, 8 + idx * entry_size
        )[:5]
        if offset + size > len(blob) or size < 32:
            raise ValueError(f"Fat Mach-O slice {idx} out of bounds")
        if cputype == CPU_TYPE_ARM64:
            arm64_slices.append((cpusubtype, offset, size))
    if not arm64_slices:
        raise ValueError("No arm64/arm64e slice in fat Mach-O")
    for cpusubtype, offset, size in arm64_slices:
        if (cpusubtype & 0xFF) == CPU_SUBTYPE_ARM64E:
            return offset, size
    return arm64_slices[0][1], arm64_slices[0][2]


def macho_va_to_offset(blob, va, byte_count=1):
    """Map an arm64/arm64e Mach-O virtual address range [va, va + byte_count) to its file offset."""
    if byte_count < 1:
        raise ValueError("byte_count must be positive")
    slice_off, slice_size = _select_arm64_slice(blob)
    magic, cputype, _sub, _ft, ncmds, sizeofcmds, _flags, _res = struct.unpack_from(
        "<IiiIIIII", blob, slice_off
    )
    if magic != MH_MAGIC_64 or cputype != CPU_TYPE_ARM64:
        raise ValueError(f"Expected 64-bit arm64 Mach-O slice, got magic={magic:#x} cputype={cputype:#x}")
    cmd_start = slice_off + 32
    cmd_end = cmd_start + sizeofcmds
    if cmd_end > slice_off + slice_size:
        raise ValueError("Mach-O load commands exceed slice")
    cursor = cmd_start
    for _ in range(ncmds):
        if cursor + 8 > cmd_end:
            raise ValueError("Truncated Mach-O load command")
        cmd, cmdsize = struct.unpack_from("<II", blob, cursor)
        if cmdsize < 8 or cursor + cmdsize > cmd_end:
            raise ValueError("Invalid Mach-O load command size")
        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                raise ValueError("Truncated LC_SEGMENT_64")
            _segname, vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                "<16s4Q", blob, cursor + 8
            )
            if vmaddr <= va < vmaddr + vmsize:
                rel = va - vmaddr
                if (
                    rel + byte_count > vmsize
                    or rel + byte_count > filesize
                    or fileoff + rel + byte_count > slice_size
                    or slice_off + fileoff + rel + byte_count > len(blob)
                ):
                    raise ValueError(f"VA {va:#x}+{byte_count} is not file-backed in LC_SEGMENT_64")
                return slice_off + fileoff + rel
        cursor += cmdsize
    raise ValueError(f"VA {va:#x} is outside all LC_SEGMENT_64 ranges")


def read_macho_words(blob, va, count=3):
    offset = macho_va_to_offset(blob, va, byte_count=4 * count)
    return list(struct.unpack_from(f"<{count}I", blob, offset))


def parse_ngpuadd2(blob):
    """Parse an NGPUADD2 archive into {path: (mode, raw_bytes)}."""
    if len(blob) < 24 or blob[:8] != b"NGPUADD2":
        raise ValueError("Invalid NGPUADD2 header")
    count, _reserved, total_len = struct.unpack_from("<IIQ", blob, 8)
    if total_len != len(blob):
        raise ValueError(f"NGPUADD2 length mismatch: header={total_len} actual={len(blob)}")
    at = 24
    entries = {}
    for _ in range(count):
        if at + 24 > len(blob):
            raise ValueError("Truncated NGPUADD2 entry header")
        plen, mode, size, packed = struct.unpack_from("<IIQQ", blob, at)
        at += 24
        if plen < 2 or plen > 160 or at + ((plen + 7) & ~7) > len(blob):
            raise ValueError("Invalid NGPUADD2 entry path length")
        raw_name = blob[at:at + plen]
        if not raw_name.endswith(b"\x00"):
            raise ValueError("NGPUADD2 entry path missing NUL terminator")
        name = raw_name[:-1].decode("utf-8")
        if name in entries:
            raise ValueError(f"Duplicate NGPUADD2 entry: {name}")
        at += (plen + 7) & ~7
        packed_pad = (packed + 7) & ~7
        if at + packed_pad > len(blob):
            raise ValueError(f"Truncated NGPUADD2 payload for {name}")
        body = zlib.decompress(blob[at:at + packed])
        if len(body) != size:
            raise ValueError(f"NGPUADD2 decompressed size mismatch for {name}")
        entries[name] = (mode, body)
        at += packed_pad
    if at != len(blob):
        raise ValueError("Trailing bytes in NGPUADD2 archive")
    return entries


def parse_trust_bundle(blob):
    """Parse a UniXNU version-2 trust bundle and return (modules, {(cdhash_bytes, hash_type)})."""
    if len(blob) < 8:
        raise ValueError("Trust bundle is truncated")
    (count,) = struct.unpack_from("<I", blob, 0)
    header_end = 4 + 4 * count
    if count < 1 or header_end > len(blob):
        raise ValueError(f"Invalid trust bundle module count: {count}")
    offsets = list(struct.unpack_from(f"<{count}I", blob, 4)) + [len(blob)]
    if offsets[0] != header_end:
        raise ValueError("Trust bundle first module offset mismatch")
    cdhash_entries = set()
    modules = []
    for idx in range(count):
        start, end = offsets[idx], offsets[idx + 1]
        if start >= end or end > len(blob):
            raise ValueError(f"Invalid trust bundle module bounds at index {idx}")
        mod = blob[start:end]
        if len(mod) < 24:
            raise ValueError(f"Truncated trust module {idx}")
        version, mod_uuid, entry_count = struct.unpack_from("<I16sI", mod, 0)
        if version != 2 or len(mod) != 24 + entry_count * 24:
            raise ValueError(f"Unsupported or malformed trust module {idx} (ver={version}, len={len(mod)})")
        mod_hashes = []
        for pos in range(24, len(mod), 24):
            digest = mod[pos:pos + 20]
            hash_type = mod[pos + 20]
            mod_hashes.append((digest, hash_type))
            cdhash_entries.add((digest, hash_type))
        modules.append((version, mod_uuid, mod_hashes))
    return modules, cdhash_entries


def _decode_lfn(entry):
    chars = entry[1:11] + entry[14:26] + entry[28:32]
    text = chars.decode("utf-16-le", errors="strict")
    return text.split("\x00", 1)[0]


def _decode_sfn(entry):
    base = entry[0:8].rstrip(b" ").decode("ascii", errors="strict")
    ext = entry[8:11].rstrip(b" ").decode("ascii", errors="strict")
    return f"{base}.{ext}" if ext else base


def parse_fat32_files(fat_blob, targets):
    """Read target paths from a FAT32 disk image without mounting."""
    if len(fat_blob) < 512 or fat_blob[510:512] != b"\x55\xaa":
        raise ValueError("Invalid FAT32 boot sector signature")
    bps, spc, rsvd, nfats = struct.unpack_from("<HBHB", fat_blob, 11)
    fatsz32, _ext, _fsver, root_clus = struct.unpack_from("<IHHI", fat_blob, 36)
    if bps != 512 or spc == 0 or nfats == 0 or fatsz32 == 0 or root_clus < 2:
        raise ValueError("Unsupported FAT32 geometry")
    fat_start = rsvd * bps
    data_start = (rsvd + nfats * fatsz32) * bps
    cluster_bytes = bps * spc
    if fat_start + fatsz32 * bps > len(fat_blob) or data_start >= len(fat_blob):
        raise ValueError("Truncated FAT32 image")

    def next_cluster(clus):
        off = fat_start + clus * 4
        if off + 4 > fat_start + fatsz32 * bps:
            raise ValueError(f"FAT32 cluster {clus} out of bounds")
        return struct.unpack_from("<I", fat_blob, off)[0] & 0x0FFFFFFF

    def read_chain(start_clus, max_size=None):
        chunks = []
        if start_clus != 0:
            seen = set()
            clus = start_clus
            while 2 <= clus < 0x0FFFFFF8:
                if clus in seen:
                    raise ValueError("FAT32 cluster chain loop detected")
                seen.add(clus)
                off = data_start + (clus - 2) * cluster_bytes
                if off + cluster_bytes > len(fat_blob):
                    raise ValueError("FAT32 data cluster exceeds image")
                chunks.append(fat_blob[off:off + cluster_bytes])
                clus = next_cluster(clus)
        raw = b"".join(chunks)
        if max_size is not None:
            if len(raw) < max_size:
                raise ValueError(f"Truncated FAT32 cluster chain: got {len(raw)} < {max_size}")
            return raw[:max_size]
        return raw

    def list_dir(start_clus):
        raw = read_chain(start_clus)
        items = {}
        lfn_parts = []
        for pos in range(0, len(raw), 32):
            entry = raw[pos:pos + 32]
            if len(entry) < 32 or entry[0] == 0x00:
                break
            if entry[0] == 0xE5:
                lfn_parts.clear()
                continue
            attr = entry[11]
            if (attr & 0x3F) == 0x0F:
                lfn_parts.append((entry[0] & 0x1F, _decode_lfn(entry)))
                continue
            if attr & 0x08:  # volume label
                lfn_parts.clear()
                continue
            name = "".join(part for _seq, part in sorted(lfn_parts)) if lfn_parts else _decode_sfn(entry)
            lfn_parts.clear()
            hi, lo = struct.unpack_from("<HH", entry, 20)[0], struct.unpack_from("<HH", entry, 26)[0]
            clus = (hi << 16) | lo
            size = struct.unpack_from("<I", entry, 28)[0]
            items[name.lower()] = (bool(attr & 0x10), clus, size)
        return items

    results = {}
    for target in targets:
        parts = [p for p in target.strip("/").split("/") if p]
        cur_clus = root_clus
        for idx, part in enumerate(parts):
            entries = list_dir(cur_clus)
            hit = entries.get(part.lower())
            if hit is None:
                raise ValueError(f"Missing FAT32 path {target} (at {part})")
            is_dir, clus, size = hit
            if idx < len(parts) - 1:
                if not is_dir:
                    raise ValueError(f"Expected FAT32 directory for {part} in {target}")
                cur_clus = clus
            else:
                if is_dir:
                    raise ValueError(f"Expected FAT32 file for {target}")
                results[target] = read_chain(clus, size)
    return results


def _find_tianocompress(tianocompress=None, unixnu_dir=None, out_root=None):
    candidates = []
    if tianocompress:
        candidates.append(Path(tianocompress))
    which = shutil.which("TianoCompress")
    if which:
        candidates.append(Path(which))
    search_roots = []
    if out_root:
        search_roots.append(Path(out_root) / "tree")
    if unixnu_dir:
        u = Path(unixnu_dir)
        search_roots.extend([u, u.parent / "uefi-sheng"])
    for base in search_roots:
        candidates += [
            base / "BaseTools/Source/C/bin/TianoCompress",
            base / "Common/Mu/BaseTools/Source/C/bin/TianoCompress",
            base / "refer/edk2/BaseTools/Source/C/bin/TianoCompress",
        ]
        candidates += sorted(base.glob("out/feeds/mu_basecore-*/BaseTools/Source/C/bin/TianoCompress"))
    for p in candidates:
        if p.is_file():
            return p.resolve()
    raise FileNotFoundError("TianoCompress not found to decode UNXNFAT1 ramdisk")


def decode_unxnfat1(blob, tianocompress=None, unixnu_dir=None, out_root=None, require_unxnfat1=True):
    """Decode a UNXNFAT1 compressed FAT image into raw FAT32 bytes."""
    if blob[:8] != UNXNFAT1_MAGIC:
        if require_unxnfat1:
            raise ValueError("Ramdisk missing UNXNFAT1 header")
        return blob
    header_fmt = struct.Struct("<8sQII")
    entry_fmt = struct.Struct("<II")
    _magic, size, chunk, count = header_fmt.unpack_from(blob, 0)
    if chunk != UNXNFAT1_CHUNK or not size or size % 512 or count != (size + chunk - 1) // chunk:
        raise ValueError("Invalid UNXNFAT1 header geometry")
    table_start = header_fmt.size
    table_end = table_start + count * entry_fmt.size
    if table_end > len(blob):
        raise ValueError("Truncated UNXNFAT1 chunk table")
    tool = _find_tianocompress(tianocompress, unixnu_dir, out_root=out_root)
    out = bytearray()
    with tempfile.TemporaryDirectory(prefix="verify-unxnfat1-") as tmp:
        work = Path(tmp)
        for idx in range(count):
            offset, length = entry_fmt.unpack_from(blob, table_start + idx * entry_fmt.size)
            if offset < table_end or length < 8 or offset + length > len(blob):
                raise ValueError(f"UNXNFAT1 chunk {idx} out of bounds")
            src = work / "chunk.z"
            dst = work / "chunk.raw"
            src.write_bytes(blob[offset:offset + length])
            subprocess.run([str(tool), "-d", "--uefi", "-q", "-o", str(dst), str(src)],
                           check=True, capture_output=True)
            chunk_data = dst.read_bytes()
            expected_len = min(chunk, size - idx * chunk)
            if len(chunk_data) != expected_len:
                raise ValueError(f"UNXNFAT1 decoded chunk {idx} length mismatch")
            out.extend(chunk_data)
    return bytes(out)


def embedded_container(blob):
    if (len(blob) < 4096 or blob[:8] != b"ANDROID!" or
            struct.unpack_from("<I", blob, 40)[0] != 4):
        raise ValueError("Expected Android v4")
    size, ramdisk, _, header = struct.unpack_from("<4I", blob, 8)
    if header != 1584 or ramdisk or not size or size > len(blob) - 4096:
        raise ValueError("Invalid embedded kernel geometry")
    stream = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        kernel = stream.decompress(blob[4096:4096 + size])
    except zlib.error as exc:
        raise ValueError("Invalid kernel gzip") from exc
    if not stream.eof:
        raise ValueError("Truncated kernel gzip")
    for pos in range(0, len(kernel) - 23, 4096):
        if kernel.startswith(UNXNFAT1_MAGIC, pos):
            length, chunk, count = struct.unpack_from("<QII", kernel, pos + 8)
            if (length and length % 512 == 0 and chunk == UNXNFAT1_CHUNK
                    and count == (length + chunk - 1) // chunk
                    and pos + 24 + 8 * count <= len(kernel)):
                return kernel[pos:]
    raise ValueError("Missing valid aligned UNXNFAT1")


def extract_boot_ramdisk(
    boot_image_path,
    tianocompress=None,
    unixnu_dir=None,
    out_root=None,
    require_v4=True,
    require_unxnfat1=True,
):
    """Extract and decode the payload FAT32 ramdisk from an Android boot image."""
    blob = Path(boot_image_path).read_bytes()
    if len(blob) < 4096 or blob[:8] != b"ANDROID!":
        raise ValueError("Boot image missing ANDROID! magic")
    version = struct.unpack_from("<I", blob, 0x28)[0]
    if version == 4:
        ksize, rsize, _os_ver, hsize = struct.unpack_from("<4I", blob, 8)
        if not rsize and ksize:
            return decode_unxnfat1(embedded_container(blob), tianocompress, unixnu_dir, out_root)
        if hsize != 1584:
            raise ValueError(f"Unexpected v4 header size: {hsize}")
        page = 4096
        r_start = page + ((ksize + page - 1) // page) * page
    elif version == 0 and not require_v4:
        ksize, _kaddr, rsize, _raddr, _ssize, _saddr, _tags, page, _ver, _os = struct.unpack_from("<10I", blob, 8)
        if page != 4096:
            raise ValueError(f"Unexpected v0 page size: {page}")
        r_start = page + ((ksize + page - 1) // page) * page
    else:
        raise ValueError(f"Unsupported Android boot header version: {version}")
    if r_start + rsize > len(blob) or rsize == 0:
        raise ValueError("Boot image ramdisk missing or truncated")
    ramdisk = blob[r_start:r_start + rsize]
    return decode_unxnfat1(
        ramdisk,
        tianocompress=tianocompress,
        unixnu_dir=unixnu_dir,
        out_root=out_root,
        require_unxnfat1=require_unxnfat1,
    )


def codesign_info(binary_path):
    """Strictly verify Apple code signature and return CDHash hex."""
    subprocess.run(["codesign", "--verify", "--strict", str(binary_path)], check=True)
    detail = subprocess.run(
        ["codesign", "--display", "--verbose=4", str(binary_path)],
        check=True, capture_output=True, text=True,
    ).stderr
    match = re.search(r"^CDHash=([0-9a-f]{40})$", detail, re.M)
    if not match:
        raise ValueError(f"Missing CDHash in codesign output:\n{detail}")
    return match.group(1)


def verify_staged_and_packaged(
    out_root,
    boot_image=None,
    payload_img=None,
    expected_input_sha256=PINNED_NATIVE_INPUT_SHA256,
    tianocompress=None,
    unixnu_dir=None,
    cdhash_provider=codesign_info,
    require_v4=True,
    require_unxnfat1=True,
    require_inputs=True,
):
    out_root = Path(out_root)
    report_path = out_root / "runtime/bluetooth-service.json"
    if not report_path.is_file():
        raise ValueError(f"Missing Bluetooth runtime report: {report_path}")
    report = json.loads(report_path.read_text("utf-8"))

    if boot_image is not None:
        fat_blob = extract_boot_ramdisk(
            boot_image,
            tianocompress=tianocompress,
            unixnu_dir=unixnu_dir,
            out_root=out_root,
            require_v4=require_v4,
            require_unxnfat1=require_unxnfat1,
        )
        if payload_img is not None:
            raw_payload = Path(payload_img).read_bytes()
            if fat_blob != raw_payload:
                raise ValueError("Decoded boot ramdisk differs from staged payload.img")
    elif payload_img is not None:
        fat_blob = Path(payload_img).read_bytes()
    else:
        raise ValueError("Either --boot-image or --payload-img is required")

    extracted = parse_fat32_files(
        fat_blob,
        ("EFI/UniXNU/Payloads/kernel.macho.gpuaddon", "EFI/UniXNU/Payloads/kernel.macho.trustcache"),
    )
    gpuaddon_blob = extracted["EFI/UniXNU/Payloads/kernel.macho.gpuaddon"]
    trustcache_blob = extracted["EFI/UniXNU/Payloads/kernel.macho.trustcache"]

    inputs_path = out_root / "runtime/inputs.json"
    if require_inputs and not inputs_path.is_file():
        raise ValueError(f"Missing runtime inputs manifest: {inputs_path}")
    if inputs_path.is_file():
        inputs = json.loads(inputs_path.read_text("utf-8")).get("inputs", {})
        for key, actual_blob, label in (
            ("gpu_addon", gpuaddon_blob, "kernel.macho.gpuaddon"),
            ("trust_cache", trustcache_blob, "kernel.macho.trustcache"),
        ):
            if require_inputs and key not in inputs:
                raise ValueError(f"Missing {key} in runtime/inputs.json")
            if key in inputs and hashlib.sha256(actual_blob).hexdigest() != inputs[key]["sha256"]:
                raise ValueError(f"Packaged {label} differs from runtime/inputs.json")

    addon_entries = parse_ngpuadd2(gpuaddon_blob)
    for required in ("sbin/bluetoothd", "sbin/QcaBluetooth.runtime"):
        if required not in addon_entries:
            raise ValueError(f"Missing {required} inside EFI/UniXNU/Payloads/kernel.macho.gpuaddon")

    daemon_mode, daemon_bytes = addon_entries["sbin/bluetoothd"]
    if (daemon_mode & 0o111) != 0o111:
        raise ValueError(f"Packaged sbin/bluetoothd lacks executable mode bits: {oct(daemon_mode)}")
    _marker_mode, marker_bytes = addon_entries["sbin/QcaBluetooth.runtime"]
    marker = json.loads(marker_bytes.decode("utf-8"))

    if report.get("native_input_sha256") != expected_input_sha256:
        raise ValueError(
            f"native_input_sha256 mismatch: {report.get('native_input_sha256')} != {expected_input_sha256}"
        )
    if marker.get("native_input_sha256") != expected_input_sha256:
        raise ValueError("QcaBluetooth.runtime native_input_sha256 mismatch")

    words = read_macho_words(daemon_bytes, LE_WAIT_FOR_LENGTH_CHECK_VA, 3)
    if words != EXPECTED_PATCHED_WORDS:
        raise ValueError(f"Unexpected words at {LE_WAIT_FOR_LENGTH_CHECK_VA:#x}: {[hex(w) for w in words]}")

    with tempfile.TemporaryDirectory(prefix="verify-bluetoothd-") as tmp:
        temp_daemon = Path(tmp) / "bluetoothd"
        temp_daemon.write_bytes(daemon_bytes)
        os.chmod(temp_daemon, daemon_mode & 0o777)
        cdhash = cdhash_provider(temp_daemon)

    sha = hashlib.sha256(daemon_bytes).hexdigest()
    bt_meta = report["files"]["bin/bluetoothd"]
    if cdhash != bt_meta["cdhash"]:
        raise ValueError(f"CDHash mismatch: {cdhash} vs {bt_meta['cdhash']}")
    if sha != bt_meta["sha256"] or sha != marker["files"]["bin/bluetoothd"]:
        raise ValueError("Packaged sbin/bluetoothd SHA-256 mismatch")

    modules, trust_entries = parse_trust_bundle(trustcache_blob)
    if (bytes.fromhex(cdhash), 2) not in trust_entries:
        raise ValueError(f"CDHash {cdhash} (hash_type=2) missing from parsed trust-cache modules")

    return {
        "native_input_sha256": expected_input_sha256,
        "sha256": sha,
        "cdhash": cdhash,
        "trust_modules": len(modules),
        "trust_entries": len(trust_entries),
        "addon_entries": len(addon_entries),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out-root", required=True, type=Path)
    p.add_argument("--boot-image", type=Path)
    p.add_argument("--payload-img", type=Path)
    p.add_argument("--unixnu-dir", type=Path)
    p.add_argument("--tianocompress", type=Path)
    p.add_argument("--expected-input-sha256", default=PINNED_NATIVE_INPUT_SHA256)
    a = p.parse_args()
    info = verify_staged_and_packaged(
        a.out_root,
        boot_image=a.boot_image,
        payload_img=a.payload_img,
        expected_input_sha256=a.expected_input_sha256,
        tianocompress=a.tianocompress,
        unixnu_dir=a.unixnu_dir,
    )
    print(
        f"Verified patched bluetoothd: native_input_sha256={info['native_input_sha256']} "
        f"sha256={info['sha256']} cdhash={info['cdhash']}"
    )
    print(
        f"Verified boot payload containers: {info['addon_entries']} NGPUADD2 entries, "
        f"{info['trust_modules']} trust-cache modules ({info['trust_entries']} hashes)"
    )


if __name__ == "__main__":
    main()
