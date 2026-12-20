import gzip
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import apply_v2_16g_patches as v2
import build_v2_artifacts as artifacts
import verify_bluetoothd_ci as bt
import verify_v2_ci as verify

BOARD = '''
["userdata"]
first_lba = 1
last_lba = 2
lba_bytes = 4096
[os_overrides."macos-27.3-26C5035r"."payload"]
"kernel_args" = ["a", "als=2", "a", "dpu-ubwc=2"]
timeout = 1
[os_overrides."macos-27.3-26C5035r"."payload"."adt"]
owned_memory_size = "0x180000000"
[os_overrides."macos-27.3-26C5035r"."payload"."runtime"]
data_gib = 210
fingerprint = false
[os_overrides."macos-27.3-26C5035r"]
"remove" = [
  "payload.runtime.appsync",
]
'''
GEO = v2.geometry(1024 << 30, first_lba=2048, data_gib=950, owned_memory_hex='0x280000000')


def menu():
    scope = dict(theme='oc-like', data=True, spec=dict(timeout=-1, title='macOS 27.3'),
                 line='native-ufs-ah8=15 cam=1 disp-standby=3')
    source = v2.payload_patch(v2.MENU)
    exec(textwrap.dedent(source), scope)
    return scope['config'].encode()


def node(name, values, children=()):
    props = {'name': name.encode() + b'\0', **values}
    result = struct.pack('<II', len(props), len(children))
    for key, data in props.items():
        result += struct.pack('<32sI', key.encode(), len(data)) + data + bytes(-len(data) % 4)
    return result + b''.join(children)


def adt(name='chosen'):
    child = node(name, {'unique-chip-id': struct.pack('<Q', 0xabcd), 'chip-id': struct.pack('<I', 0x6050)})
    return node('device-tree', {}, [child])


class V2(unittest.TestCase):
    def test_flags_patch(self):
        anchor = 'CONFIG_XNU_ARM64_16K_PAGES=y\n'
        expected = (
            '-Os -ffile-prefix-map=/tree=/t -ffile-prefix-map=/workspace=/w '
            '-Wno-reserved-identifier -Wno-pre-c11-compat '
            '-Wno-missing-designated-field-initializers -Wno-suggest-override '
            '-Wno-unnecessary-virtual-specifier -Wno-suggest-destructor-override '
            '-Wno-ms-bitfield-padding'
        )
        self.assertEqual(v2.flags_patch(anchor, Path('/tree'), Path('/workspace')),
                         anchor + f'CONFIG_XNU_EXTRA_CFLAGS="{expected}"\n')

    def test_pins(self):
        pins = json.loads((ROOT / 'manifest/v2-pins.json').read_text())
        self.assertEqual(set(pins), {'UniXNU', 'UniXNU-sheng', 'NativeMetal', 'uefi-sheng', 'Ath12kWifi'})
        for name, pin in pins.items():
            self.assertEqual(pin['url'], f'https://github.com/UniXNU/{name}.git')
            self.assertRegex(pin['sha'], '^[a-f0-9]{40}$')
            self.assertEqual(pin['ref'], pin['sha'])
            self.assertTrue(pin['rationale'])
        self.assertEqual(pins['NativeMetal']['sha'], 'cb6ca421255af4d34d3e05e18195835dc6f2e3f8')
        self.assertEqual(pins['Ath12kWifi']['sha'], 'a1f973758545c7d0adbe77067f2f0686d258fcef')

    def test_board(self):
        out = v2.board_patch(BOARD, GEO)
        self.assertEqual(v2.board_patch(out, GEO), out)
        board = tomllib.loads(out)
        for key in ('first_lba', 'last_lba'):
            self.assertEqual(board['userdata'][key], GEO[key])
        override = board['os_overrides'][v2.PROFILE]
        self.assertEqual(override['remove'], ['payload.runtime.appsync', 'payload.install'])
        p = override['payload']
        self.assertEqual(p['runtime'], dict(data_gib=950, fingerprint=True))
        self.assertEqual(p['adt']['owned_memory_size'], '0x280000000')
        self.assertEqual(p['kernel_args'], ['a', 'native-ufs-ah8=15', 'disp-standby=3', 'cam=1', 'fingerprint=1'])
        self.assertEqual((p['timeout'], p['boot_menu_theme'], p['title']), (-1, 'oc-like', 'macOS 27.3'))
        changed = v2.board_patch(out, GEO, False, False, True, 60)
        override = tomllib.loads(changed)['os_overrides'][v2.PROFILE]
        self.assertNotIn('payload.install', override['remove'])
        self.assertFalse(override['payload']['runtime']['fingerprint'])
        self.assertEqual(override['payload']['kernel_args'], p['kernel_args'][:3])

    def test_guards(self):
        for board in (BOARD.replace('4096', '512'), BOARD.replace('"a"', '"' + 'é' * 500 + '"')):
            with self.assertRaises(ValueError):
                v2.board_patch(board, GEO)
        for owned in ('0x17fffffff', '0x280000001', '0x382000000'):
            with self.assertRaises(ValueError):
                v2.board_patch(BOARD, dict(GEO, owned_memory_hex=owned))
        for timeout in (0, -2, 61):
            with self.assertRaises(ValueError):
                v2.board_patch(BOARD, GEO, timeout=timeout)

    def test_menu(self):
        out = v2.payload_patch(v2.MENU)
        self.assertEqual(v2.payload_patch(out), out)
        cfg = tomllib.loads(menu().decode())
        self.assertEqual(cfg['ui'], dict(theme='oc-like', layout='landscape', logo=True,
                                        title='Xiaomi Pad 6S Pro · UniXNU'))
        self.assertEqual(cfg['entry'][1]['title'], 'macOS 27.3 (Safe / No Cam)')
        verify.verify_menu(menu())
        for bad in (menu().replace(b'cam=1', b'als=2 cam=1'), menu() + b'confirm_args=["data-reset=1"]',
                    menu().replace(b'xnu-safe', b'install'), menu().replace(b'10', b'12')):
            with self.assertRaises(ValueError):
                verify.verify_menu(bad)

    def test_partition(self):
        old = 'static const char wanted[] = "userdata";'
        self.assertEqual(v2.partition_patch(old, 'userdata'), old)
        new = v2.partition_patch(old, 'unixnu')
        self.assertEqual(new, old.replace('userdata', 'unixnu'))
        self.assertEqual(v2.partition_patch(new, 'unixnu'), new)
        with self.assertRaises(ValueError):
            v2.partition_patch(old, '../bad')

    def test_bluetooth(self):
        source = """THIRD_PARTY_LE_EVENT_MASK = 0x10095d54b
THIRD_PARTY_LE_EVENT_MASK_VALUE = 0x0086fa7f
class NativeImage:
    def vendor_routing(self):
        self.put(THIRD_PARTY_LE_EVENT_MASK, [THIRD_PARTY_LE_EVENT_MASK_VALUE, 0], [0x1f, 0])
        return self
"""
        out = v2.qcabt_native_macos27_dle_patch(source)
        self.assertIn('0x10023a6cc', out)
        self.assertEqual(v2.qcabt_native_macos27_dle_patch(out), out)

    def test_adt(self):
        verify.verify_adt(adt(), 'abcd')
        for blob, secret in [(adt(), 'abcd00'), (adt('other'), 'abcd'), (b'', None),
                             (adt().replace(b'\x50\x60', b'\x51\x60'), 'abcd')]:
            with self.assertRaises(ValueError):
                verify.verify_adt(blob, secret)

    def test_embedded_fat(self):
        # Move the menu directory record from Payloads to its parent in the v1 fixture.
        fat = bytearray(_build_fat32_payload(
            {'kernel.macho.adt': adt(), 'unixnu.toml': menu()}))
        start = fat.index(b'FILE1   BIN') - 32
        dest = fat.index(b'PAYLOADS   ') + 32
        fat[dest:dest + 64] = fat[start:start + 64]
        fat[start:start + 64] = bytes(64)
        compressed = zlib.compress(fat)
        header = struct.pack('<8sQIIII', b'UNXNFAT1', len(fat), 1 << 20, 1, 32, len(compressed))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'boot.img'
            def write(prefix, container):
                stream = gzip.compress(prefix + container + compressed) + b'DTB'
                path.write_bytes(build_v4(stream, b''))

            def decompress(cmd, **kwargs):
                Path(cmd[-2]).write_bytes(zlib.decompress(Path(cmd[-1]).read_bytes()))

            prefix = b'BootShimFD'.ljust(8192, b'\0')
            write(prefix, header)
            with patch.object(bt.subprocess, 'run', decompress):
                decoded = bt.extract_boot_ramdisk(path, tianocompress=path)
            files = bt.parse_fat32_files(decoded, (verify.MENU, verify.ADT))
            verify.verify_menu(files[verify.MENU])
            verify.verify_adt(files[verify.ADT], '0xabcd')
            for pad, hdr in [(prefix + b'x', header), (prefix, header[:16] + bytes(8) + header[24:])]:
                write(pad, hdr)
                with self.assertRaises(ValueError):
                    bt.extract_boot_ramdisk(path)

    def test_policy_continuity(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            bundle = base / 'bundle'
            bundle.mkdir()
            meta = dict(stage=artifacts.STAGE1, run_id='123', profile=v2.PROFILE, geometry=GEO,
                        build_root_storage=True, root_sha256='a' * 64)
            (bundle / 'build.json').write_text(json.dumps(meta))
            items = [(name, base / 'restore' / name) for name, _ in artifacts.inputs(base, True, False)]
            self.assertEqual(len(items), 10)
            for name, _ in items:
                (bundle / name).parent.mkdir(parents=True, exist_ok=True)
                (bundle / name).write_bytes(b'policy')
            artifacts.checksums(bundle)
            args = (bundle, '123', GEO, 'userdata', items)
            artifacts.validate(*args, True)
            artifacts.validate(*args, False)
            items[0][1].write_bytes(b'changed')
            with self.assertRaises(ValueError):
                artifacts.validate(*args, False)
            (bundle / 'data.dbr').write_bytes(b'broken')
            with self.assertRaises(ValueError):
                artifacts.validate(*args, True)

    def test_boot_only_restore_and_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            device, core, bundle, out = [base / d for d in ('device', 'core', 'import', 'out')]
            header = device / 'drivers/ShengUfs/RootLayout.h'
            header.parent.mkdir(parents=True)
            header.write_text('static const char wanted[] = "userdata";')
            board = v2.board_patch(BOARD, GEO) + (
                '\n[package.defconfig]\n"macos-27.3-26C5035r" = "sheng_macos_defconfig"\n')
            (device / 'board.toml').write_text(board)
            target = core / 'out/sheng' / v2.PROFILE / 'sheng_macos'
            env = dict(IMPORT_DIR=str(bundle), BUILD_ROOT_STORAGE='false', REUSE_POLICIES='true', STAGE1_RUN_ID='123',
                       GITHUB_RUN_ID='456', GITHUB_RUN_ATTEMPT='1', PAGE_SIZE='16k', TARGET_PARTITION='userdata')
            with patch.multiple(artifacts, DEVICE=device, CORE=core, OUT=out), patch.dict(os.environ, env):
                for name, _ in artifacts.inputs(target, True, False):
                    (bundle / name).parent.mkdir(parents=True, exist_ok=True)
                    (bundle / name).write_bytes(name.encode())
                meta = dict(stage=artifacts.STAGE1, run_id='123', profile=v2.PROFILE,
                            geometry=artifacts.layout(tomllib.loads(board)), build_root_storage=True,
                            root_sha256='b' * 64)
                (bundle / 'build.json').write_text(json.dumps(meta))
                artifacts.checksums(bundle)
                with patch.object(sys, 'argv', ['build', 'restore']):
                    artifacts.main()
                shutil.copytree(device / 'scripts', target / 'tree/scripts')
                (target / 'payload').mkdir()
                report = dict(data_ramdisk_sha256=artifacts.digest(bundle / 'data.dbr'))
                (target / 'payload/payload.json').write_text(json.dumps(report))
                (target / 'boot').mkdir()
                container = struct.pack('<8sQIIII', b'UNXNFAT1', 512, 1 << 20, 1, 32, 8) + bytes(8)
                boot = build_v4(gzip.compress(bytes(4096) + container), b'')
                (target / 'boot/boot-16gb.img').write_bytes(boot)
                with patch.object(sys, 'argv', ['build', 'export']):
                    artifacts.main()
                self.assertEqual(set(artifacts.index(out)), {'boot-v4.img', 'boot-16gb.img', 'build.json'})
                self.assertEqual((out / 'boot-v4.img').read_bytes(), boot)
                self.assertEqual(json.loads((out / 'build.json').read_bytes())['root_sha256'], 'b' * 64)

def _build_fat32_payload(files_by_name):
    import struct
    bps = 512
    rsvd = 32
    nfats = 2
    fatsz = 4
    total_sectors = 512
    img = bytearray(total_sectors * bps)
    struct.pack_into("<3s8sHBHBHHBHHHII", img, 0,
                     b"\xeb\x58\x90", b"MSDOS5.0", bps, 1, rsvd, nfats, 0, 0, 0xF8, 0, 32, 64, 0, total_sectors)
    struct.pack_into("<IHHIHH", img, 36, fatsz, 0, 0, 2, 1, 6)
    img[71:82] = b"NO NAME    "
    img[82:90] = b"FAT32   "
    img[510:512] = b"\x55\xaa"

    fat_off = rsvd * bps
    data_off = (rsvd + nfats * fatsz) * bps
    fat = [0] * (fatsz * bps // 4)
    fat[0] = 0x0FFFFFF8
    fat[1] = 0x0FFFFFFF
    next_free = 2

    def alloc_chain(blob):
        nonlocal next_free
        nclus = max(1, (len(blob) + bps - 1) // bps)
        start = next_free
        for i in range(nclus):
            clus = start + i
            fat[clus] = (clus + 1) if i + 1 < nclus else 0x0FFFFFFF
            chunk = blob[i * bps:(i + 1) * bps]
            off = data_off + (clus - 2) * bps
            img[off:off + len(chunk)] = chunk
        next_free += nclus
        return start

    def dir_entries(items):
        import struct as st
        raw = bytearray()
        for long_name, sfn_bytes, attr, clus, size in items:
            padded = long_name.encode("utf-16-le") + b"\x00\x00"
            while len(padded) % 26:
                padded += b"\xff\xff"
            chunks = [padded[i:i + 26] for i in range(0, len(padded), 26)]
            csum = 0
            for b in sfn_bytes:
                csum = (((csum & 1) << 7) + (csum >> 1) + b) & 0xFF
            for seq in range(len(chunks), 0, -1):
                part = chunks[seq - 1]
                ord_byte = seq | (0x40 if seq == len(chunks) else 0)
                lfn = st.pack("<B10sBBB12sH4s", ord_byte, part[0:10], 0x0F, 0, csum, part[10:22], 0, part[22:26])
                raw += lfn
            sfn = st.pack("<11sBBBHHHHHHHI", sfn_bytes, attr, 0, 0, 0, 0, clus >> 16, 0, 0, 0, clus & 0xFFFF, size)
            raw += sfn
        return bytes(raw)

    root_clus = next_free
    next_free += 1
    efi_clus = next_free
    next_free += 1
    unixnu_clus = next_free
    next_free += 1
    payloads_clus = next_free
    next_free += 1

    payload_items = []
    for idx, (fname, blob) in enumerate(files_by_name.items()):
        fclus = alloc_chain(blob)
        sfn = f"FILE{idx:<4d}BIN".encode("ascii")[:11]
        payload_items.append((fname, sfn, 0x20, fclus, len(blob)))

    for clus, items in (
        (payloads_clus, payload_items),
        (unixnu_clus, [("Payloads", b"PAYLOADS   ", 0x10, payloads_clus, 0)]),
        (efi_clus, [("UniXNU", b"UNIXNU     ", 0x10, unixnu_clus, 0)]),
        (root_clus, [("EFI", b"EFI        ", 0x10, efi_clus, 0)]),
    ):
        blob = dir_entries(items)
        assert len(blob) <= bps
        fat[clus] = 0x0FFFFFFF
        off = data_off + (clus - 2) * bps
        img[off:off + len(blob)] = blob

    for fidx in range(nfats):
        base = fat_off + fidx * fatsz * bps
        for cidx, val in enumerate(fat):
            struct.pack_into("<I", img, base + cidx * 4, val)
    return bytes(img)

V4_PAGE = 4096
V4_HEADER_SIZE = 1584
MAX_BOOT_BYTES = 201326592  # 192 MiB boot_a / boot_b partition size


def align_page(size, page=V4_PAGE):
    return ((size + page - 1) // page) * page

def build_v4(kernel_gz, ramdisk, os_version=0):
    header = bytearray(V4_HEADER_SIZE)
    header[0:8] = b"ANDROID!"
    struct.pack_into("<4I", header, 8, len(kernel_gz), len(ramdisk), os_version, V4_HEADER_SIZE)
    struct.pack_into("<I", header, 0x28, 4)
    struct.pack_into("<I", header, V4_HEADER_SIZE - 4, 0)
    parts = [
        bytes(header) + b"\0" * (V4_PAGE - V4_HEADER_SIZE),
        kernel_gz + b"\0" * (align_page(len(kernel_gz)) - len(kernel_gz)),
        ramdisk + b"\0" * (align_page(len(ramdisk)) - len(ramdisk)),
    ]
    return b"".join(parts)


