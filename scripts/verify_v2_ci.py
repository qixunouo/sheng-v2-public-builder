"""Verify the exact FAT bytes compared against the embedded boot payload."""
import argparse
import os
import re
import struct
import tomllib
from pathlib import Path

import verify_bluetoothd_ci as bt

MENU = 'EFI/UniXNU/unixnu.toml'
ADT = 'EFI/UniXNU/Payloads/kernel.macho.adt'


def verify_adt(blob, secret):
    if not blob:
        raise ValueError('empty ADT')
    if not secret:
        return
    if not re.fullmatch(r'(?:0[xX])?[0-9a-fA-F]{1,16}', secret) or not int(secret, 16):
        raise ValueError('invalid identity configuration')
    chosen = []

    def node(offset, depth):
        if depth > 128 or offset + 8 > len(blob):
            raise ValueError('invalid ADT node')
        props, children = struct.unpack_from('<II', blob, offset)
        offset += 8
        values = {}
        for _ in range(props):
            if offset + 36 > len(blob):
                raise ValueError('truncated ADT property')
            key, size = struct.unpack_from('<32sI', blob, offset)
            key = key.split(b'\0')[0]
            offset += 36
            if key in values or size > len(blob) - offset:
                raise ValueError('invalid ADT property')
            values[key] = blob[offset:offset + size]
            offset += (size + 3) & ~3
        if depth == 1 and values.get(b'name', b'').rstrip(b'\0') == b'chosen':
            chosen.append(values)
        for _ in range(children):
            offset = node(offset, depth + 1)
        return offset

    if (node(0, 0) != len(blob) or len(chosen) != 1 or
            chosen[0].get(b'unique-chip-id') != struct.pack('<Q', int(secret, 16)) or
            chosen[0].get(b'chip-id') != struct.pack('<I', 0x6050)):
        raise ValueError('ADT /chosen identity mismatch')


def verify_menu(blob, camera=True, install=False, timeout=-1):
    cfg = tomllib.loads(blob.decode())
    ui, boot, entries = cfg['ui'], cfg['boot'], cfg['entry']
    if (ui['theme'] != 'oc-like' or ui['layout'] != 'landscape' or
            boot['timeout'] != timeout or boot['fallback_timeout'] != 10 or boot['default'] != 'xnu'):
        raise ValueError('invalid boot menu')
    ids = [entry['id'] for entry in entries]
    if not ids or ids[0] != 'xnu' or len(set(ids)) != len(ids):
        raise ValueError('invalid primary or duplicate entry')
    if ('install' in ids) != install or (not install and 'data-reset=' in str(entries)):
        raise ValueError('unexpected installation configuration')
    if entries[0]['type'] != 'xnu' or entries[0]['path'] != 'Payloads/kernel.macho':
        raise ValueError('invalid primary kernel')
    args = entries[0]['args'].split()
    if ({'als=2', 'dpu-ubwc=2'}.intersection(args) or
            not {'native-ufs-ah8=15', 'disp-standby=3'}.issubset(args)
            or ('cam=1' in args) != camera or len(entries[0]['args'].encode()) >= 1000):
        raise ValueError('invalid primary arguments')
    if camera and (ids[1:2] != ['xnu-safe'] or
                   entries[1]['args'].split() != [a for a in args if a != 'cam=1'] or
                   any(entries[1].get(k) != entries[0].get(k) for k in ('type', 'path', 'initrd'))):
        raise ValueError('invalid camera fallback')


def main():
    p = argparse.ArgumentParser()
    for key in ('out-root', 'boot-image', 'payload-img', 'unixnu-dir'):
        p.add_argument('--' + key, type=Path, required=True)
    p.add_argument('--expect-camera', choices=['true', 'false'], default='true')
    p.add_argument('--expect-install-entry', choices=['true', 'false'], default='false')
    p.add_argument('--expected-timeout', type=int, default=-1)
    a = p.parse_args()
    bt.verify_staged_and_packaged(a.out_root, a.boot_image, a.payload_img, unixnu_dir=a.unixnu_dir)
    files = bt.parse_fat32_files(a.payload_img.read_bytes(), (MENU, ADT))
    verify_menu(files[MENU], a.expect_camera == 'true', a.expect_install_entry == 'true', a.expected_timeout)
    verify_adt(files[ADT], os.getenv('UNIXNU_UNIQUE_CHIP_ID'))
    print('Verified bluetoothd, trust cache, menu and ADT')


if __name__ == '__main__':
    main()
