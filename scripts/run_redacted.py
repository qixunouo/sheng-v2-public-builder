"""Stream line-oriented child output. CI suppresses even scrubbed console output."""
import argparse
import os
import re
import subprocess
import sys
from pathlib import Path


def variants():
    values = {os.getenv(k, '') for k in (
        'PRIVATE_VAULT_TOKEN', 'PRIVATE_VAULT_REPO', 'PRIVATE_STAGE1_RUN_ID',
        'PRIVATE_POLICIES_TAG', 'UNIXNU_LAB_PASSWORD', 'STAGE1_RUN_ID', 'TAG')}
    chip = os.getenv('UNIXNU_UNIQUE_CHIP_ID', '')
    if chip:
        if not re.fullmatch(r'(?:0[xX])?[a-fA-F0-9]{1,16}', chip):
            raise ValueError('invalid identity')
        n = int(chip, 16)
        le = n.to_bytes(8, 'little')
        for form in (chip, chip.lower().removeprefix('0x'), f'{n:x}', f'{n:016x}',
                     le.hex(), le.hex(' '), le.hex(' ', 4), le.hex(' ', 2)):
            for value in (form, form.lower(), form.upper()):
                values.update((value, '0x'+value, '0X'+value, '<'+value+'>',
                               '0x<'+value+'>', '0X<'+value+'>'))
    values.discard('')
    return sorted(values, key=len, reverse=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--mask', action='store_true')
    parser.add_argument('--quiet', action='store_true')
    parser.add_argument('--log', type=Path)
    parser.add_argument('cmd', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    values = variants()
    if args.mask:
        for v in values:
            print('::add-mask::'+v.replace('%','%25').replace('\r','%0D').replace('\n','%0A'))
        return 0
    if any('\n' in v or '\r' in v for v in values):
        raise ValueError('single-line secrets required')
    pattern = re.compile(b'|'.join(re.escape(v.encode()) for v in values) or b'(?!)')
    args.log.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    cmd = args.cmd[1:] if args.cmd[:1] == ['--'] else args.cmd
    with args.log.open('xb', buffering=0) as log, subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
        for line in child.stdout:
            clean = pattern.sub(b'[REDACTED]', line)
            log.write(clean)
            if not args.quiet:
                sys.stdout.buffer.write(clean)
                sys.stdout.buffer.flush()
        return child.wait()


if __name__ == '__main__':
    sys.exit(main())
