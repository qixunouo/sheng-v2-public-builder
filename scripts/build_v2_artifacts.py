"""Exchange v2 roots and installation inputs with private Stage 1 bundles."""
import argparse
import json
import os
import re
import subprocess
import tomllib

from pathlib import Path
from build_artifacts import ( OUT, POLICY_FILES, PROFILE, ROOT, STAGE1, STAGE2,
                             checked, checksums, copy, digest, index, layout)
from verify_bluetoothd_ci import embedded_container

CORE = ROOT / 'UniXNU'
DEVICE = ROOT / 'device'
WINDOWS = ('OS', 'SystemOS', 'App')


def inputs(target, reuse, root):
    yield 'data.dbr', target / 'runtime/data.dbr'
    policies = DEVICE / 'scripts/policies' / PROFILE if reuse else target / 'policies'
    for name in WINDOWS:
        for file in POLICY_FILES:
            yield f'policies/{name}/{file}', policies / name / file
        if root:
            # Local verified-root-* directories require full manifests and a verifier.
            directory = target / 'imported-tables' / name if reuse else target / 'tree/build' / f'verified-root-{name}'
            yield f'vroot/{name}/hashes.bin', directory / 'hashes.bin'


def validate(bundle, run, geo, partition, items, restore):
    hashes = index(bundle)
    meta = json.loads(checked(bundle, hashes, 'build.json').read_bytes())
    if (not re.fullmatch('[0-9]+', run) or meta['run_id'] != run or
            meta['profile'] != PROFILE or meta['geometry'] != geo or
            meta.get('target_partition', 'userdata') != partition or
            meta.get('stage') not in (STAGE1, STAGE2) or meta['build_root_storage'] is not True or
            not re.fullmatch('[a-f0-9]{64}', meta['root_sha256'])):
        raise ValueError('Stage 1 run, partition, profile or geometry mismatch')
    sources = [(checked(bundle, hashes, name), path, name) for name, path in items]
    for src, dest, name in sources:
        if restore:
            copy(src, dest)
        elif digest(dest) != hashes[name]:
            raise ValueError(f'Stage 1 input changed during build: {name}')
    return meta


def check_policy_sources(target, items):
    tree = target / 'tree'
    for name in WINDOWS:
        if (tree / 'build' / f'verified-root-{name}').exists():
            raise ValueError('local policy overrides imported policy')
    active = tree / 'build/verified-root-26C5035r'
    if not active.is_dir():
        active = tree / 'scripts/policies' / PROFILE
    for name, path in items:
        if name.startswith('policies/') and digest(active / name[9:]) != digest(path):
            raise ValueError(f'active policy mismatch {name}')


def main():
    env = os.environ
    parser = argparse.ArgumentParser()
    parser.add_argument('operation', choices=['restore', 'userdata', 'export'])
    parser.add_argument('--page-size', choices=['16k', '4k'], default=env.get('PAGE_SIZE', '16k'))
    parser.add_argument('--target-partition', choices=['userdata', 'unixnu'], default=env.get('TARGET_PARTITION', 'userdata'))
    a = parser.parse_args()
    if a.page_size not in ('4k', '16k') or a.target_partition not in ('userdata', 'unixnu'):
        parser.error('invalid environment selection')
    config = 'sheng_macos_4k' if a.page_size == '4k' else 'sheng_macos'
    target = CORE / 'out/sheng' / PROFILE / config
    board = tomllib.loads((DEVICE / 'board.toml').read_text())
    if board['package']['defconfig'][PROFILE] != config + '_defconfig':
        raise ValueError('page size and selected board configuration disagree')
    header = (DEVICE / 'drivers/ShengUfs/RootLayout.h').read_text()
    if re.findall(r'static const char wanted\[\] = "([^"]+)";', header) != [a.target_partition]:
        raise ValueError('ShengUfs partition mismatch')
    geo = layout(board)
    payload = board['os_overrides'][PROFILE]['payload']
    root = env['BUILD_ROOT_STORAGE'] == 'true'
    reuse = env['REUSE_POLICIES'] == 'true'
    install = 'payload.install' not in board['os_overrides'][PROFILE]['remove']
    if a.target_partition == 'userdata' and (root or not reuse or install):
        raise ValueError('userdata permits boot-only reuse')
    if not root and (not reuse or a.operation == 'userdata'):
        raise ValueError('boot-only requires reuse and forbids root generation')
    items = list(inputs(target, reuse, root))
    run = env['STAGE1_RUN_ID'] if reuse else ''
    if reuse:
        original = validate(Path(env.get('IMPORT_DIR') or ROOT / 'imported'), run, geo, a.target_partition, items, a.operation == 'restore')
        if a.operation == 'restore':
            return
        check_policy_sources(target, items)
        report = json.loads((target / 'payload/payload.json').read_bytes())
        if report['data_ramdisk_sha256'] != digest(target / 'runtime/data.dbr'):
            raise ValueError('payload used a different Data seed')
    elif a.operation == 'restore':
        raise ValueError('restore requires policy reuse')
    if a.operation == 'userdata':
        cmd = ['./unixnu', 'build', 'userdata', '-D', str(DEVICE), '--os', 'macos-27']
        for name, path in items:
            if name.startswith('vroot/'):
                cmd.extend(['--object', f"{name.split('/')[1]}.vroot={path}"])
        subprocess.run(cmd, cwd=CORE, check=True)
        return

    boot = target / 'boot/boot-16gb.img'
    embedded_container(boot.read_bytes())
    OUT.mkdir()
    for name in ('boot-v4.img', 'boot-16gb.img'):
        copy(boot, OUT / name)
    if (boot.parent / 'boot.img').exists():
        copy(boot.parent / 'boot.img', OUT / 'boot.img')
    if root:
        image = target / 'userdata/userdata-root.img'
        if image.stat().st_size + (geo['data_gib'] + 1) * 2**30 > geo['userdata_bytes']:
            raise ValueError('root overlaps Data or log reserve')
        root_sha = digest(image)
        if reuse and root_sha != original['root_sha256']:
            raise ValueError('rebuilt root differs from Stage 1')
        subprocess.run(['zstd', '-T0', '-3', '--sparse', str(image),
                        '-o', str(OUT / 'userdata-root.img.zst')], check=True)
        small = ROOT / 'policy-artifact'
        small.mkdir()
        for name, path in items:
            copy(path, small / name)
    else:
        root_sha = original['root_sha256']
    meta = dict(pipeline='v2', profile=PROFILE, stage=STAGE2 if reuse else STAGE1,
                run_id=env['GITHUB_RUN_ID'], run_attempt=env['GITHUB_RUN_ATTEMPT'],
                page_size=a.page_size, target_partition=a.target_partition,
                owned_memory_hex=payload['adt']['owned_memory_size'],
                camera_enabled='cam=1' in payload['kernel_args'],
                fingerprint_enabled=payload['runtime']['fingerprint'],
                menu_theme=payload['boot_menu_theme'], menu_timeout=payload['timeout'],
                v2_pins=json.loads((ROOT / 'manifest/v2-pins.json').read_text()),
                stage1_run_id=run, root_sha256=root_sha, geometry=geo,
                install_entry=install, build_root_storage=root)
    (OUT / 'build.json').write_text(json.dumps(meta, indent=2) + '\n')
    checksums(OUT)
    if root:
        copy(OUT / 'build.json', small / 'build.json')
        checksums(small)


if __name__ == '__main__':
    main()
