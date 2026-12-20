"""Edit the pinned sheng sources, validating every edit before writing."""
import argparse
import json
import re
import tomllib
from pathlib import Path

from qcabt_dle_patch import PROFILE, qcabt_native_macos27_dle_patch
from geometry_16g_1t import geometry, number
from workspace_paths import atomic_write, writable


def replace_once(text, old, new):
    if old == new and text.count(old) == 1:
        return text
    if text.count(new) == 1 and old not in text:
        return text
    if text.count(old) != 1 or new in text:
        raise ValueError(f"unexpected anchor {old!r}")
    return text.replace(old, new)


def update_table(text, path, edits, optional=()):
    header = r'\.'.join(f'"?{re.escape(key)}"?' for key in path)
    matches = list(re.finditer(rf'(?m)^\[{header}\][ \t]*(?:#.*)?\n', text))
    if len(matches) != 1:
        raise ValueError(f"ambiguous or missing table {path}")
    start = matches[0].end()
    end = text.find('\n[', start)
    end = len(text) if end < 0 else end + 1
    body = text[start:end]
    for key, value in edits.items():
        pattern = rf'(?m)^([ \t]*"?{re.escape(key)}"?[ \t]*=[ \t]*)(\[[^\]]*\]|[^#\n]+)(?=[ \t]*(?:#.*)?$)'
        encoded = json.dumps(value, ensure_ascii=False)
        body, count = re.subn(pattern, lambda m: m[1] + encoded, body)
        if not count and key in optional:
            body = f'{key} = {encoded}\n' + body
        elif count != 1:
            raise ValueError(f"unexpected field {path}.{key}")
    return text[:start] + body + text[end:]


def board_patch(text, geo, camera=True, fingerprint=True, install=False, timeout=-1):
    board = tomllib.loads(text)
    owned = number(geo['owned_memory_hex'])
    if not 0x180000000 <= owned <= 0x380000000 or owned % (2 << 20):
        raise ValueError("invalid owned memory")
    if timeout != -1 and not 1 <= timeout <= 60:
        raise ValueError("invalid timeout")
    if board['userdata']['lba_bytes'] != 4096:
        raise ValueError("expected 4096-byte LBAs")
    base = ('os_overrides', PROFILE)
    payload = base + ('payload',)
    override = board['os_overrides'][PROFILE]
    remove = [v for v in override['remove'] if v != 'payload.install']
    if not install:
        remove.append('payload.install')
    required = ['native-ufs-ah8=15', 'disp-standby=3']
    banned = {'als=2', 'dpu-ubwc=2'}
    for enabled, token in [(camera, 'cam=1'), (fingerprint, 'fingerprint=1')]:
        if enabled:
            required.append(token)
        else:
            banned.add(token)
    args = override['payload']['kernel_args'] + required
    args = list(dict.fromkeys(a for a in args if a not in banned))
    if len(' '.join(args).encode()) >= 1000:
        raise ValueError("kernel_args must be under 1000 bytes")
    changes = [
        (('userdata',), dict(first_lba=geo['first_lba'], last_lba=geo['last_lba']), ()),
        (base, dict(remove=remove), ()),
        (payload, dict(kernel_args=args, timeout=timeout, boot_menu_theme='oc-like',
                       title='macOS 27.3'), ('boot_menu_theme', 'title')),
        (payload + ('runtime',), dict(data_gib=geo['data_gib'], fingerprint=fingerprint), ('fingerprint',)),
        (payload + ('adt',), dict(owned_memory_size=hex(owned)), ()),
    ]
    for path, edits, optional in changes:
        text = update_table(text, path, edits, optional)
        node = board
        for key in path:
            node = node[key]
        node.update(edits)
    if tomllib.loads(text) != board:
        raise ValueError("unexpected TOML changes")
    return text


MENU = r"""    ui_block = f'[ui]\ntheme = "{theme}"\n' if theme != 'default' else ''
    initrd = 'initrd = "Payloads/scratch-data.img"\n' if data else ''
    loader = '' if spec.get('loader', 'firmware') == 'firmware' else '[[driver]]\npath = "Payloads/DarwinBoot.efi"\n'
    config = (f'version = 1\n[boot]\ntimeout = {spec.get("timeout", 3)}\ndefault = "xnu"\n{ui_block}[kits]\nautoload = false\n{loader}'
              f'[[entry]]\nid = "xnu"\ntitle = "{spec.get("title", "UniXNU")}"\ntype = "xnu"\npath = "Payloads/kernel.macho"\n{initrd}'
              f'args = "{line}"\n')
"""


def payload_patch(text):
    new = MENU.replace('    initrd =', r'''    fallback = ''
    if theme == 'oc-like':
        ui_block += 'layout = "landscape"\nlogo = true\ntitle = "Xiaomi Pad 6S Pro · UniXNU"\n'
        fallback = 'fallback_timeout = 10\n'
    initrd =''').replace(r'\ndefault =', r'\n{fallback}default =')
    new += r'''    if theme == 'oc-like' and 'cam=1' in line.split():
        safe = ' '.join(arg for arg in line.split() if arg != 'cam=1')
        config += ('[[entry]]\nid = "xnu-safe"\ntitle = "macOS 27.3 (Safe / No Cam)"\n'
                   f'type = "xnu"\npath = "Payloads/kernel.macho"\n{initrd}args = "{safe}"\n')
'''
    return replace_once(text, MENU, new)


def partition_patch(text, target, template='static const char wanted[] = "{name}";'):
    if not re.fullmatch('[a-z0-9_-]{1,20}', target):
        raise ValueError("invalid partition")
    return replace_once(text, template.format(name='userdata', length=8),
                        template.format(name=target, length=len(target)))


def flags_patch(text, tree, workspace):
    if re.search('^CONFIG_XNU_EXTRA_CFLAGS=', text, re.M):
        return text
    anchor = 'CONFIG_XNU_ARM64_16K_PAGES=y\n'
    if text.count(anchor) != 1:
        raise ValueError('missing 16K config')
    flags = (
        f'-Os -ffile-prefix-map={tree.resolve()}=/t -ffile-prefix-map={workspace.resolve()}=/w '
        '-Wno-reserved-identifier -Wno-pre-c11-compat '
        '-Wno-missing-designated-field-initializers -Wno-suggest-override '
        '-Wno-unnecessary-virtual-specifier -Wno-suggest-destructor-override '
        '-Wno-ms-bitfield-padding'
    )
    return text.replace(anchor, anchor + f'CONFIG_XNU_EXTRA_CFLAGS="{flags}"\n')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--board', type=Path, required=True)
    for key in ('payload-py', 'root-layout', 'root-layout-test', 'userdata-py',
                'qcabt-native-macos27-py', 'macos-defconfig', 'workspace-root', 'tree-root'):
        p.add_argument('--' + key, type=Path)
    p.add_argument('--page-size', choices=['16k', '4k'], default='16k')
    p.add_argument('--userdata-size', required=True)
    p.add_argument('--first-lba', type=number, required=True)
    p.add_argument('--data-gib', type=number, required=True)
    p.add_argument('--owned-memory-hex', default='0x280000000')
    p.add_argument('--menu-timeout', type=int, default=-1)
    p.add_argument('--target-partition', default='userdata')
    for name in ('camera', 'fingerprint', 'install-entry'):
        group = p.add_mutually_exclusive_group()
        dest = name.replace('-', '_')
        group.add_argument('--enable-' + name, dest=dest, action='store_true', default=name != 'install-entry')
        group.add_argument('--disable-' + name, dest=dest, action='store_false')
    p.add_argument('--dry-run', action='store_true')
    p.add_argument('--check', action='store_true')
    a = p.parse_args()
    geo = geometry(a.userdata_size, a.first_lba, data_gib=a.data_gib, owned_memory_hex=a.owned_memory_hex)
    pending = {}

    def edit(path, func, *args):
        path = writable(path)
        old = path.read_text()
        new = func(old, *args)
        if path == a.board and a.page_size == '4k':
            # Keep prepare-macos-install and standalone userdata in the release work directory.
            new = update_table(new, ('package', 'defconfig'), {PROFILE: 'sheng_macos_4k_defconfig'})
            tomllib.loads(new)
        if path.suffix == '.py':
            compile(new, str(path), 'exec')
        if new != old:
            pending[path] = new.encode()

    edit(a.board, board_patch, geo, a.camera, a.fingerprint, a.install_entry, a.menu_timeout)
    if a.payload_py:
        edit(a.payload_py, payload_patch)
    if a.root_layout:
        edit(a.root_layout, partition_patch, a.target_partition)
    elif a.target_partition != 'userdata':
        p.error('--root-layout required for dedicated partition')
    if a.root_layout_test and a.root_layout_test.exists():
        edit(a.root_layout_test, partition_patch, a.target_partition,
             'for(unsigned i=0;i<{length};++i)entries[56+2*i]="{name}"[i];')
    if a.userdata_py and a.userdata_py.exists():
        edit(a.userdata_py, partition_patch, a.target_partition,
             "'flash_command': f'fastboot flash {name} {{image}}'")
    if a.qcabt_native_macos27_py:
        edit(a.qcabt_native_macos27_py, qcabt_native_macos27_dle_patch)
    if a.macos_defconfig:
        if not a.tree_root or not a.workspace_root:
            p.error('defconfig needs both roots')
        edit(a.macos_defconfig, flags_patch, a.tree_root, a.workspace_root)
    for path, data in pending.items():
        print(path)
        if not (a.dry_run or a.check):
            atomic_write(path, data)
    return int(a.check and bool(pending))


if __name__ == '__main__':
    raise SystemExit(main())
