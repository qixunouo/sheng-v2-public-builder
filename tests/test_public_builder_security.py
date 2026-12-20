import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
DENY = {
    (10, '7b482303dd7ae37014d42b955d571db3b82e75ae96d3130838b2430d10f2ca9b'),
    (8, '4ace7c6146b2f49786b06e8d6adaee27cfb175d547d7c8872f67677e650b60ac'),
    (8, 'c72ba31df9d883d84f8c62b97eec7ea78d2696356f8094cd8b6a16af8d03ae0e'),
    (8, 'a4e4495b1940d66dbeafcd1b05580abd18dec222652abab421be2b577af2b56f'),
    (11, 'eef482e2a2622322aa345f05883610d3c48f185caf3d77faa4249eda9fadaa57'),
    (11, '709d85dc6dabad6d5a00a94f288c869ef30bf8e56de00ec8b9f133c1583618cf'),
    (22, 'ca4f216e3bab9c2ae987fd0c9286738a698e957e09669bd601842899ecf030a0'),
    (8, 'b64b2507e68a8356f608710dbec79464c923d75682a4f0415148136459c4e82f'),
    (23, 'f3ea67c11469c98d4ecf40db49854eae1371fea1833c2781ac4122f7045d268c'),
    (8, 'df8fb33d1f45146593070b03c053e07ba5a2c30f2b74c94360ee2ec657ec6f45'),
    (13, '2edd3f96a40b197d024590bd8f93ed4536311be7f3c661aa4d18972bef3c0bc9'),
    (13, '7234dd70c0379879715485298c5a4ab621735ded15bd2daeded7da0584117e33'),
    (7, 'a017cf4c6b6a5b7ced2f552da5799b60ac3611d2324a6c0287edbaea2c51335c'),
}


class Security(unittest.TestCase):
    def test_files(self):
        by_size = {}
        for n, h in DENY:
            by_size.setdefault(n, set()).add(h)
        for path in ROOT.rglob('*'):
            if '.git' in path.relative_to(ROOT).parts:
                continue
            self.assertFalse(path.is_symlink())
            if path.is_file():
                data = path.read_bytes().lower()
                for n, hashes in by_size.items():
                    if any(hashlib.sha256(data[i:i+n]).hexdigest() in hashes
                           for i in range(len(data)-n+1)):
                        self.fail(str(path.relative_to(ROOT)))

    def test_optional_rust_toolchain(self):
        workflow = (ROOT / '.github/workflows/build-sheng-v2-public.yml').read_text()
        start = workflow.index('channel=stable')
        script = workflow[start:workflow.index('rustup toolchain install', start)]
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / 'NativeMetal/rust-toolchain.toml'
            config.parent.mkdir()
            for expected in ('stable', 'nightly'):
                if expected == 'nightly':
                    config.write_text('[toolchain]\nchannel = "nightly"\n')
                result = subprocess.check_output(
                    ['bash', '-ec', script + 'echo "$channel"'], cwd=tmp, text=True)
                self.assertEqual(result.strip(), expected)

    def test_failure_without_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            gh = Path(tmp) / 'gh'
            gh.write_text('#!/bin/bash\n[[ "$1" == api ]] || exit 1\necho private\n')
            gh.chmod(0o700)
            env = dict(PATH=tmp + os.pathsep + os.environ["PATH"], RUNNER_TEMP=tmp, PRIVATE_VAULT_TOKEN='dummy',
                       PRIVATE_VAULT_REPO='test/private', MODE='test',
                       GITHUB_RUN_ID='1', GITHUB_RUN_ATTEMPT='1')
            result = subprocess.check_output(
                ['/bin/bash', ROOT / 'scripts/vault.sh', 'failure'], env=env, text=True)
            self.assertIn('::notice::', result)

    def run_download(self, root, error=''):
        gh = root / 'gh'
        gh.write_text("""#!/bin/bash
url=https://api.github.com/repos/test/private/releases/assets/42
if [[ "$*" == 'api repos/test/private --jq .visibility' ]]; then
    echo private
elif [[ "$1" == api && "$2" == repos/test/private/releases/tags/hidden-tag && "$3" == --jq ]]; then
    if [[ -n "$ERROR" ]]; then
        echo "$GH_TOKEN $PRIVATE_VAULT_REPO $TAG $url $ERROR" >&2
        exit 1
    fi
    echo "$url"
elif [[ "$#" == 4 && "$1" == api && "$2" == -H && "$3" == 'Accept: application/octet-stream' && "$4" == "$url" ]]; then
    cat fixture.tar.gz
else
    exit 2
fi
""")
        gh.chmod(0o700)
        env = dict(PATH=str(root) + os.pathsep + os.environ['PATH'],
                   PRIVATE_VAULT_TOKEN='secret-token', PRIVATE_VAULT_REPO='test/private',
                   TAG='hidden-tag', IMPORT_DIR=str(root / 'inputs'), ERROR=error)
        return subprocess.run(['/bin/bash', ROOT / 'scripts/vault.sh', 'download'],
                              cwd=root, env=env, capture_output=True, text=True)

    def test_rest_download(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'policy').write_text('sample')
            with tarfile.open(root / 'fixture.tar.gz', 'w:gz') as archive:
                archive.add(root / 'policy', arcname='policy')
            result = self.run_download(root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / 'inputs/policy').read_text(), 'sample')

    def test_release_lookup_diagnostic(self):
        for error in ('(HTTP 403)', 'status: 403'):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as tmp:
                result = self.run_download(Path(tmp), error)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, 'VAULT_STAGE_FAILED=release_lookup HTTP=403\n')

    def test_workflow(self):
        w, = (ROOT / '.github/workflows').iterdir()
        y = w.read_text()
        self.assertEqual(re.findall(r'^  (\S+):', y.split('permissions:')[0], re.M),
                         ['workflow_dispatch'])
        for s in ('permissions: {}', "github.event_name == 'workflow_dispatch'",
                  'github.actor == github.repository_owner', "github.ref == 'refs/heads/main'",
                  'if: always()', '::add-mask::', 'private-import', 'vault.sh publish',
                  'vault.sh failure', 'run_redacted.py --quiet'):
            self.assertIn(s, y)
        download = y.index('Download private inputs')
        self.assertLess(y.index('Register masks via ::add-mask::'), download)
        self.assertLess(download, y.index('Load immutable revisions'))
        self.assertLess(download, y.index('Configure native and firmware toolchains'))
        self.assertNotIn('STAGE1_RUN_ID', y[download:y.index('Load immutable revisions')])
        self.assertIn('STAGE1_RUN_ID', y[y.index('Restore build and verify'):y.index('Publish privately')])
        self.assertNotIn('actions/cache', y)
        vault = (ROOT / 'scripts/vault.sh').read_text()
        for s in ('GH_TOKEN=$PRIVATE_VAULT_TOKEN', '== private', '--draft',
                  'gh release create "$tag" -R "$repo"', "filter='data'"):
            self.assertIn(s, vault)
        self.assertNotIn('set -x', y + vault + (ROOT / 'scripts/package_ci.sh').read_text())

    def test_stream(self):
        for chip in ('aBc12345def', '000aBc12345def', 'F', 'aBc12345def67890'):
            n = int(chip, 16)
            le = n.to_bytes(8, 'little')
            env = dict(PRIVATE_VAULT_TOKEN='synthetic-key', PRIVATE_VAULT_REPO='example/demo',
                       PRIVATE_STAGE1_RUN_ID='98765', PRIVATE_POLICIES_TAG='example-tag',
                       UNIXNU_LAB_PASSWORD='example-pass', UNIXNU_UNIQUE_CHIP_ID=chip)
            values = list(env.values())
            for s in (chip, f'{n:x}', f'{n:016x}', le.hex(), le.hex(' '), '<'+le.hex()+'>'):
                values.extend([s.lower(), s.upper(), '0x'+s.upper(), '0X'+s.lower()])
            with tempfile.TemporaryDirectory() as tmp:
                log = Path(tmp)/'result'
                r = subprocess.run([sys.executable, ROOT/'scripts/run_redacted.py', '--log', log,
                                    '--', sys.executable, '-c',
                                    'import sys; print("ok",flush=True); sys.stderr.buffer.write(sys.stdin.buffer.read()); sys.exit(17)'],
                                   input='\n'.join(values).encode(), env={**os.environ, **env},
                                   capture_output=True)
                self.assertEqual(r.returncode, 17)
                self.assertEqual(r.stdout, log.read_bytes())
                self.assertEqual(r.stdout.splitlines(), [b'ok']+[b'[REDACTED]']*len(values))
