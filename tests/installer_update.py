# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise managed installer updates with local release fixtures; no network/sudo."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import shlex
import subprocess
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]


class InstallerUpdate(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix='cumo-installer-test-')
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.managed = self.root / 'managed'
        self.managed.mkdir()
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.log = self.root / 'calls'
        self.state = self.root / 'state.json'
        self.control = {'engine': 'v3.11.1', 'templates': 'v10.3.1', 'fail_update': False, 'bad_checksum': False}
        self.owner = pwd.getpwuid(os.getuid()).pw_name
        self.executable('file', '#!/bin/sh\necho "fixture: ELF statically linked"\n')
        self.executable('curl', '#!/usr/bin/env python3\n' + f'''
import json, pathlib, sys
state=json.loads(pathlib.Path({str(self.state)!r}).read_text())
args=sys.argv[1:]; url=next(a for a in args if a.startswith('https://')); out=pathlib.Path(args[args.index('-o')+1])
with open({str(self.log)!r}, 'a') as log: log.write(url+'\\n')
if 'api.github.com/repos/projectdiscovery/nuclei-templates/' in url: out.write_text(json.dumps({{'tag_name':state['templates']}}))
elif 'api.github.com/' in url: out.write_text(json.dumps({{'tag_name':state['engine']}}))
elif url.endswith('.zip'): out.write_bytes(pathlib.Path({str(self.root / 'release.zip')!r}).read_bytes())
elif url.endswith('_checksums.txt'): out.write_text(pathlib.Path({str(self.root / 'checksums')!r}).read_text())
else: raise RuntimeError(url)
''')
        self.env = {**os.environ, 'PATH': str(self.bin) + ':' + os.environ['PATH']}
        self.prepare()

    def executable(self, name, content):
        target = self.bin / name
        target.write_text(content)
        target.chmod(0o755)

    def prepare(self):
        self.state.write_text(json.dumps(self.control))
        program = f'''#!/bin/bash
set -eu
if [[ "$1" == -version ]]; then echo 'Nuclei Engine Version: {self.control['engine']}'; exit 0; fi
printf 'updater\\n' >> {shlex.quote(str(self.log))}
python3 - {shlex.quote(str(self.state))} "$HOME" "$@" <<'INNER'
import sys,json,pathlib
state=json.loads(pathlib.Path(sys.argv[1]).read_text())
if state['fail_update']: raise SystemExit(7)
args=sys.argv[3:]; target=pathlib.Path(args[args.index('-ud')+1]); (target/'http').mkdir(exist_ok=True)
(target/'http'/'fixture.yaml').write_text(state['templates'])
config=pathlib.Path(sys.argv[2])/'nuclei';config.mkdir(exist_ok=True)
(config/'.templates-config.json').write_text(json.dumps({{'nuclei-templates-version':state['templates']}}))
INNER
'''
        archive = self.root / 'release.zip'
        with zipfile.ZipFile(archive, 'w') as z:
            z.writestr('nuclei', program)
            z.writestr('LICENSE.md', 'Fixture license')
        architecture = 'arm64' if os.uname().machine in ('aarch64', 'arm64') else 'amd64'
        filename = f"nuclei_{self.control['engine'][1:]}_linux_{architecture}.zip"
        checksum = '0' * 64 if self.control['bad_checksum'] else hashlib.sha256(archive.read_bytes()).hexdigest()
        (self.root / 'checksums').write_text(f'{checksum}  {filename}\n')

    def run_installer(self, success=True):
        result = subprocess.run(['bash', str(ROOT / 'tools/install-nuclei.sh'), str(self.managed), self.owner], env=self.env, text=True, capture_output=True, timeout=20)
        if success:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0)
        return result

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def test_repeat_keeps_current_binary_and_templates(self):
        self.run_installer()
        binary = self.managed / 'nuclei'
        marker = self.managed / 'templates/.cumo-update.json'
        before = (binary.stat().st_ino, binary.stat().st_mtime_ns, marker.read_bytes(), marker.stat().st_mtime_ns)
        self.log.write_text('')
        self.run_installer()
        self.assertEqual(before, (binary.stat().st_ino, binary.stat().st_mtime_ns, marker.read_bytes(), marker.stat().st_mtime_ns))
        self.assertEqual(len(self.calls()), 2)  # Lightweight release metadata only.
        self.assertTrue(all('api.github.com' in call for call in self.calls()))

    def test_only_changed_component_updates(self):
        self.run_installer()
        templates = self.managed / 'templates'
        community = templates / 'community/example'
        community.mkdir(parents=True)
        (community / 'custom.yaml').write_text('keep')
        marker = templates / '.cumo-update.json'
        metadata = json.loads(marker.read_text());metadata['repositories'] = ['https://github.com/example/templates'];marker.write_text(json.dumps(metadata))
        original_marker = marker.read_bytes()
        self.control['engine'] = 'v3.12.0';self.prepare();self.log.write_text('')
        self.run_installer()
        self.assertEqual(marker.read_bytes(), original_marker)
        self.assertNotIn('updater', self.calls())
        binary = (self.managed / 'nuclei').read_bytes()
        self.control['templates'] = 'v10.4.0';self.prepare();self.log.write_text('')
        self.run_installer()
        self.assertEqual((self.managed / 'nuclei').read_bytes(), binary)
        self.assertFalse(any(call.endswith('.zip') for call in self.calls()))
        self.assertIn('updater', self.calls())
        self.assertEqual((community / 'custom.yaml').read_text(), 'keep')
        updated = json.loads(marker.read_text())
        self.assertEqual(updated['template_version'], 'v10.4.0')
        self.assertEqual(updated['repositories'], metadata['repositories'])

    def test_failed_template_update_preserves_previous_catalog(self):
        self.run_installer()
        marker = self.managed / 'templates/.cumo-update.json'
        before = marker.read_bytes()
        self.control.update(templates='v10.5.0', fail_update=True);self.prepare()
        self.run_installer(success=False)
        self.assertEqual(marker.read_bytes(), before)
        self.assertEqual((self.managed / 'templates/http/fixture.yaml').read_text(), 'v10.3.1')

    def test_checksum_failure_preserves_installed_engine(self):
        self.run_installer()
        before = (self.managed / 'nuclei').read_bytes()
        self.control.update(engine='v3.12.0', bad_checksum=True);self.prepare()
        self.run_installer(success=False)
        self.assertEqual((self.managed / 'nuclei').read_bytes(), before)

    def test_newer_installed_versions_are_not_downgraded(self):
        self.run_installer()
        before = (self.managed / 'nuclei').read_bytes()
        self.control.update(engine='v3.10.0', templates='v10.2.0');self.prepare();self.log.write_text('')
        self.run_installer()
        self.assertEqual((self.managed / 'nuclei').read_bytes(), before)
        self.assertEqual(len(self.calls()), 2)
        self.assertNotIn('updater', self.calls())

    def test_main_dry_run_detects_existing_install_without_writes(self):
        prefix = self.root / 'prefix';(prefix / 'bin').mkdir(parents=True)
        binary = prefix / 'bin/cumo';binary.write_text('fixture');binary.chmod(0o755)
        before = binary.stat().st_mtime_ns
        result = subprocess.run(['bash', str(ROOT / 'install.sh'), '--dry-run', '--no-system-packages', '--prefix', str(prefix)], text=True, capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Updating existing installation', result.stdout)
        self.assertIn('replace it only if changed', result.stdout)
        self.assertEqual(binary.read_text(), 'fixture')
        self.assertEqual(binary.stat().st_mtime_ns, before)

    def test_unmanaged_templates_are_not_changed(self):
        templates = self.managed / 'templates'
        templates.mkdir();(templates / 'custom.yaml').write_text('keep')
        self.run_installer(success=False)
        self.assertEqual((templates / 'custom.yaml').read_text(), 'keep')
        self.assertEqual(self.calls(), [])

    def test_legacy_metadata_migrates_once_without_engine_download(self):
        self.run_installer()
        marker = self.managed / 'templates/.cumo-update.json'
        metadata = json.loads(marker.read_text());metadata.pop('template_version');marker.write_text(json.dumps(metadata))
        self.log.write_text('');self.run_installer()
        self.assertFalse(any(call.endswith('.zip') for call in self.calls()))
        self.assertIn('updater', self.calls())
        self.log.write_text('');self.run_installer()
        self.assertNotIn('updater', self.calls())


if __name__ == '__main__':
    unittest.main()
