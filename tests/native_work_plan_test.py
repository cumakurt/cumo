#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Manual progress and failure-safe regeneration of the remaining-work checklist."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]

class WorkPlan(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='cumo-work-plan-')
        self.addCleanup(self.directory.cleanup)
        root = Path(self.directory.name)
        for name in ('src','docs','resources'):
            (root/name).mkdir()
        spec = importlib.util.spec_from_file_location('remaining_plan',ROOT/'tools/build-remaining-work-plan.py')
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.module.ROOT = root
        self.module.OUTPUT = root/'docs/REMAINING-WORK-PLAN.md'
        base = {'categories':['safe'],'limits':'Fixture-only plan record','vulnerability_ids':[]}
        (root/'resources/native-behavior-inventory.json').write_text(json.dumps({'behaviors':[
            dict(base,id='pending-fixture',coverage='pending'),dict(base,id='completed-fixture',coverage='implemented')]}))
        (root/'docs/NATIVE-BATCH-200-01.md').write_text('1. `pending-fixture` — pending;\n')

    def generate(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.module.main()
        return self.module.OUTPUT.read_text()

    def test_checked_progress_unicode_notes_and_completed_history_survive_regeneration(self):
        self.module.OUTPUT.write_text('''### [X] `pending-fixture`
<!-- user-notes:pending-fixture -->
Owner: operator. Progress: Türkçe ✓.
<!-- /user-notes -->
### [x] `completed-fixture`
<!-- user-notes:completed-fixture -->
Proof: prior successful checkpoint.
<!-- /user-notes -->
''')
        first = self.generate()
        self.assertIn('### [X] `pending-fixture`',first)
        self.assertIn('Türkçe ✓',first)
        self.assertIn('Completed or retired items',first)
        self.assertIn('Proof: prior successful checkpoint.',first)
        self.assertEqual(first,self.generate())
        self.assertTrue(first.endswith('\n') and not first.endswith('\n\n'))

    def test_failed_replace_preserves_existing_notes_and_removes_temporary_file(self):
        original = 'Personal notes must survive a write failure.\n'
        self.module.OUTPUT.write_text(original)
        with patch.object(self.module.os,'replace',side_effect=OSError('controlled fixture failure')):
            with self.assertRaises(OSError):
                self.module.write_plan(self.module.OUTPUT,'new content\n')
        self.assertEqual(self.module.OUTPUT.read_text(),original)
        self.assertEqual(list(self.module.OUTPUT.parent.glob('*.tmp')),[])

    def test_generated_shell_command_has_single_continuations_and_atomic_write_keeps_mode(self):
        self.module.OUTPUT.write_text('old\n')
        self.module.OUTPUT.chmod(0o600)
        result = self.generate()
        command = next(line for line in result.splitlines() if line.startswith('CARGO_TARGET_DIR='))
        self.assertTrue(command.endswith('\\') and not command.endswith('\\\\'))
        self.assertEqual(self.module.OUTPUT.stat().st_mode & 0o777,0o600)

if __name__=='__main__':
    unittest.main()
