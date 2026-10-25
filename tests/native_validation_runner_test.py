#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Process ownership regressions for the native validation runner; no scans/builds."""
import importlib.util
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('validate_native', ROOT / 'tools/validate-native.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


def running(pid):
    try:
        status = Path(f'/proc/{pid}/stat').read_text().split(') ', 1)[1].split()[0]
        return status != 'Z'
    except FileNotFoundError:
        return False


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux process-group regression fixtures')
class ProcessOwnership(unittest.TestCase):
    def test_normal_stage_preserves_output_and_nonzero_status(self):
        with tempfile.TemporaryFile(mode='w+') as output:
            code = runner.run_command([sys.executable, '-c', 'print("fixture");raise SystemExit(7)'],
                                      cwd=ROOT, output=output, timeout=2)
            self.assertEqual(code, 7)
            output.seek(0)
            self.assertEqual(output.read().strip(), 'fixture')

    def test_timeout_kills_descendant_even_after_group_leader_exits(self):
        child = 'import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);print("ready",flush=True);time.sleep(60)'
        parent = ('import subprocess,sys,time;'
                  f'p=subprocess.Popen([sys.executable,"-c",{child!r}],stdout=subprocess.PIPE);'
                  'assert p.stdout.readline()==b"ready\\n";print(p.pid,flush=True);time.sleep(60)')
        pid = None
        with tempfile.TemporaryFile(mode='w+') as output:
            try:
                with self.assertRaises(subprocess.TimeoutExpired):
                    runner.run_command([sys.executable, '-c', parent], cwd=ROOT,
                                       output=output, timeout=1)
                output.seek(0)
                pid = int(output.read().strip())
                deadline = time.monotonic() + 2
                while running(pid) and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertFalse(running(pid), 'descendant survived the terminated stage leader')
            finally:
                if pid and running(pid):
                    os.kill(pid, signal.SIGKILL)

    def test_cli_sigterm_stops_the_owned_stage(self):
        with tempfile.TemporaryDirectory(prefix='cumo-runner-') as directory:
            path = Path(directory)
            pidfile = path / 'stage.pid'
            cargo = path / 'cargo'
            cargo.write_text(f'#!{sys.executable}\nimport os,time\n'
                             f'open({str(pidfile)!r},"w").write(str(os.getpid()))\n'
                             'time.sleep(60)\n')
            cargo.chmod(0o700)
            process = subprocess.Popen([sys.executable, str(ROOT / 'tools/validate-native.py'),
                                        '--logs', str(path / 'logs')], cwd=ROOT,
                                       env={**os.environ, 'PATH': f'{path}{os.pathsep}{os.environ["PATH"]}'},
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            pid = None
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    try:
                        contents = pidfile.read_text()
                    except FileNotFoundError:
                        contents = ''
                    if contents.isdigit():
                        pid = int(contents)
                        break
                    time.sleep(.01)
                self.assertIsNotNone(pid, 'fixture stage did not start')
                process.terminate()
                self.assertEqual(process.wait(timeout=5), 130)
                self.assertFalse(running(pid), 'stage survived SIGTERM of validation runner')
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                if pid and running(pid):
                    os.kill(pid, signal.SIGKILL)


if __name__ == '__main__':
    unittest.main()
