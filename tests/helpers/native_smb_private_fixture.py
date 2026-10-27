#!/usr/bin/env python3
"""Run the ignored native SMB test against a private, signed Samba service.

Test-only prerequisite: Samba smbd/smbpasswd and unshare with subordinate uid/gid
mappings on Linux, or a root test container. No account or system config is changed.
The product never launches these tools. Credentials are generated per run, stored
outside the repository with mode 0600, and never emitted in command arguments.
"""
import json
import os
from pathlib import Path
import secrets
import signal
import shutil
import socket
import subprocess
import sys
import tempfile
import time


def main():
    # Samba may signal its process group on shutdown. The daemon has its own
    # session, and this handler lets the helper clean it if its Rust owner exits.
    def stop(_number, _frame):
        raise SystemExit(143)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    for executable in ("smbd", "smbpasswd") + (("net",) if "--server-admin" in sys.argv else ()):
        if not shutil.which(executable):
            raise SystemExit(f"Missing fixture prerequisite: {executable}")
    namespace = [] if os.geteuid() == 0 else [
        "unshare", "--user", "--map-root-user", "--map-auto"
    ]
    with tempfile.TemporaryDirectory(prefix="cumo-private-smb-") as temporary:
        root = Path(temporary)
        (root / "share").mkdir()
        (root / "share" / "metadata-only.txt").write_text(
            "Fixture content must never be read by inventory.\n"
        )
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        config = root / "smb.conf"
        config.write_text(f"""[global]
workgroup = LAB
server role = standalone server
interfaces = 127.0.0.1
bind interfaces only = yes
smb ports = {port}
server min protocol = SMB2_02
server max protocol = SMB2_10
server signing = mandatory
map to guest = Never
guest account = root
pid directory = {root}
lock directory = {root}
state directory = {root}
cache directory = {root}
private dir = {root}
ncalrpc dir = {root}/ncalrpc
log file = {root}/log.%m
passdb backend = tdbsam:{root}/passdb.tdb
[Selected]
path = {root}/share
read only = yes
""")
        password = secrets.token_hex(20)
        account = subprocess.run(
            namespace + ["smbpasswd", "-s", "-a", "root", "-c", str(config)],
            input=f"{password}\n{password}\n", text=True, capture_output=True, timeout=5
        )
        if account.returncode:
            raise SystemExit("Private Samba passdb creation failed; check namespace mapping prerequisites")
        if "--server-admin" in sys.argv:
            # These mappings live only in this fixture's private state directory.
            for command in (["net", "--configfile=" + str(config), "groupmap", "add", "ntgroup=Administrators", "unixgroup=root", "sid=S-1-5-32-544", "type=builtin"],):
                role = subprocess.run(namespace + command, capture_output=True, timeout=5)
                if role.returncode:
                    raise SystemExit("Private Samba administrator mapping failed")
        credentials = root / "fixture.json"
        credentials.write_text(json.dumps(dict(
            port=port, username="root", password=password, domain="LAB"
        )))
        credentials.chmod(0o600)
        with (root / "daemon.out").open("w") as log:
            daemon = subprocess.Popen(namespace + [
                "smbd", "--foreground", "--no-process-group", "--debug-stdout",
                "--debuglevel=1", "--configfile=" + str(config)
            ], stdout=log, stderr=log, start_new_session=True)
            try:
                for _ in range(50):
                    if daemon.poll() is not None:
                        raise SystemExit("Private Samba failed to start; check namespace mapping prerequisites")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise SystemExit("Private Samba did not listen within five seconds")
                if "--serve" in sys.argv:
                    print(credentials, flush=True)
                    sys.stdin.read()
                    return 0
                environment = dict(os.environ, CUMO_SMB_FIXTURE_CONFIG=str(credentials))
                result = subprocess.run([
                    "cargo", "test", "private_signed_samba_",
                    "--", "--ignored", "--nocapture"
                ], env=environment, cwd=Path(__file__).resolve().parents[2])
                return result.returncode
            finally:
                try:
                    os.killpg(daemon.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    daemon.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(daemon.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    daemon.wait()


if __name__ == "__main__":
    raise SystemExit(main())
