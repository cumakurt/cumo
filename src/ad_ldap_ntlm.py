# SPDX-License-Identifier: AGPL-3.0-only
"""Authenticate a pinned LDAP socket, then relay the Rust client's search messages."""
import json
import os
import select
import signal
import sys


def main():
    signal.alarm(15)
    try:
        from ldap3 import Connection, NTLM, Server
    except ImportError:
        print('missing_dependency', flush=True)
        return
    request = json.loads(sys.stdin.buffer.readline(8192))
    server = Server(request['address'], port=389, connect_timeout=4)
    connection = Connection(
        server, user=request['username'], password=request['password'],
        authentication=NTLM, auto_referrals=False, read_only=True, receive_timeout=4,
    )
    del request['password']
    if not connection.bind():
        code = connection.result.get('result')
        print(f'failed:{code}' if type(code) is int else 'failed', flush=True)
        return
    signal.alarm(request['remaining_seconds'])
    print('ready', flush=True)
    sock = connection.socket
    sock.settimeout(4)
    while True:
        ready, _, _ = select.select([sock, sys.stdin.fileno()], [], [], 15)
        if not ready:
            return
        if sys.stdin.fileno() in ready:
            chunk = os.read(sys.stdin.fileno(), 65536)
            if not chunk:
                return
            sock.sendall(chunk)
        if sock in ready:
            chunk = sock.recv(65536)
            if not chunk:
                return
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()


if __name__ == '__main__':
    try:
        main()
    except Exception:
        # Library exceptions can contain credential or directory details.
        sys.exit(1)
