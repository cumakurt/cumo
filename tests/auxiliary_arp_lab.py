# SPDX-License-Identifier: AGPL-3.0-only
"""Run with unshare --user --map-root-user --net; never configure host networking."""
import os
import socket
import subprocess
import sys
import threading

if 'CUMO_ARP_LAB_PARENT_NETNS' not in os.environ:
    environment=dict(os.environ, CUMO_ARP_LAB_PARENT_NETNS=os.readlink('/proc/self/ns/net'))
    sys.exit(subprocess.run(['unshare', '--user', '--map-root-user', '--net', sys.executable, __file__, sys.argv[1]], env=environment).returncode)
assert os.readlink('/proc/self/ns/net') != os.environ['CUMO_ARP_LAB_PARENT_NETNS'], 'A private network namespace is required'
assert os.geteuid() == 0, 'A mapped root user in the private namespace is required'

def ip(*args):
    subprocess.run(['ip', *args], check=True)

ip('link', 'add', 'cumo-arp-a', 'type', 'veth', 'peer', 'name', 'cumo-arp-b')
try:
    ip('link', 'set', 'cumo-arp-a', 'address', '02:00:00:00:00:01')
    ip('link', 'set', 'cumo-arp-b', 'address', '02:00:00:00:00:02')
    ip('address', 'add', '192.0.2.1/24', 'dev', 'cumo-arp-a')
    ip('link', 'set', 'cumo-arp-a', 'up')
    ip('link', 'set', 'cumo-arp-b', 'up')
    ready=threading.Event()
    errors=[]
    def respond():
        try:
            with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0806)) as wire:
                wire.bind(('cumo-arp-b', 0))
                wire.settimeout(5)
                ready.set()
                while True:
                    request, _=wire.recvfrom(8192)
                    if len(request)!=28 or request[:8]!=bytes.fromhex('0001080006040001') or request[24:28]!=socket.inet_aton('192.0.2.2'):
                        continue
                    # First send an uncorrelated reply. Only the second may establish evidence.
                    reply=bytes.fromhex('0001080006040002')+bytes.fromhex('020000000002')+socket.inet_aton('192.0.2.2')+request[8:14]+request[14:18]
                    wrong=bytearray(reply)
                    wrong[24:28]=socket.inet_aton('192.0.2.99')
                    destination=('cumo-arp-b', 0x0806, 0, 1, request[8:14])
                    wire.sendto(wrong, destination)
                    wire.sendto(reply, destination)
                    break
        except BaseException as error:
            errors.append(error)
            ready.set()
    worker=threading.Thread(target=respond)
    worker.start()
    assert ready.wait(5)
    environment=dict(os.environ, CUMO_ARP_LAB_INTERFACE='cumo-arp-a')
    result=subprocess.run([sys.argv[1], '--exact', 'native_arp::tests::isolated_link_fixture', '--ignored', '--nocapture'], env=environment, timeout=15)
    worker.join(timeout=6)
    assert not worker.is_alive()
    if errors:
        raise errors[0]
    assert result.returncode==0, 'ARP loopback lab test failed'
    print('Isolated ARP lab passed: explicit veth interface, on-link route, invalid-correlation rejection, fresh reply and cancellation.')
finally:
    ip('link', 'delete', 'cumo-arp-a')
