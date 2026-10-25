# SPDX-License-Identifier: AGPL-3.0-only
"""Independent loopback TDS peer using Python/OpenSSL for actual TLS records.

This is a wire fixture, not a SQL Server implementation. It checks the exact
read-only allowlist and the LOGIN7 identity; it never evaluates arbitrary SQL.
"""
import json
import socket
import ssl
import struct
import sys

config = json.loads(sys.stdin.readline())
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain('cert.pem', 'key.pem')
context.maximum_version = ssl.TLSVersion.TLSv1_2
listener = socket.socket()
listener.bind(('127.0.0.1', 0))
listener.listen(3)
listener.settimeout(10)
print(listener.getsockname()[1], flush=True)

def exact(peer, size):
    result = b''
    while len(result) < size:
        chunk = peer.recv(size-len(result))
        assert chunk
        result += chunk
    return result

def message(peer, expected):
    header = exact(peer, 8)
    kind, flags, size, spid, number, window = struct.unpack('!BBHHBB', header)
    assert kind == expected and flags == 1 and 8 <= size <= 4096
    return exact(peer, size-8)

def packet(kind, body):
    return struct.pack('!BBHHBB', kind, 1, len(body)+8, 37, 1, 0)+body

def pending(peer, output, wrapped):
    while output.pending:
        chunk = output.read()
        peer.sendall(packet(0x12, chunk) if wrapped else chunk)

def done(status=0, count=0):
    return b'\xfd'+struct.pack('<HHQ', status, 0, count)

def reply(columns, values):
    out = b'\x81'+struct.pack('<H', len(columns))
    for alias in columns:
        out += struct.pack('<IHBH', 0, 1, 0xe7, 256)+b'\x09\x04\xd0\x00\x00'
        out += bytes([len(alias)])+alias.encode('utf-16le')
    out += b'\xd2'+bytes([sum(1 << index for index,v in enumerate(values) if v is None)])
    for value in values:
        if value is not None:
            encoded = value.encode('utf-16le')
            out += struct.pack('<H', len(encoded))+encoded
    return out+done(0x10, 1)

queries = [
    ("SELECT name, CONVERT(nvarchar(32), value_in_use) AS advertised_value FROM sys.configurations WHERE name IN ('remote access','remote admin connections','xp_cmdshell','Ole Automation Procedures','clr enabled','cross db ownership chaining','Ad Hoc Distributed Queries','contained database authentication') ORDER BY name", ['name','advertised_value'], ['clr enabled','0']),
    ("SELECT TOP(16) name AS database_name, CONVERT(nvarchar(8), HAS_DBACCESS(name)) AS access_advertisement FROM sys.databases ORDER BY name", ['database_name','access_advertisement'], ['master',None]),
    ("SELECT CONVERT(nvarchar(128), SERVERPROPERTY('ProductVersion')) AS product_version, CONVERT(nvarchar(128), DB_NAME()) AS current_database, CONVERT(nvarchar(32), @@TRANCOUNT) AS transaction_count", ['product_version','current_database','transaction_count'], ['16.0.1','master','0']),
    ("SELECT TOP(16) TABLE_SCHEMA AS schema_name, TABLE_NAME AS table_name, TABLE_TYPE AS table_type FROM INFORMATION_SCHEMA.TABLES ORDER BY TABLE_SCHEMA, TABLE_NAME", ['schema_name','table_name','table_type'], ['dbo','inventory','BASE TABLE'])
]
for mode in ['metadata', 'untrusted', 'unsupported']:
    with listener.accept()[0] as peer:
        peer.settimeout(5)
        prelogin = message(peer, 0x12)
        assert prelogin[0] == 0 and prelogin[-1] == 1
        peer.sendall(packet(4, b'\x01\x00\x06\x00\x01\xff\x01'))
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        secured = context.wrap_bio(incoming, outgoing, server_side=True)
        try:
            while True:
                try:
                    secured.do_handshake()
                    pending(peer, outgoing, True)
                    break
                except ssl.SSLWantReadError:
                    pending(peer, outgoing, True)
                    incoming.write(message(peer, 0x12))
        except (ssl.SSLError, AssertionError, ConnectionResetError):
            assert mode == 'untrusted'
            continue
        assert mode != 'untrusted'
        def tls_exact(size):
            out = b''
            while len(out) < size:
                try:
                    out += secured.read(size-len(out))
                except ssl.SSLWantReadError:
                    pending(peer, outgoing, False)
                    chunk = peer.recv(16384)
                    assert chunk
                    incoming.write(chunk)
            return out
        def tls_message(expected):
            header = tls_exact(8)
            assert header[0] == expected and header[1] == 1
            size = struct.unpack('!H', header[2:4])[0]
            assert 8 <= size <= 4096
            return tls_exact(size-8)
        def tls_send(body):
            secured.write(packet(4, body))
            pending(peer, outgoing, False)
        login = tls_message(0x10)
        assert struct.unpack('<I', login[:4])[0] == len(login)
        offset, units = struct.unpack('<HH', login[40:44])
        assert login[offset:offset+units*2].decode('utf-16le') == config['username']
        offset, units = struct.unpack('<HH', login[44:48])
        assert units == 0  # Explicitly configured empty-secret attempt only.
        version = b'\x74\x00\x00\x04' if mode == 'metadata' else b'\x73\x0a\x00\x03'
        ack = b'\x01'+version+b'\x00\x10\x00\x00\x00'
        tls_send(b'\xad'+struct.pack('<H',len(ack))+ack+done())
        if mode == 'metadata':
            for sql, columns, values in queries:
                query = tls_message(1)
                assert query[:22] == struct.pack('<IIHQI',22,18,2,0,1)
                assert query[22:].decode('utf-16le') == sql
                tls_send(reply(columns,values))
        # No ATTENTION, arbitrary query, logout SQL or additional authentication.
        assert peer.recv(16384) == b''
print('TDS_FIXTURE_OK', flush=True)
