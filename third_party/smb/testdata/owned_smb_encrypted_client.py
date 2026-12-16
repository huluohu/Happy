"""Pinned normal client against the single loopback port owned by the test."""
import hashlib
import json
import sys
import uuid
from pathlib import Path

root = Path(sys.argv[1])
wheels = {
    "smbprotocol-1.17.0-py3-none-any.whl": "bd1abff5417f5af83ca516a64ab8e5acece3dbdcf58d4e5e23e47f5165a77349",
    "pyspnego-0.12.1-py3-none-any.whl": "7237cb47985ccf5da512106ddb2731e4f9cefec00991f76c054488eb95fb1a2d",
}
for name, expected in wheels.items():
    p = root / name
    assert not p.is_symlink() and p.is_file() and p.stat().st_size < 2**21
    assert hashlib.sha256(p.read_bytes()).hexdigest() == expected
    sys.path.insert(0, str(p))

import smbprotocol
import spnego
from smbprotocol import Dialects
from smbprotocol.connection import Connection
from smbprotocol.exceptions import SMBResponseException
from smbprotocol.open import (
    Open, CreateDisposition, CreateOptions, FileAttributes,
    FilePipePrinterAccessMask, ImpersonationLevel, ShareAccess,
)
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect

for module, name in zip((smbprotocol, spnego), wheels, strict=True):
    assert module.__file__.startswith(str(root / name) + "/")

host = "127.0.0.1"
conn = Connection(uuid.uuid4(), host, port=int(sys.argv[2]), require_signing=True)
conn.connect(dialect=Dialects.SMB_3_1_1, timeout=4)
assert conn.dialect == Dialects.SMB_3_1_1
import time
from smbprotocol.exceptions import SMBConnectionClosed
dedicated = sys.argv[3] == "true"
other = conn
if dedicated:
    other = Connection(uuid.uuid4(), host, port=int(sys.argv[2]), require_signing=True)
    other.connect(dialect=Dialects.SMB_3_1_1, timeout=4)
    assert other.dialect == Dialects.SMB_3_1_1
transports = [conn.transport, conn.transport, other.transport]
sockets = [tr._sock for tr in transports]
if dedicated:
    assert transports[0] is not transports[2]
    assert sockets[0].getsockname() != sockets[2].getsockname()
else:
    assert transports[0] is transports[2] and sockets[0] is sockets[2]
sessions, handles, ids, original = [], [], [], []


def attach(conn, account, path):
    session = Session(conn, username="fixture-" + account,
                      password="owned-" + account + "-only",
                      require_encryption=True, auth_protocol="ntlm")
    session.connect()
    assert session.encrypt_data and session.connection is conn
    tree = TreeConnect(session, "\\\\" + host + "\\owned")
    tree.connect()
    f = Open(tree, path)
    f.create(
        ImpersonationLevel.Impersonation,
        FilePipePrinterAccessMask.FILE_READ_DATA | FilePipePrinterAccessMask.FILE_WRITE_DATA,
        FileAttributes.FILE_ATTRIBUTE_NORMAL,
        ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE,
        CreateDisposition.FILE_OPEN,
        CreateOptions.FILE_NON_DIRECTORY_FILE,
    )
    sessions.append(session)
    ids.append(session.session_id)
    handles.append(f)
    original.append(bytes(f.file_id))


def unchanged(i):
    conn0 = other if i == 2 else conn
    assert conn0.transport is transports[i] and conn0.transport._sock is sockets[i] and conn0.transport.connected
    assert conn0.session_table[ids[i]] is sessions[i]
    assert sessions[i].session_id == ids[i] and sessions[i].encrypt_data
    assert bytes(handles[i].file_id) == original[i]


def roundtrip(i, value):
    unchanged(i)
    assert handles[i].write(value, 0) == len(value)
    assert handles[i].read(0, len(value)) == value
    unchanged(i)


def reject_login(connection, account):
    session = Session(connection, username="fixture-" + account, password="owned-" + account + "-only",
                      require_encryption=True, auth_protocol="ntlm")
    try:
        session.connect()
    except SMBResponseException as exc:
        if exc.status != 0xC000006D:
            raise
    else:
        raise AssertionError("expected STATUS_LOGON_FAILURE")


def handoff():
    unchanged(2)
    print(json.dumps(ids), flush=True)
    assert sys.stdin.readline() == "continue\n"


attach(conn, "a", "a1")
attach(conn, "a", "a2")
if dedicated:
    reject_login(conn, "b")
attach(other, "b", "b")
assert ids[0] != ids[1] and all(ids)
for i in range(3):
    roundtrip(i, b"base")
handoff()
if not dedicated:
    # Send ordinary client-initiated LOGOFF without prior CLOSE or TREE_DISCONNECT.
    # No obsolete encrypted messages are sent after successful logoff.
    for i in (0, 1):
        unchanged(i)
        sessions[i].disconnect(close=False, timeout=4)
        assert ids[i] not in conn.session_table
    roundtrip(2, b"keep")
    handoff()
    # LOGOFF ends a session, not the account's authorization.
    new_a = Session(conn, username="fixture-a", password="owned-a-only",
                    require_encryption=True, auth_protocol="ntlm")
    new_a.connect()
    assert new_a.session_id not in ids and new_a.encrypt_data
    new_a.disconnect(close=False, timeout=4)
    roundtrip(2, b"last")
    handles[2].close()
    sessions[2].disconnect()
    conn.disconnect()
    print("finished", flush=True)
    sys.exit(0)
unchanged(0)
unchanged(1)
roundtrip(2, b"live")
unchanged(0)
unchanged(1)
handoff()
deadline = time.monotonic() + 3
while conn.transport.connected and time.monotonic() < deadline:
    time.sleep(0.01)
assert conn.transport is transports[0] and not conn.transport.connected
for i in (0, 1):
    assert bytes(handles[i].file_id) == original[i]
    for attempt in (lambda: handles[i].read(0, 4), lambda: handles[i].write(b"deny", 0)):
        try:
            attempt()
        except SMBConnectionClosed:
            pass
        else:
            raise AssertionError("original account still has a transport")
fresh = Connection(uuid.uuid4(), host, port=int(sys.argv[2]), require_signing=True)
fresh.connect(dialect=Dialects.SMB_3_1_1, timeout=4)
reject_login(fresh, "a")
fresh.disconnect()
roundtrip(2, b"keep")
handoff()
roundtrip(2, b"more")
handoff()
roundtrip(2, b"last")
handles[2].close()
sessions[2].disconnect()
other.disconnect()
conn.disconnect()
print("finished", flush=True)
