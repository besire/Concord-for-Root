"""Isolated TProxy integration test. Requires WSL Linux, private namespaces and two mapped test UIDs."""

from contextlib import contextmanager
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile
import time

from arm_smoke import q
from module_test import prepare
from smoke import ROOT

app = {"package": "test.concord.one", "dns": "device"}
other = 10101
selected = 10100
nodes = """proxies:
  - {name: A, type: socks5, server: 198.18.0.2, port: 31001, udp: true}
  - {name: B, type: socks5, server: 198.18.0.2, port: 31002, udp: true}
"""
destination = b"\x01" + socket.inet_aton("198.18.0.2") + struct.pack("!H", 32001)
domain = b"\x03\x11host-test.invalid" + struct.pack("!H", 32001)
destination6 = (
    b"\x04"
    + socket.inet_pton(socket.AF_INET6, "2001:db8:20::2")
    + struct.pack("!H", 32001)
)


def current_package():
    # Pin this run to the exact ZIP in build.json, even if another build
    # replaces the file while a long test is running.
    dist = ROOT / "dist"
    manifest = json.loads((dist / "build.json").read_text(encoding="utf-8"))
    name = manifest["package"]
    assert re.fullmatch(r"Concord-for-Root-[\w.-]+-arm64\.zip", name), name
    blob = (dist / name).read_bytes()
    digest = sha256(blob).hexdigest()
    assert digest == manifest["sha256"], "build.json and module ZIP differ"
    print("Test package", name, digest, flush=True)
    return BytesIO(blob)


def enter(tmp, script=__file__, arguments=()):
    # Map the two test clients, mock system apps and owner range endpoints to
    # subordinate IDs. No change to /etc, user accounts or host networking.
    if not __debug__ or os.getuid() != 0:
        raise RuntimeError("run inside WSL as root with Python assertions enabled")
    owner = q.stat()
    assert owner.st_uid != 0 and owner.st_gid != 0
    os.chown(tmp, owner.st_uid, owner.st_gid)
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(w)
        os.setgroups([])
        os.setgid(owner.st_gid)
        os.setuid(owner.st_uid)
        for ns in ("net", "mnt", "pid"):
            os.environ[f"CFR_PARENT_{ns}"] = os.readlink(f"/proc/self/ns/{ns}")
        os.unshare(os.CLONE_NEWUSER)
        os.kill(os.getpid(), signal.SIGSTOP)
        if os.read(r, 1) != b"1":
            os._exit(1)
        os.execvp(
            "unshare",
            [
                "unshare",
                "--net",
                "--mount",
                "--pid",
                "--fork",
                "--mount-proc",
                "--kill-child",
                sys.executable,
                "-B",
                "-u",
                script,
                "inside",
                tmp,
                *arguments,
            ],
        )
    os.close(r)
    _, status = os.waitpid(pid, os.WUNTRACED)
    if not os.WIFSTOPPED(status):
        raise RuntimeError("user namespace unavailable")
    base = Path(f"/proc/{pid}")
    try:
        (base / "uid_map").write_text(
            f"0 {owner.st_uid} 1\n10000 100000 1\n10100 100100 4\n19999 109999 1\n"
        )
        (base / "gid_map").write_text(f"0 {owner.st_gid} 1\n3005 103005 1\n")
        os.write(w, b"1")
    finally:
        os.close(w)
        os.kill(pid, signal.SIGCONT)
    sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))


def execute(*args):
    return sp.check_output(args, text=True, timeout=10)


def require_private_network(peer=False):
    if not __debug__ or os.getuid() != 0:
        raise RuntimeError("invalid test namespace")
    if peer:
        assert os.getpid() > 1
    else:
        assert os.getpid() == 1
    for ns in ("net", "mnt", "pid"):
        parent = os.environ.get(f"CFR_PARENT_{ns}")
        assert parent and os.readlink(f"/proc/self/ns/{ns}") != parent, ns
    assert list(socket.if_nameindex()) == [(1, "lo")]
    maps = [
        list(map(int, row.split()))
        for row in Path("/proc/self/uid_map").read_text().splitlines()
    ]
    assert maps[0][0] == 0 and maps[0][1] != 0 and maps[0][2] == 1
    assert maps[1:] == [[10000, 100000, 1], [10100, 100100, 4], [19999, 109999, 1]]


def system_tools(d):
    # ip and iptables are Ubuntu user space, with the WSL kernel's real netfilter.
    net = q.parent / "net"
    backend = os.environ.get("CFR_XTABLES", "legacy")
    assert backend in ("nft", "legacy")
    print("Test backend", backend, flush=True)
    lib = net / "usr/lib/x86_64-linux-gnu"
    dst = d / "system/bin"
    (d / "run").mkdir()
    (d / "etc").mkdir()
    (d / "usr/lib/x86_64-linux-gnu").mkdir(parents=True)
    shutil.copytree(lib / "xtables", d / "usr/lib/x86_64-linux-gnu/xtables")
    for name, path in [
        ("ip", Path("/usr/sbin/ip")),
        ("iptables", net / f"usr/sbin/xtables-{backend}-multi"),
    ]:
        shutil.copy(path, dst / name)
        deps = sp.check_output(
            ["ldd", path], text=True, env={**os.environ, "LD_LIBRARY_PATH": str(lib)}
        )
        assert "not found" not in deps
        for dep in re.findall(r"(/[^\s]+) \(0x", deps):
            sub = "lib64" if "ld-linux" in dep else "lib/x86_64-linux-gnu"
            (d / sub).mkdir(exist_ok=True, parents=True)
            shutil.copy(dep, d / sub / Path(dep).name)
    (dst / "iptables-restore").symlink_to("iptables")
    (dst / "ip6tables").symlink_to("iptables")
    (dst / "ip6tables-restore").symlink_to("iptables")
    script = dst / "cmd"
    script.write_text(
        """#!/bin/sh
case "$*" in
  "device_config "*) shift; exec /system/bin/cmd-device_config "$@" ;;
  "user list")
    if [ -f /run/inspect-fault ]; then /bin/sh /run/inspect-fault || exit 1; fi
    echo "UserInfo{0:test:0}" ;;
  "package list packages -U --user 0")
    echo package:test.concord.one uid:10100
    echo package:test.concord.control uid:10101
    echo package:test.system.app uid:10102
    echo package:test.shared.one uid:10103
    echo package:test.shared.two uid:10103
    echo package:test.system.service uid:1000
    echo package:test.work.app uid:110777 ;;
  "package list packages -3 --user 0")
    echo package:test.concord.one
    echo package:test.concord.control
    echo package:test.shared.one
    echo package:test.shared.two ;;
  *) exit 1 ;;
esac
"""
    )
    script.chmod(0o755)

    def xt(*args):
        return execute("chroot", d, "/system/bin/iptables", *args)

    xt("-t", "mangle", "-S")
    return xt


def serve():
    # Only the private veth peers exist in this namespace.
    for n in (21, 22, 23):
        name = f"peer{n}"
        execute("ip", "addr", "add", f"198.18.{n}.2/24", "dev", name)
        execute("ip", "link", "set", name, "up")
    import selectors

    execute("ip", "addr", "add", "198.18.0.2/24", "brd", "+", "dev", "peer")
    execute("ip", "addr", "add", "192.168.20.2/24", "dev", "peer")
    execute("ip", "addr", "add", "198.18.0.3/24", "dev", "peer")
    for ip in ["2001:db8:20::2/64", "fd00:20::2/64"]:
        execute("ip", "-6", "addr", "add", ip, "dev", "peer", "nodad")
    execute("ip", "link", "set", "peer", "up")
    execute("ip", "route", "add", "192.168.66.0/24", "via", "192.168.20.1")
    poll = selectors.DefaultSelector()
    broadcast = socket.socket(type=socket.SOCK_DGRAM)
    broadcast.bind(("0.0.0.0", 32002))
    poll.register(broadcast, selectors.EVENT_READ, (32002, socket.SOCK_DGRAM))
    # This local SOCKS fixture never connects to a requested destination. Its
    # tagged echo proves the selected node processed both kinds of request.
    for port, st in [(31002, socket.SOCK_STREAM), (31003, socket.SOCK_DGRAM)]:
        s = socket.socket(type=st)
        s.bind(("198.18.0.2", port))
        if st == socket.SOCK_STREAM:
            s.listen()
        poll.register(s, selectors.EVENT_READ, (port, st))
    for host, port in (
        # A wildcard UDP socket would reply from the outgoing interface,
        # not the queried address when the same endpoint moves to a new path.
        ("198.18.0.2", 32001),
        ("198.18.21.2", 32001),
        ("198.18.22.2", 32001),
        ("198.18.23.2", 32001),
        ("192.168.20.2", 32001),
        ("198.18.0.2", 53),
        ("198.18.21.2", 53),
        ("198.18.22.2", 53),
        ("198.18.23.2", 53),
        ("198.18.0.2", 443),
        ("198.18.0.2", 500),
        ("198.18.0.2", 4500),
        ("198.18.0.3", 53),
        ("192.168.20.2", 53),
    ):
        for st in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            s = socket.socket(type=st)
            s.bind((host, port))
            if st == socket.SOCK_STREAM:
                s.listen()
            poll.register(s, selectors.EVENT_READ, (port, st))
    for st in [socket.SOCK_STREAM, socket.SOCK_DGRAM]:
        s = socket.socket(socket.AF_INET6, st)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind(("::", 32001))
        if st == socket.SOCK_STREAM:
            s.listen()
        poll.register(s, selectors.EVENT_READ, (32001, st))
    print("ready", flush=True)
    while True:
        for key, _ in poll.select():
            s = key.fileobj
            port, st = key.data
            if port == 31002:
                conn, _ = s.accept()
                conn.settimeout(4)
                version, n = conn.recv(2, socket.MSG_WAITALL)
                assert version == 5 and 0 in conn.recv(n, socket.MSG_WAITALL)
                conn.sendall(b"\x05\x00")
                ver, cmd, rsv, kind = conn.recv(4, socket.MSG_WAITALL)
                assert (ver, rsv) == (5, 0)
                dest = bytes([kind]) + conn.recv(
                    {1: 6, 3: len(domain) - 1, 4: 18}[kind], socket.MSG_WAITALL
                )
                conn.sendall(
                    b"\x05\x00\x00\x01"
                    + socket.inet_aton("198.18.0.2")
                    + struct.pack("!H", 31003)
                )
                if cmd == 1:
                    assert dest in (destination, destination6, domain), dest
                    conn.sendall(b"node-B/" + conn.recv(12, socket.MSG_WAITALL))
                    conn.close()
                else:
                    assert cmd == 3
                    poll.register(conn, selectors.EVENT_READ, ("association", st))
                continue
            if port == 31003:
                payload, addr = s.recvfrom(4096)
                header = 10 if payload[3] == 1 else 22
                assert payload[:3] == bytes(3) and payload[3:header] in (
                    destination,
                    destination6,
                )
                s.sendto(payload[:header] + b"node-B/" + payload[header:], addr)
                continue
            if port == "association":
                poll.unregister(s)
                s.close()
                continue
            if st == socket.SOCK_STREAM:
                conn, addr = s.accept()
                conn.settimeout(3)
                msg = conn.recv(4096)
            else:
                msg, addr = s.recvfrom(4096)
            if port == 53:
                if st == socket.SOCK_STREAM:
                    msg = msg[2:]
                result = (
                    msg[:2]
                    + bytes.fromhex("81800001000100000000")
                    + msg[12 : msg.index(bytes([0]), 12) + 5]
                    + bytes.fromhex("c00c000100010000000a0004cb0071")
                    + bytes([9 if s.getsockname()[0] == "198.18.0.3" else 3])
                )
                if st == socket.SOCK_STREAM:
                    result = struct.pack("!H", len(result)) + result
            else:
                result = struct.pack("!H", addr[1]) + msg
            if st == socket.SOCK_STREAM:
                conn.sendall(result)
                conn.close()
            else:
                s.sendto(result, addr)


def start_peer():
    child = sp.Popen(
        ["unshare", "--net", sys.executable, "-B", "-u", __file__, "peer"],
        stdin=sp.PIPE,
        stdout=sp.PIPE,
        text=True,
    )

    def expect(value):
        assert select.select([child.stdout], [], [], 10)[0], f"timeout awaiting {value}"
        assert child.stdout.readline().strip() == value

    expect("wait")
    execute("ip", "link", "add", "app0", "type", "veth", "peer", "name", "peer")
    execute("ip", "link", "set", "peer", "netns", str(child.pid))
    execute("ip", "addr", "add", "198.18.0.1/24", "brd", "+", "dev", "app0")
    execute("ip", "addr", "add", "192.168.20.1/24", "dev", "app0")
    execute("ip", "link", "set", "dev", "app0", "addrgenmode", "none")
    for ip in ["2001:db8:20::1/64", "fd00:20::1/64"]:
        execute("ip", "-6", "addr", "add", ip, "dev", "app0", "nodad")
    execute("ip", "link", "set", "app0", "up")
    execute("ip", "route", "add", "198.19.0.0/16", "dev", "app0")
    for n, name in [(21, "wlan0"), (22, "rmnet_data0"), (23, "tun0")]:
        v = f"peer{n}"
        execute("ip", "link", "add", name, "type", "veth", "peer", "name", v)
        execute("ip", "link", "set", v, "netns", str(child.pid))
        execute("ip", "addr", "add", f"198.18.{n}.1/24", "dev", name)
        execute("ip", "link", "set", "dev", name, "addrgenmode", "none")
        execute("ip", "link", "set", name, "up")
    child.stdin.write("start\n")
    child.stdin.flush()
    expect("ready")
    return child


def reject6(uid):
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        os.seteuid(uid)
        try:
            s = socket.socket(socket.AF_INET6, kind)
        finally:
            os.seteuid(0)
        with s:
            s.settimeout(1)
            try:
                s.connect(("2001:db8:20::2", 32001))
                s.sendall(b"reject")
                s.recv(1)
            except (ConnectionRefusedError, PermissionError):
                continue
            raise AssertionError(("unexpected IPv6 egress", uid, kind))


def request6(uid, captured, dst="2001:db8:20::2", *, node=False, quiet=False):
    timings = {}
    for st in [socket.SOCK_STREAM, socket.SOCK_DGRAM]:
        os.seteuid(uid)
        try:
            s = socket.socket(socket.AF_INET6, st)
        finally:
            os.seteuid(0)
        with s:
            s.settimeout(5)
            start = time.monotonic()
            s.connect((dst, 32001))
            s.sendall(b"concord-ipv6")
            data = (
                s.recv(19 if node else 14, socket.MSG_WAITALL)
                if st == socket.SOCK_STREAM
                else s.recv(128)
            )
            timings["tcp6" if st == socket.SOCK_STREAM else "udp6"] = (
                time.monotonic() - start
            ) * 1000
            if node:
                assert captured and data == b"node-B/concord-ipv6", (st, data)
                continue
            assert data[2:] == b"concord-ipv6", (st, data)
            same = int.from_bytes(data[:2], "big") == s.getsockname()[1]
            assert same != captured, (uid, st, captured, s.getsockname(), data)
    if not quiet:
        print(
            "PASS",
            uid,
            dst,
            "IPv6 TCP/UDP",
            "node-B" if node else "forwarded" if captured else "direct",
            flush=True,
        )
    return timings


def exchange(
    uid,
    st,
    port,
    dst="198.18.0.2",
    *,
    node=False,
    hosts=False,
    timeout=4,
    source_port=None,
):
    """Issue one fresh TCP/UDP request. Record what the peer actually saw."""
    os.seteuid(uid)
    try:
        s = socket.socket(socket.AF_INET6 if ":" in dst else socket.AF_INET, st)
    finally:
        os.seteuid(0)
    with s:
        s.settimeout(timeout)
        if source_port is not None:
            s.bind(("", source_port))
        started = time.monotonic()
        s.connect((dst, port))
        if port == 53:
            query = (
                bytes.fromhex("0a0301000001000000000000")
                + b"\x09cfr-probe\x07invalid\x00\x00\x01\x00\x01"
            )
            if hosts:
                query = query.replace(b"cfr-probe", b"host-test")
            prefix = struct.pack("!H", len(query)) if st == socket.SOCK_STREAM else b""
            s.sendall(prefix + query)
            if st == socket.SOCK_STREAM:
                size = int.from_bytes(s.recv(2, socket.MSG_WAITALL), "big")
                assert 12 < size <= 4096, size
                answer = s.recv(size, socket.MSG_WAITALL)
                assert len(answer) == size
            else:
                answer = s.recv(4096)
            assert (
                answer[:2] == query[:2]
                and len(answer) >= len(query) + 16
                and answer[2] & 0x80
                and answer[3] & 0x0F == 0
                and answer[6:8] == b"\x00\x01"
                and answer[12 : len(query)] == query[12:]
            ), answer.hex()
            path = socket.inet_ntoa(answer[-4:])
            if path.startswith("198.19."):
                assert int.from_bytes(answer[-10:-6], "big") == 1
        else:
            message = b"concord-echo"
            s.sendall(message)
            expected = (7 if node else 2) + len(message)
            if st == socket.SOCK_STREAM:
                answer = s.recv(expected, socket.MSG_WAITALL)
            else:
                answer = s.recv(4096)
            if answer == b"node-B/" + message:
                path = "node-B"
            else:
                assert answer[2:] == message, (uid, st, answer)
                same = int.from_bytes(answer[:2], "big") == s.getsockname()[1]
                path = "direct" if same else "forwarded"
        return path, (time.monotonic() - started) * 1000


def reused_dns(uid, port, redirected):
    # Close the first socket and deliberately reuse the exact same UDP tuple.
    # Neither UID nor a new socket is enough to reset the kernel's NAT mapping.
    answer, _ = exchange(uid, socket.SOCK_DGRAM, 53, source_port=port)
    expected = "192.0.2.37" if redirected else "203.0.113.3"
    assert answer == expected, (uid, port, answer, expected)


def request(
    uid,
    captured,
    dns,
    dst="198.18.0.2",
    node=False,
    tcp_only=False,
    hosts=False,
    *,
    quiet=False,
):
    # The echo peer returns the port it observed. A proxy creates a new upstream socket.
    timings = {}
    for st, protocol in [(socket.SOCK_STREAM, "tcp"), (socket.SOCK_DGRAM, "udp")]:
        for port in ([32001, 53] if dns is not None else [32001]):
            path, ms = exchange(uid, st, port, dst, node=node, hosts=hosts)
            if port == 53:
                answer = "192.0.2.59" if hosts else "192.0.2.37"
                expected = answer if dns else "203.0.113.3"
            elif node:
                expected = "node-B"
            elif captured and (not tcp_only or st == socket.SOCK_STREAM):
                expected = "forwarded"
            else:
                expected = "direct"
            assert path == expected, (uid, protocol, dst, port, path, expected)
            timings[("dns_" if port == 53 else "") + protocol] = ms
    if not quiet:
        print(
            "PASS",
            uid,
            dst,
            "TCP/UDP",
            "node-B" if node else ("forwarded" if captured else "direct"),
            "DNS",
            "local" if dns else "original",
            flush=True,
        )
    return timings


def check_reserved_ports(uid, skip):
    for kind in [socket.SOCK_STREAM, socket.SOCK_DGRAM]:
        for port in (443, 500, 4500):
            os.seteuid(uid)
            try:
                s = socket.socket(type=kind)
            finally:
                os.seteuid(0)
            with s:
                s.settimeout(4)
                s.connect(("198.18.0.2", port))
                s.sendall(b"cfr-port")
                data = s.recv(256)
                assert data[2:] == b"cfr-port", data
                direct = int.from_bytes(data[:2], "big") == s.getsockname()[1]
                assert direct == (skip and kind == socket.SOCK_DGRAM), (
                    kind,
                    port,
                    direct,
                    skip,
                )


def upstream(uid):
    # Both UIDs must hit the local hosts mapping, regardless of resolver IP.
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        assert exchange(uid, kind, 53, "198.18.0.3")[0] == "192.0.2.37"


def core_pid(home):
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(2)
        channel.connect(str(home / "control.sock"))
        channel.sendall(b"?")
        pid = int(channel.recv(32))
        assert pid > 1 and (Path(f"/proc/{pid}/comm").read_text().strip() == "concord")
        return pid


def supervisor_pid(pid):
    supervisor = int(Path(f"/proc/{pid}/stat").read_text().split()[3])
    assert supervisor > 1
    assert Path(f"/proc/{supervisor}/comm").read_text().strip() == "ctl"
    assert b"supervise" in Path(f"/proc/{supervisor}/cmdline").read_bytes().split(b"\0")
    return supervisor


def crash_without_panel(home, target, snapshot, initial):
    # No controller command or socket query between SIGKILL and the final
    # assertions. In particular 'status' can mask a failure by cleaning up.
    assert os.getpid() == 1 and target in ("core", "supervisor")
    core = core_pid(home)
    victim = core if target == "core" else supervisor_pid(core)
    journal, fault = home / "capture.json", home / "fault"
    assert journal.exists() and not fault.exists()
    started = time.monotonic()
    os.kill(victim, signal.SIGKILL)
    # Device DNS also serves the bypass UID until the guardian detaches.
    while time.monotonic() - started < 10:
        if not journal.exists() and fault.exists():
            break
        time.sleep(0.05)
    elapsed = time.monotonic() - started
    clean = snapshot() == initial and not journal.exists()
    message = fault.read_text().strip() if fault.exists() else ""
    observations = {}
    for uid in (selected, other):
        tested = []
        for st in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            for port in (32001, 53):
                try:
                    result, _ = exchange(uid, st, port, timeout=1)
                except OSError as e:
                    result = type(e).__name__
                tested.append(result)
        observations[uid] = tested
    print(
        "No panel after killing",
        target,
        f"cleanup_ms={elapsed * 1000:.1f}",
        "snapshot_restored=",
        clean,
        "fault=",
        bool(message),
        "[TCP, TCP DNS, UDP, UDP DNS]",
        observations,
        flush=True,
    )
    assert clean and message and elapsed < 10, "unattended cleanup failed"
    assert all(v == ["direct", "203.0.113.3"] * 2 for v in observations.values())
    assert snapshot() == initial and not journal.exists()
    assert (home / "enabled").exists()


@contextmanager
def handoff_path():
    """Move one destination and its SOCKS/DNS endpoints between veth links."""
    assert os.getpid() == 1
    dest = "198.18.0.2"
    route = ("ip", "-4", "route")
    assert not execute(*route, "show", "exact", dest + "/32").strip()
    added = False

    def switch(wifi):
        nonlocal added
        if not added:
            # Exercise both gateways with the unselected UID before moving
            # the endpoint. Otherwise a cold link can stall BOTH clients in
            # ARP resolution. There is no retry of any post-switch request.
            for n in (21, 22):
                request(other, False, None, f"198.18.{n}.2", quiet=True)
        dev, subnet = ("wlan0", 21) if wifi else ("rmnet_data0", 22)
        source = f"198.18.{subnet}.1"
        gateway = f"198.18.{subnet}.2"
        execute(
            *route,
            "replace" if added else "add",
            dest + "/32",
            "via",
            gateway,
            "dev",
            dev,
            "src",
            source,
        )
        added = True
        for uid in (selected, other):
            path = execute(*route, "get", dest, "uid", str(uid))
            assert f"dev {dev}" in path and f"src {source}" in path, path

    try:
        yield switch
    finally:
        if added:
            execute(*route, "del", dest + "/32")


def enable_transparent_sockets(d):
    shutil.copy(q.parent / "net/qemu-net", d / "bin/qemu-next")
    os.replace(d / "bin/qemu-next", d / "bin/qemu")


@contextmanager
def isolated(d, *, transparent=True):
    """Disposable test network, with independent reference chains and routes."""
    require_private_network()
    runtime = prepare(d, current_package(), True)
    if transparent:
        enable_transparent_sockets(d)
    execute("ip", "link", "set", "lo", "up")
    peer = start_peer()
    try:
        xt = system_tools(d)
        xt("-t", "mangle", "-N", "OTHER_MODULE")
        xt("-t", "mangle", "-A", "OUTPUT", "-j", "OTHER_MODULE")
        xt("-t", "nat", "-N", "UNRELATED")
        xt("-t", "raw", "-N", "UNRELATED_RAW")
        xt("-t", "filter", "-N", "OTHER_FILTER")
        xt("-t", "filter", "-A", "OUTPUT", "-j", "OTHER_FILTER")
        execute(
            "ip",
            "-4",
            "rule",
            "add",
            "pref",
            "14001",
            "fwmark",
            "0x1101/0xffff",
            "lookup",
            "17893",
        )

        def xt6(*args):
            return execute("chroot", d, "/system/bin/ip6tables", *args)

        v6 = (
            sp.run(
                ["chroot", d, "/system/bin/ip6tables", "-t", "mangle", "-S"],
                capture_output=True,
                timeout=10,
            ).returncode
            == 0
        )
        if os.environ.get("CFR_XTABLES") == "nft":
            assert v6
        if v6:
            xt6("-t", "mangle", "-N", "OTHER_V6")
        filter6 = (
            sp.run(
                ["chroot", d, "/system/bin/ip6tables", "-t", "filter", "-S"],
                capture_output=True,
                timeout=10,
            ).returncode
            == 0
        )
        if filter6:
            xt6("-t", "filter", "-N", "OTHER_FILTER6")
            xt6("-t", "filter", "-A", "OUTPUT", "-j", "OTHER_FILTER6")

        def snapshot():
            return [xt("-t", tab, "-S") for tab in ("mangle", "nat", "filter")] + [
                execute("ip", "-4", "rule", "show"),
                execute("ip", "-4", "route", "show", "table", "all"),
                execute("ip", "-6", "rule", "show"),
                execute("ip", "-6", "route", "show", "table", "all"),
                xt6("-t", "mangle", "-S") if v6 else "",
                xt6("-t", "filter", "-S") if filter6 else "",
                xt("-t", "raw", "-S"),
            ]

        yield runtime, snapshot, v6, xt, xt6
    finally:
        peer.terminate()
        peer.wait(timeout=5)


@contextmanager
def without_extensions(d, *names):
    # Only the copied userspace plugins in this test's disposable chroot.
    plugins = d / "usr/lib/x86_64-linux-gnu/xtables"
    hidden = []
    try:
        for name in names:
            file = plugins / f"libxt_{name}.so"
            hidden.append((file.rename(file.with_suffix(".off")), file))
        yield
    finally:
        for tmp, original in hidden:
            tmp.rename(original)


def direct_local(address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(family, kind) as server:
            server.settimeout(3)
            server.bind((address, 0))
            if kind == socket.SOCK_STREAM:
                server.listen()
            os.seteuid(selected)
            try:
                client = socket.socket(family, kind)
            finally:
                os.seteuid(0)
            with client:
                client.settimeout(3)
                client.connect(server.getsockname())
                client.sendall(b"local")
                if kind == socket.SOCK_STREAM:
                    conn, sender = server.accept()
                    with conn:
                        conn.settimeout(3)
                        assert conn.recv(5, socket.MSG_WAITALL) == b"local"
                else:
                    body, sender = server.recvfrom(16)
                    assert body == b"local"
                assert sender == client.getsockname(), (sender, client.getsockname())


def direct_broadcast():
    os.seteuid(selected)
    try:
        client = socket.socket(type=socket.SOCK_DGRAM)
    finally:
        os.seteuid(0)
    with client:
        client.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        client.settimeout(3)
        client.sendto(b"broadcast", ("198.18.0.255", 32002))
        body, peer = client.recvfrom(32)
        assert peer == ("198.18.0.2", 32002)
        assert body == struct.pack("!H", client.getsockname()[1]) + b"broadcast"


def check_local_paths(run, v6):
    # Both addresses arrive AFTER capture. A snapshot of local IPs would
    # become stale as soon as the user switches networks.
    before = run("inspect")["hits"]
    for address in ["198.19.11.11"] + (["2001:db8:55::11"] if v6 else []):
        spec = [address + ("/128" if ":" in address else "/32"), "dev", "app0"]
        execute("ip", "addr", "add", *spec, *(["nodad"] if ":" in address else []))
        try:
            direct_local(address)
        finally:
            execute("ip", "addr", "del", *spec)
    direct_broadcast()
    assert run("inspect")["hits"] == before


def inspect_fault(d, run, command):
    # Inject the fault while inspect holds network.lock so the route watcher
    # cannot repair it before manual verification.
    fault = d / "run/inspect-fault"
    fault.write_text("/system/bin/" + command + "\n")
    try:
        return run("inspect", fail=True)["error"]
    finally:
        fault.unlink()


def check_local_priority(d, run):
    # Only inside the private network. Keep local delivery working at
    # priority 10 so the control socket remains reachable during the fault.
    assert os.getpid() == 1
    rule = ("ip", "-4", "rule")
    execute(*rule, "add", "pref", "10", "lookup", "local")
    try:
        try:
            error = inspect_fault(d, run, "ip -4 rule del pref 0 lookup local")
            assert "本机路由表" in error and "已结束接管" in error, error
            assert "本机路由表" in run("start", fail=True)["error"]
            assert "capture" not in run("status")
            request(selected, False, False)
        finally:
            execute(*rule, "add", "pref", "0", "lookup", "local")
    finally:
        execute(*rule, "del", "pref", "10", "lookup", "local")
    assert run("start")["capture"]["count"] == 1
    request(selected, True, False)
    print("PASS lost local priority detaches, refuses new capture, then recovers")


# A usable proxy is required for device DNS, even if the current data policy is DIRECT.
direct_nodes = nodes + "proxy-groups: [{name: PROXY, type: select, proxies: [DIRECT, A]}]\n"


def tether_test(d, runtime, save_plan, plan, snapshot):
    from recovery_test import wait_until

    run, _, _, _, home, _, _ = runtime
    # Android 12 can expose only "cmd device_config", without the wrapper.
    for tool in ("settings", "cmd-device_config"):
        script = d / "system/bin" / tool
        script.write_text(
            """#!/bin/sh
case "$1" in
  get) if [ -f /run/$3 ]; then read value < /run/$3; echo "$value"; else echo null; fi ;;
  put)
    if [ "$4" = 1 ] && [ -f /run/start-ap ]; then
      ip -4 rule add pref 21000 iif ap0 lookup main || exit 1
    fi
    if [ "$4" = 0 ] && [ -f /run/reject-restore ]; then exit 1; fi
    echo "$4" > /run/$3 ;;
  delete) /bin/rm -f /run/$3 ;;
esac
"""
        )
        script.chmod(0o755)
    hw = d / "run/tether_offload_disabled"
    bpf = d / "run/override_tether_enable_bpf_offload"
    hw.write_text("0\n")
    wifi = d / "run/home-wifi"
    fail_wifi = d / "run/fail-wifi"
    dumpsys = d / "system/bin/dumpsys"
    dumpsys.write_text(
        """#!/bin/sh
if [ -f /run/fail-wifi ]; then /bin/rm /run/fail-wifi; exit 1; fi
if [ "$1" = wifi ] && [ -f /run/home-wifi ]; then
  echo 'mWifiInfo SSID: "Home", Supplicant state: COMPLETED'
else
  echo 'mWifiInfo SSID: <unknown ssid>, Supplicant state: DISCONNECTED'
fi
"""
    )
    dumpsys.chmod(0o755)
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
    with sp.Popen(
        ["unshare", "--net", "sh", "-c", "echo ready; read finish"],
        stdin=sp.PIPE,
        stdout=sp.PIPE,
    ) as client:
        assert client.stdout.readline() == b"ready\n"
        ns = ["nsenter", "-t", str(client.pid), "-n"]
        execute("ip", "link", "add", "ap0", "type", "veth", "peer", "name", "client0")
        execute("ip", "link", "set", "client0", "netns", str(client.pid))
        execute("ip", "addr", "add", "192.168.66.1/24", "dev", "ap0")
        execute("ip", "link", "set", "ap0", "addrgenmode", "none")
        execute("ip", "link", "set", "ap0", "up")
        execute(*ns, "ip", "addr", "add", "192.168.66.2/24", "dev", "client0")
        execute(*ns, "ip", "link", "set", "client0", "up")
        execute(*ns, "ip", "route", "add", "default", "via", "192.168.66.1")
        # The echo probe compares source ports. Keep the client's range separate from the proxy's.
        execute(*ns, "sh", "-c", "echo 20000 27999 > /proc/sys/net/ipv4/ip_local_port_range")

        def probe(code):
            sp.run(
                [*ns, sys.executable, "-B", "-c", "from network_test import exchange, request, socket; " + code],
                cwd=ROOT / "tools",
                check=True,
                timeout=12,
            )

        initial = snapshot()
        shared = {**plan, "tether": True, "wifiPause": ["Home"]}
        save_plan(shared)
        run("start")
        assert hw.read_text() == "1\n" and bpf.read_text() == "false\n"
        probe("request(0, False, False)")
        # Start sharing after the repair has already resolved its interfaces.
        start_ap = d / "run/start-ap"
        start_ap.touch()
        execute("ip", "-4", "rule", "del", "pref", "9000", "lookup", "17892")
        event = home / "route-event.json"
        wait_until(lambda: event.exists() and json.loads(event.read_bytes())["repaired"])
        start_ap.unlink()
        journal = home / "capture.json"
        wait_until(lambda: json.loads(journal.read_bytes())["Target"]["tether"]["interfaces"] == ["ap0"])
        print("PASS hotspot change during repair survives the successful rebuild")
        probe("request(0, True, True); request(0, False, False, '192.168.20.2')")
        with socket.socket() as phone:
            phone.settimeout(3)
            phone.bind(("198.18.0.1", 0))
            phone.listen()
            probe(f"socket.create_connection({phone.getsockname()}, 3).close()")
            conn, sender = phone.accept()
            conn.close()
            assert sender[0] == "192.168.66.2"
        # Keep ap0 and its netd rule live while the phone joins and leaves Home.
        save_plan({
            **shared, "enabled": False, "dns": "fake-ip", "rejectIpv6": True,
            "wifiOnly": True, "wifiPause": ["Office"],
        })
        check_fake = "assert exchange(0, socket.SOCK_DGRAM, 53, hosts=True)[0].startswith('198.19.')"
        probe(check_fake)
        address = ["192.0.2.42/32", "dev", "wlan0"]
        for retry in (False, True):
            if retry:
                # Force a failed repair with no journal left during backoff.
                busy = ["pref", "9000", "lookup", "main"]
                execute("ip", "-4", "rule", "add", *busy)
                execute("ip", "-4", "rule", "del", "pref", "9000", "lookup", "17892")
                wait_until(lambda: event.exists() and not json.loads(event.read_bytes())["ok"])
                assert not journal.exists()
            wifi.touch()
            execute("ip", "addr", "add", *address)
            if retry:
                execute("ip", "-4", "rule", "del", *busy)
            wait_until(lambda: (home / "paused").exists())
            paused = run("status")
            assert paused["wifiPaused"] and "capture" not in paused
            tables = snapshot()
            assert tables[0] == initial[0] and tables[7:] == initial[7:]
            assert hw.read_text() == "0\n" and not bpf.exists()
            probe("request(0, False, False)")
            if not retry:
                fail_wifi.touch()
                extra = ["192.0.2.43/32", "dev", "wlan0"]
                execute("ip", "addr", "add", *extra)
                wait_until(lambda: not fail_wifi.exists())
                assert run("status")["wifiPaused"]
                execute("ip", "addr", "del", *extra)
            wifi.unlink()
            execute("ip", "addr", "del", *address)
            wait_until(lambda: not (home / "paused").exists())
            assert hw.read_text() == "1\n" and bpf.read_text() == "false\n"
            assert run("inspect")["capture"]["rejectIpv6"]
            probe("request(0, True, True)")
            probe(check_fake)
        # Only the supervisor's read succeeds when Wi-Fi becomes ready during startup.
        run("stop")
        wifi.touch()
        fail_wifi.touch()
        run("start")
        wait_until(lambda: (home / "paused").exists())
        assert run("status")["wifiPaused"] and not journal.exists()
        assert run("resume")["capture"]["rejectIpv6"]
        run("pause")
        wifi.unlink()
        execute("ip", "addr", "add", *address)
        time.sleep(2)
        assert run("status")["paused"] and not journal.exists()
        execute("ip", "addr", "del", *address)
        run("resume")
        print("PASS Wi-Fi pause restores tether offload and respects manual pause")
        save_plan({**shared, "dns": "system"})
        probe("request(0, True, False)")
        bpf.write_text("true\n")
        save_plan(plan)
        assert hw.read_text() == "0\n" and bpf.read_text() == "true\n"
        bpf.unlink()
        execute("ip", "-4", "rule", "del", "pref", "21000", "iif", "ap0", "lookup", "main")
        save_plan(shared)
        reject = d / "run/reject-restore"
        reject.touch()
        run("stop")
        assert snapshot() == initial and hw.read_text() == "1\n" and not bpf.exists()
        assert not journal.exists()
        reject.unlink()
        hw.write_text("0\n")
        print("PASS user offload change preserved, failed settings write does not block BPF restore or stop")
        run("start")
        crash_without_panel(home, "supervisor", snapshot, initial)
        assert hw.read_text() == "0\n" and not bpf.exists()
        run("stop")
    print("PASS tether TCP/UDP, device DNS, local bypass, offload and crash cleanup")


def test(d):
    with isolated(d, transparent=False) as (runtime, snapshot, v6, xt, xt6):
        run, send, launch, mod, home, prefix, env = runtime
        initial = snapshot()
        apps = run("apps")["apps"]
        assert len(apps) == 5 and sum(bool(a.get("shared")) for a in apps) == 2
        assert [a["package"] for a in apps if a.get("system")] == ["test.system.app"]
        chosen = next(a for a in apps if a["package"] == app["package"])
        assert chosen["uid"] == selected
        assert snapshot() == initial
        print(
            "PASS app discovery with core off, user/system, shared and work UID handling"
        )
        plan = {
            "network": "apps",
            "enabled": True,
            "mode": "include",
            "allow": [app["package"]],
            "deny": ["test.concord.control"],
            "dns": app["dns"],
        }
        direct = {**plan, "network": "loopback"}

        def save_plan(p, fail=False):
            return send("access", json.dumps(p), fail=fail)

        fresh = send("import", direct_nodes)["access"]
        assert fresh["network"] == "apps" and fresh["rejectIpv6"]
        assert save_plan(plan)["access"] == plan
        request(selected, False, False)
        failure = run("start", fail=True)
        assert "端口未就绪" in failure["error"], failure
        assert not (home / "capture.json").exists() and snapshot() == initial, (
            snapshot(),
            initial,
        )
        assert not run("status")["running"] and not run("status")["enabled"]
        assert "11053" not in execute("ss", "-lnut")
        print(
            "PASS unsupported transparent sockets leave status, listeners and rules clean",
            flush=True,
        )
        enable_transparent_sockets(d)
        save_plan(direct)
        launch(mod / "bridge.sh", "start")
        # Reproduce a kernel without xt_addrtype in the disposable chroot.
        # The same module must work with system DNS, never weaken DNS isolation.
        with without_extensions(d, "addrtype"):
            system = {**plan, "dns": "system"}
            if v6:
                system["ipv6"] = True
            assert save_plan(system)["capture"]["count"] == 1
            request(selected, True, False)
            request(other, False, False)
            if v6:
                request6(selected, True)
                request6(other, False)
            check_local_paths(run, v6)
            check_local_priority(d, run)
            save_plan(direct)
            assert snapshot() == initial
        print("PASS no addrtype, new local addresses, directed broadcast")
        with without_extensions(d, "CT", "addrtype"):
            assert save_plan(plan)["capture"]["count"] == 1
            request(selected, True, True)
            request(other, False, True)
            save_plan(direct)
            assert snapshot() == initial
        print("PASS device DNS without CT zones or addrtype")
        reject = {**plan, "rejectIpv6": True}
        save_plan({**reject, "ipv6": True}, fail=True)
        if initial[-2]:  # ip6tables filter
            assert save_plan(reject)["capture"]["rejectIpv6"]
            reject6(selected)
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                assert exchange(selected, kind, 53, "2001:db8:20::2")[0] == "192.0.2.37"
            request6(other, False)
            request6(selected, False, "fd00:20::2")
            request(selected, True, True)
            save_plan({**reject, "allow": ["test.concord.control"]})
            assert run("inspect")["capture"]["rejectIpv6"]
            reject6(other)
            request6(selected, False)
            save_plan(direct)
            assert snapshot() == initial
            print("PASS immediate IPv6 rejection follows the UID list and preserves local traffic")
        request6(selected, False)
        dual = {**plan, "ipv6": True}
        if v6:
            try:
                dualState = save_plan(dual)
                assert (
                    dualState["capture"]["ipv6"] and dualState["capture"]["count"] == 1
                )
                request6(selected, True)
                request6(other, False)
                request6(selected, False, "fd00:20::2")
                request6(0, False)
                request(selected, True, True)
                h = run("inspect")["hits"]
                assert (
                    h["tcp6"] > 0
                    and h["udp6"] > 0
                    and h["tcp"] > h["tcp6"]
                    and h["udp"] > h["udp6"]
                ), h
                assert (
                    save_plan(
                        {**dual, "allow": [app["package"], "test.concord.control"]}
                    )["capture"]["count"]
                    == 2
                )
                request6(other, True)
                save_plan(direct)
                request6(selected, False)
                assert snapshot() == initial, (snapshot(), initial)
                print(
                    "PASS dual-stack forwarding, owner scope, ULA exemption, hot update and rollback"
                )
            except Exception:
                print(execute("ss", "-lnptu"), flush=True)
                print(xt6("-t", "mangle", "-n", "-v", "-x", "-L"), flush=True)
                raise
        else:
            save_plan(plan)
            error = save_plan(dual, True)
            assert "IPv6" in error["error"] and run("status")["access"] == plan, error
            request(selected, True, True)
            save_plan(direct)
            assert snapshot() == initial
            print("PASS unavailable IPv6 firewall restores IPv4 scope")
        execute(
            "ip", "-4", "route", "add", "192.0.2.1/32", "dev", "app0", "table", "17311"
        )
        execute(
            "ip",
            "-4",
            "rule",
            "add",
            "pref",
            "8999",
            "to",
            "192.0.2.1/32",
            "lookup",
            "17311",
        )
        conflict = snapshot()
        assert "优先级" in save_plan(plan, True)["error"]
        assert snapshot() == conflict and run("status")["access"] == direct
        execute(
            "ip",
            "-4",
            "rule",
            "del",
            "pref",
            "8999",
            "to",
            "192.0.2.1/32",
            "lookup",
            "17311",
        )
        execute(
            "ip", "-4", "route", "del", "192.0.2.1/32", "dev", "app0", "table", "17311"
        )
        print("PASS real kernel lookup rejects a shadowing high priority route")
        execute("ip", "-4", "rule", "add", "pref", "9000", "lookup", "17893")
        conflict = snapshot()
        assert "占用" in save_plan(plan, True)["error"]
        assert snapshot() == conflict and run("status")["access"] == direct
        execute("ip", "-4", "rule", "del", "pref", "9000", "lookup", "17893")
        save_plan({**plan, "uid": other}, True)
        with socket.socket(type=socket.SOCK_DGRAM) as holder:
            holder.bind(("127.0.0.1", 17892))
            assert "未就绪" in save_plan(plan, True)["error"]
            assert holder.getsockname()[1] == 17892
        assert snapshot() == initial
        assert "capture" not in run("probe")
        print(
            "PASS conflicting policy, untrusted UID input and UDP-only port conflict"
        )
        s = save_plan(plan)
        info = {"count": 1, "dns": app["dns"]}
        assert s["capture"] == info
        try:
            records = snapshot()
            assert save_plan(plan)["capture"] == info
            assert records == snapshot()
            assert not any(run("inspect")["hits"].values())
            request(selected, True, True)
            upstream(selected)
            upstream(other)
            print(
                "PASS TCP/UDP DNS to another resolver for both UIDs"
            )
            hits = run("inspect")["hits"]
            assert hits["tcp"] > 0 and hits["udp"] > 0 and hits["dns"] >= 2, hits
            request(other, False, True)
            request(selected, False, True, "192.168.20.2")
            request(0, False, True)
            after = run("inspect")["hits"]
            assert after["dns"] > hits["dns"] and after["udp"] == hits["udp"], (
                hits,
                after,
            )
            print("PASS counters, repeated enable, LAN and root bypass")
            request(selected, True, False, "198.18.23.2")
            print("PASS tun0 keeps VPN DNS while application data is forwarded")
            for first, second, port in [
                (selected, other, 24753),
                (other, selected, 24754),
            ]:
                reused_dns(first, port, True)
                reused_dns(second, port, True)
                reused_dns(first, port, True)
            print(
                "PASS identical UDP DNS tuple, selected and control UIDs in both orders"
            )
            assert send("import", nodes)["capture"] == info
            assert (
                send("choose", json.dumps({"group": "PROXY", "name": "B"}))["group"][
                    "now"
                ]
                == "B"
            )
            assert run("groups")["order"] == ["PROXY", "GLOBAL"]
            fake = {**plan, "enabled": False, "dns": "fake-ip", "rejectIpv6": True}
            save_plan(fake)
            ip, _ = exchange(0, socket.SOCK_DGRAM, 53, hosts=True)
            assert ip.startswith("198.19."), ip
            reject6(selected)
            assert exchange(selected, socket.SOCK_DGRAM, 53, "2001:db8:20::2", hosts=True)[0] == ip
            for uid in (0, selected):
                assert exchange(uid, socket.SOCK_STREAM, 32001, ip, node=True)[0] == "node-B"
            # UDP needs a real address at the SOCKS relay. Keep the original
            # fake answer while giving the offline core a local hosts record.
            save_plan({**fake, "filter": {"hosts": "198.18.0.2 host-test.invalid"}})
            for uid in (0, selected):
                assert exchange(uid, socket.SOCK_DGRAM, 32001, ip, node=True)[0] == "node-B"
            assert run("inspect")["capture"]["dns"] == "fake-ip"
            save_plan(plan)
            print("PASS fake-ip TTL, system and app TCP/UDP through SOCKS across reload")
            send("choose", json.dumps({"group": "bad", "name": "A"}), fail=True)
            assert send("mode", "direct")["mode"] == "direct"
            request(selected, True, True)
            assert send("mode", "global")["mode"] == "global"
            request(selected, True, True, node=True)
            assert send("mode", "rule")["mode"] == "rule"
            print("PASS live group choices, direct, global, rule and global exit route")
            request(selected, True, True, node=True)
            original = core_pid(home)
            save_plan({**plan, "filter": {"noWifi": True}})
            with handoff_path() as switch:
                for wifi in (True, False) * 6:
                    switch(wifi)
                    request(selected, not wifi, not wifi, node=not wifi, quiet=True)
                    request(other, False, not wifi, quiet=True)
                    reused_dns(selected, 24755, not wifi)
                    reused_dns(other, 24755, not wifi)
            assert core_pid(home) == original
            save_plan(plan)
            request(selected, True, True, node=True)
            print(
                "PASS same endpoint moves between wlan0 and rmnet_data0, "
                "6 rounds of selected TCP/UDP and DNS handoff, control direct"
            )
            send("import", "proxies: []", fail=True)
            assert run("inspect")["group"]["now"] == "B"
            assert run("rollback")["group"]["now"] == "DIRECT"
            request(selected, True, True)
            print(
                "PASS real node selection, SOCKS CONNECT and UDP ASSOCIATE, rejected update and rollback"
            )
        except Exception:
            print(execute("ss", "-lnptu"))
            for tab in ["mangle", "nat", "raw"]:
                for line in xt("-t", tab, "-nvxL").splitlines():
                    if "TPROXY" in line or "REDIRECT" in line:
                        print(line)
            raise
        injected = send("import", nodes)
        send("choose", json.dumps({"group": "PROXY", "name": "B"}))
        request(selected, True, True, node=True)
        rule_page = send("rules", "{}")
        rule = {"type": "IP-CIDR", "value": "198.18.0.2/32", "target": "DIRECT"}
        action = {
            "id": injected["active"],
            "revision": rule_page["revision"],
            "custom": [rule],
        }
        send("override", json.dumps(action))
        request(selected, True, True, node=False)
        send("override", json.dumps(action), fail=True)
        run("rollback")
        request(selected, True, True, node=True)
        send("import", direct_nodes)
        request(selected, True, True)
        print(
            "PASS user rule changes live TCP/UDP exit from node B to DIRECT, rollback restores node B"
        )
        original = core_pid(home)
        paused = run("pause")
        assert paused["paused"] and paused["running"] and snapshot() == initial
        request(selected, False, False)
        assert save_plan(plan)["paused"] and snapshot() == initial
        assert run("resume")["capture"] == info and core_pid(home) == original
        assert run("reload")["capture"] == info
        assert run("flush-dns")["running"]
        request(selected, True, True)
        assert run("restore")["capture"] == info and core_pid(home) == original
        for bad in [
            {"cidrs": "198.18.0.2/24"},
            {"cidrs": "0.0.0.0/0 -j DROP"},
            {"hosts": "1.1.1.1 cfr-probe.invalid"},
            {"secondary": "127.0.0.1"},
        ]:
            save_plan({**plan, "filter": bad}, True)
            assert run("status")["access"] == plan
        check_reserved_ports(selected, False)
        for key, skip_subnet, via_subnet in [("noWifi", 21, 22), ("noMobile", 22, 21)]:
            p = {**plan, "filter": {key: True, "skipIke": True, "skipQuic": True}}
            assert save_plan(p)["access"] == p
            request(selected, False, False, f"198.18.{skip_subnet}.2")
            request(selected, True, True, f"198.18.{via_subnet}.2")
            check_reserved_ports(selected, True)
            # Reuse the UDP flow across the two listener replacements.
            path, _ = exchange(selected, socket.SOCK_DGRAM, 32001, source_port=24758)
            assert path == "forwarded"
        print(
            "PASS simulated wlan0/rmnet_data0 route split and UDP 443/500/4500 bypass, TCP unaffected"
        )
        bypass = {
            **plan,
            "filter": {
                "cidrs": "198.18.0.0/24",
                "skipIke": True,
                "skipQuic": True,
                "noWifi": True,
                "noMobile": True,
            },
        }
        assert save_plan(bypass)["access"] == bypass
        request(selected, False, True)
        reused_dns(selected, 24759, True)
        custom = {
            **plan,
            "filter": {
                "tcpOnly": True,
                "hosts": "192.0.2.59 host-test.invalid",
            },
        }
        assert save_plan(custom)["access"] == custom
        request(selected, True, True, tcp_only=True, hosts=True)
        answer, _ = exchange(selected, socket.SOCK_DGRAM, 53, hosts=True, source_port=24759)
        assert answer == "192.0.2.59"
        assert run("inspect")["hits"]["udp"] == 0
        assert save_plan(plan)["capture"] == info
        assert core_pid(home) == original
        print(
            "PASS pause and resume, reload and rebuild, DNS cache call, CIDR bypass, TCP-only, custom hosts"
        )
        both = {**plan, "allow": ["test.concord.one", "test.concord.control"]}
        reused_dns(other, 24756, True)
        assert save_plan(both)["capture"]["count"] == 2
        reused_dns(other, 24756, True)
        request(selected, True, True)
        request(other, True, True)
        excluded = save_plan({**both, "mode": "exclude"})["capture"]
        assert excluded == {"users": [0], "excluded": 1, "dns": app["dns"]}
        reused_dns(other, 24756, True)
        request(other, False, True)
        request(selected, True, True)
        whole = save_plan({**both, "enabled": False})["capture"]
        assert whole == {"users": [0], "excluded": 0, "dns": app["dns"]}
        request(10103, True, True)
        request(19999, True, True)
        request(other, True, True)
        request(selected, True, True)
        request(0, False, True)
        shared = save_plan({**both, "allow": ["test.shared.one", "test.shared.two", "test.deleted"]})
        assert shared["capture"] == {**info, "missing": ["test.deleted"]}
        request(10103, True, True)
        request(selected, False, True)
        assert core_pid(home) == original
        print("PASS multi-select, exclusions, all eligible, core stayed live")
        assert save_plan({**plan, "allow": []})["capture"]["count"] == 0
        request(selected, False, True)
        assert run("inspect")["hits"]["dns"] > 0
        assert "capture" not in save_plan({**plan, "allow": [], "dns":"system"})
        assert snapshot() == initial
        request(selected, False, False)
        assert "capture" not in save_plan(direct)
        assert save_plan({**plan, "dns": ""})["capture"]["count"] == 1
        request(selected, True, False)
        assert run("inspect")["hits"]["dns"] == 0
        send("import", nodes)
        send("choose", json.dumps({"group": "PROXY", "name": "B"}))
        request(selected, True, False, node=True)
        crash_without_panel(home, "core", snapshot, initial)
        # Simulate an upgrade taking more than two minutes to unlock profiles.
        getprop = d / "system/bin/getprop"
        getprop.write_text(
            """#!/bin/sh
read n < /run/waits
echo $((n + 1)) > /run/waits
[ "$n" -ge 121 ] && echo 1
"""
        )
        getprop.chmod(0o755)
        waits = d / "run/waits"
        waits.write_text("0\n")
        launch("-c", 'sleep() { :; }; . "$0"', mod / "service.sh")
        assert waits.read_text() == "122\n"
        getprop.unlink()
        assert run("status")["capture"]["count"] == 1
        request(selected, True, False, node=True)
        request(other, False, False)
        print(
            "PASS unattended core cleanup, DNS opt-out, boot restores node B and scope"
        )
        save_plan(plan)
        # Simulate a connectivity manager removing a module rule. The verifier
        # should release everything it still owns and avoid unrelated entries.
        error = inspect_fault(d, run, "ip -4 rule del pref 9000 lookup 17892")
        assert "已结束接管" in error
        broken = run("status")
        assert (
            "capture" not in broken and broken["networkFault"] and broken["canReapply"]
        )
        assert snapshot() == initial
        assert run("start")["capture"] == info
        assert "networkFault" not in run("status")
        request(selected, True, True, node=True)
        print("PASS missing policy detected, precise restoration and reapplication")
        session = json.loads((home / "capture.json").read_bytes())
        assert session["Target"]["dns"] == "device" and session["Count"] == 15
        error = inspect_fault(
            d, run, "iptables -t mangle -D OUTPUT -p udp --dport 53 "
            f"-m mark --mark 0x0/0xf000000 -j CFR_{session['ID']}_D",
        )
        assert "已结束接管" in error
        assert run("status")["canReapply"] and snapshot() == initial
        assert run("restore")["capture"] == info
        reused_dns(selected, 24757, True)
        reused_dns(other, 24757, True)
        print(
            "PASS missing DNS hook detected, all rules restored for both UIDs"
        )
        crash_without_panel(home, "supervisor", snapshot, initial)
        launch(mod / "bridge.sh", "start")
        request(selected, True, True, node=True)
        request(other, False, True)
        print("PASS unattended supervisor cleanup and restart on node B")
        send("import", direct_nodes)
        save_plan(plan)
        assert not run("stop")["running"]
        assert snapshot() == initial
        custom_ports = {"mixed": 28931, "api": 28932, "tproxy": 28933, "dns": 28934}
        assert (
            send("preferences", json.dumps({"ports": custom_ports}))["settings"][
                "ports"
            ]
            == custom_ports
        )
        launch(mod / "bridge.sh", "start")
        assert run("inspect")["capture"] == info
        request(selected, True, True)
        assert run("restart")["capture"] == info
        request(selected, True, True)
        assert not run("stop")["running"] and snapshot() == initial
        print("PASS custom TProxy and DNS ports across restart and teardown")
        sp.run(
            [*prefix, mod / "service.sh"],
            env=env,
            check=True,
            capture_output=True,
            timeout=10,
        )
        state = run("status")
        assert "capture" not in state and not state["running"] and not state["enabled"]
        print("PASS exact network restoration")
        with without_extensions(d, "addrtype"):
            tether_test(d, runtime, save_plan, plan, snapshot)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        with tempfile.TemporaryDirectory() as tmp:
            enter(tmp)
    elif sys.argv[1] == "peer":
        require_private_network(peer=True)
        print("wait", flush=True)
        assert input() == "start"
        serve()
    elif len(sys.argv) == 3 and sys.argv[1] == "inside":
        test(Path(sys.argv[2]))
    else:
        raise SystemExit("usage: python3 -B -u tools/network_test.py")
