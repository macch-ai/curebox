#!/usr/bin/env python3
"""Privileged, single-client DHCP helper for an isolated CureBox station LAN."""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Optional


MAGIC_COOKIE = b"\x63\x82\x53\x63"
BOOT_REQUEST = 1
BOOT_REPLY = 2
DHCP_DISCOVER = 1
DHCP_OFFER = 2
DHCP_REQUEST = 3
DHCP_ACK = 5
DHCP_NAK = 6
IP_BOUND_IF_DARWIN = 25
HEADER = struct.Struct("!BBBBIHH4s4s4s4s16s64s128s")
DARWIN_INTERFACE_PATTERN = re.compile(r"^en[0-9]+$")
LINUX_INTERFACE_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
STOP = threading.Event()


def ip_bytes(value: str) -> bytes:
    return ipaddress.IPv4Address(value).packed


def parse_options(data: bytes) -> dict[int, bytes]:
    options: dict[int, bytes] = {}
    index = 0
    while index < len(data):
        code = data[index]
        index += 1
        if code == 0:
            continue
        if code == 255 or index >= len(data):
            break
        length = data[index]
        index += 1
        if index + length > len(data):
            break
        options[code] = data[index : index + length]
        index += length
    return options


def option(code: int, value: bytes) -> bytes:
    return bytes((code, len(value))) + value


def mac_text(chaddr: bytes, length: int) -> str:
    return ":".join(f"{byte:02x}" for byte in chaddr[:length])


def make_reply(request: tuple, message_type: int, server_ip: str, client_ip: str) -> bytes:
    (
        _op,
        htype,
        hlen,
        hops,
        xid,
        secs,
        flags,
        _ciaddr,
        _yiaddr,
        _siaddr,
        giaddr,
        chaddr,
        _sname,
        _boot_file,
    ) = request
    header = HEADER.pack(
        BOOT_REPLY,
        htype,
        hlen,
        hops,
        xid,
        secs,
        flags,
        b"\x00" * 4,
        ip_bytes(client_ip),
        ip_bytes(server_ip),
        giaddr,
        chaddr,
        b"\x00" * 64,
        b"\x00" * 128,
    )
    lease_seconds = 3600
    # Deliberately omit router (3) and DNS (6). This is a link-only lease.
    options = b"".join(
        (
            option(53, bytes((message_type,))),
            option(54, ip_bytes(server_ip)),
            option(51, struct.pack("!I", lease_seconds)),
            option(1, ip_bytes("255.255.255.0")),
            option(58, struct.pack("!I", lease_seconds // 2)),
            option(59, struct.pack("!I", lease_seconds * 7 // 8)),
            b"\xff",
        )
    )
    return (header + MAGIC_COOKIE + options).ljust(300, b"\x00")


def run_command(command: list[str]) -> str:
    result = subprocess.run(
        command,
        check=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    return result.stdout


def ip_command() -> str:
    command = shutil.which("ip")
    if not command:
        raise RuntimeError("ip-command-missing")
    return command


def validate_interface(interface: str) -> None:
    if sys.platform == "darwin":
        if not DARWIN_INTERFACE_PATTERN.fullmatch(interface):
            raise RuntimeError("unsupported-interface")
        run_command(["/sbin/ifconfig", interface])
        return
    if sys.platform.startswith("linux"):
        if not LINUX_INTERFACE_PATTERN.fullmatch(interface):
            raise RuntimeError("unsupported-interface")
        interface_root = f"/sys/class/net/{interface}"
        try:
            with open(f"{interface_root}/type", encoding="ascii") as type_file:
                interface_type = type_file.read().strip()
        except OSError as error:
            raise RuntimeError("interface-not-found") from error
        if interface_type != "1" or os.path.isdir(f"{interface_root}/wireless") or interface == "lo":
            raise RuntimeError("interface-not-ethernet")
        return
    raise RuntimeError("unsupported-platform")


def forwarding_is_disabled() -> bool:
    if sys.platform == "darwin":
        ipv4 = run_command(["/usr/sbin/sysctl", "-n", "net.inet.ip.forwarding"]).strip()
        ipv6 = run_command(["/usr/sbin/sysctl", "-n", "net.inet6.ip6.forwarding"]).strip()
        return ipv4 == "0" and ipv6 == "0"
    if sys.platform.startswith("linux"):
        try:
            with open("/proc/sys/net/ipv4/ip_forward", encoding="ascii") as ipv4_file:
                ipv4 = ipv4_file.read().strip()
            with open("/proc/sys/net/ipv6/conf/all/forwarding", encoding="ascii") as ipv6_file:
                ipv6 = ipv6_file.read().strip()
            return ipv4 == "0" and ipv6 == "0"
        except OSError:
            return False
    return False


def install_station_address(interface: str, server_ip: str) -> bool:
    if sys.platform == "darwin":
        output = run_command(["/sbin/ifconfig", interface])
        if f"inet {server_ip} " in output:
            return False
        run_command(["/sbin/ifconfig", interface, "inet", server_ip, "netmask", "255.255.255.0", "alias"])
        return True
    command = ip_command()
    output = run_command([command, "-4", "-o", "address", "show", "dev", interface])
    if f" {server_ip}/24 " in output:
        return False
    run_command([command, "address", "add", f"{server_ip}/24", "dev", interface])
    return True


def remove_station_address(interface: str, server_ip: str) -> None:
    try:
        if sys.platform == "darwin":
            run_command(["/sbin/ifconfig", interface, "inet", server_ip, "-alias"])
        else:
            run_command([ip_command(), "address", "del", f"{server_ip}/24", "dev", interface])
    except (OSError, subprocess.SubprocessError):
        print("EVENT cleanup-address-failed", flush=True)


def owner_watchdog(owner_pid: int) -> None:
    while not STOP.wait(1):
        try:
            os.kill(owner_pid, 0)
        except ProcessLookupError:
            print("EVENT owner-exited", flush=True)
            STOP.set()
        except PermissionError:
            print("EVENT owner-check-denied", flush=True)
            STOP.set()


def configure_log(path: str, owner_uid: int, owner_gid: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    os.fchown(descriptor, owner_uid, owner_gid)
    os.dup2(descriptor, sys.stdout.fileno())
    os.dup2(descriptor, sys.stderr.fileno())
    os.close(descriptor)


def packet_policy_self_test() -> None:
    request = (
        BOOT_REQUEST,
        1,
        6,
        0,
        1,
        0,
        0,
        bytes(4),
        bytes(4),
        bytes(4),
        bytes(4),
        bytes((1, 2, 3, 4, 5, 6)) + bytes(10),
        bytes(64),
        bytes(128),
    )
    reply = make_reply(request, DHCP_OFFER, "192.168.77.3", "192.168.77.2")
    options = parse_options(reply[HEADER.size + len(MAGIC_COOKIE) :])
    if 3 in options or 6 in options or options.get(1) != bytes((255, 255, 255, 0)):
        raise RuntimeError("packet-policy-failed")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface")
    parser.add_argument("--server-ip", default="192.168.77.3")
    parser.add_argument("--client-ip", default="192.168.77.2")
    parser.add_argument("--owner-pid", type=int)
    parser.add_argument("--log-path")
    parser.add_argument("--log-uid", type=int)
    parser.add_argument("--log-gid", type=int)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        packet_policy_self_test()
        print("SELFTEST PASS packet-policy=link-only", flush=True)
        return 0
    if os.geteuid() != 0:
        print("ERROR privilege-required", flush=True)
        return 77
    if args.log_path:
        if args.log_uid is None or args.log_uid < 0 or args.log_gid is None or args.log_gid < 0:
            return 64
        try:
            configure_log(args.log_path, args.log_uid, args.log_gid)
        except OSError:
            return 73
    if not args.interface or args.owner_pid is None or args.owner_pid <= 1:
        print("ERROR invalid-owner", flush=True)
        return 64
    if args.server_ip != "192.168.77.3" or args.client_ip != "192.168.77.2":
        print("ERROR invalid-address-plan", flush=True)
        return 64

    try:
        validate_interface(args.interface)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"ERROR {error}", flush=True)
        return 64
    if not forwarding_is_disabled():
        print("ERROR host-forwarding-enabled", flush=True)
        return 78
    interface_index = socket.if_nametoindex(args.interface)
    added_address = install_station_address(args.interface, args.server_ip)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    if sys.platform == "darwin":
        sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF_DARWIN, interface_index)
    else:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, args.interface.encode("ascii") + b"\0")
    sock.settimeout(1)
    try:
        sock.bind(("", 67))
    except OSError as error:
        if added_address:
            remove_station_address(args.interface, args.server_ip)
        print(f"ERROR bind-failed errno={error.errno}", flush=True)
        return 98

    def stop(_signum: int, _frame: object) -> None:
        STOP.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    threading.Thread(target=owner_watchdog, args=(args.owner_pid,), daemon=True).start()
    print(
        f"READY interface={args.interface} server={args.server_ip} client={args.client_ip}",
        flush=True,
    )

    pinned_mac: Optional[str] = None
    try:
        while not STOP.is_set():
            if not forwarding_is_disabled():
                print("ERROR host-forwarding-enabled", flush=True)
                STOP.set()
                continue
            try:
                data, source = sock.recvfrom(4096)
            except socket.timeout:
                continue
            if len(data) < HEADER.size + 4:
                continue
            request = HEADER.unpack(data[: HEADER.size])
            if request[0] != BOOT_REQUEST or data[HEADER.size : HEADER.size + 4] != MAGIC_COOKIE:
                continue
            options = parse_options(data[HEADER.size + 4 :])
            raw_type = options.get(53, b"")
            if len(raw_type) != 1:
                continue
            message_type = raw_type[0]
            mac = mac_text(request[11], request[2])
            if pinned_mac is None and message_type == DHCP_DISCOVER:
                pinned_mac = mac
                print(f"EVENT client-pinned mac={mac}", flush=True)
            if pinned_mac != mac:
                print(f"EVENT client-refused mac={mac}", flush=True)
                continue

            if message_type == DHCP_DISCOVER:
                reply_type = DHCP_OFFER
            elif message_type == DHCP_REQUEST:
                requested = options.get(50)
                server_identifier = options.get(54)
                if requested not in (None, ip_bytes(args.client_ip)) or server_identifier not in (
                    None,
                    ip_bytes(args.server_ip),
                ):
                    reply_type = DHCP_NAK
                else:
                    reply_type = DHCP_ACK
            else:
                continue

            sock.sendto(
                make_reply(request, reply_type, args.server_ip, args.client_ip),
                ("255.255.255.255", 68),
            )
            if reply_type == DHCP_ACK:
                print(f"LEASED mac={mac} address={args.client_ip}", flush=True)
            else:
                print(f"EVENT reply type={reply_type} mac={mac}", flush=True)
    finally:
        sock.close()
        if added_address:
            remove_station_address(args.interface, args.server_ip)
        print("STOPPED", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
