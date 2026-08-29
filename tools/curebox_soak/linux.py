from __future__ import annotations

import hashlib
import grp
import ipaddress
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from .adapters import RuntimeHandle
from .models import Enrollment, INTERFACE_RE, SoakConfig
from .receipt import load_trusted_keys, verify_receipt
from .storage import append_jsonl, read_json, utc_now, write_json_atomic


BOX_IP = "192.168.77.2"
STATION_IP = "192.168.77.3"
BOX_NETWORK = "192.168.77.0/24"
RECEIPT_PATH = "/.well-known/curebox/v1/receipt"
REQUIRED_TOOLS = (
    "ip", "nft", "iptables", "tc", "dnsmasq", "tcpdump", "openssl", "python3", "zstd", "sysctl",
)
BLOCKED_IPV4 = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
)


class LinuxStationError(RuntimeError):
    pass


@dataclass(frozen=True)
class RuntimeNames:
    namespace: str
    host_veth: str
    namespace_veth: str
    nft_table: str
    firewall_chain: str
    transit_network: str
    host_transit_ip: str
    namespace_transit_ip: str

    @classmethod
    def for_run(cls, run_id: str) -> "RuntimeNames":
        token = hashlib.sha256(run_id.encode()).hexdigest()[:7]
        octet = 1 + int(token[:2], 16) % 250
        return cls(
            namespace=f"cbsoak-{token}",
            host_veth=f"cbh{token}",
            namespace_veth=f"cbn{token}",
            nft_table=f"curebox_soak_{token}",
            firewall_chain=f"CBSOAK_{token}",
            transit_network=f"10.203.{octet}.0/30",
            host_transit_ip=f"10.203.{octet}.1",
            namespace_transit_ip=f"10.203.{octet}.2",
        )

    def as_json(self) -> dict[str, str]:
        return {
            "namespace": self.namespace,
            "hostVeth": self.host_veth,
            "namespaceVeth": self.namespace_veth,
            "nftTable": self.nft_table,
            "firewallChain": self.firewall_chain,
            "transitNetwork": self.transit_network,
            "hostTransitIp": self.host_transit_ip,
            "namespaceTransitIp": self.namespace_transit_ip,
        }

    @classmethod
    def from_json(cls, value: dict[str, Any]) -> "RuntimeNames":
        return cls(
            namespace=str(value["namespace"]),
            host_veth=str(value["hostVeth"]),
            namespace_veth=str(value["namespaceVeth"]),
            nft_table=str(value["nftTable"]),
            firewall_chain=str(value["firewallChain"]),
            transit_network=str(value["transitNetwork"]),
            host_transit_ip=str(value["hostTransitIp"]),
            namespace_transit_ip=str(value["namespaceTransitIp"]),
        )


class CommandRunner:
    def run(
        self,
        arguments: Sequence[str],
        *,
        check: bool = True,
        input_text: str | None = None,
        timeout: int = 15,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            list(arguments),
            check=check,
            capture_output=True,
            text=True,
            input=input_text,
            timeout=timeout,
        )

    def popen(
        self,
        arguments: Sequence[str],
        *,
        stdout: Any = subprocess.DEVNULL,
        stderr: Any = subprocess.DEVNULL,
        env: dict[str, str] | None = None,
    ) -> subprocess.Popen[Any]:
        return subprocess.Popen(list(arguments), stdout=stdout, stderr=stderr, env=env)


class LinuxStationAdapter:
    def __init__(
        self,
        repository_root: Path,
        runner: CommandRunner | None = None,
        *,
        allow_virtual_interfaces_for_tests: bool = False,
    ):
        self.repository_root = repository_root
        self.runner = runner or CommandRunner()
        self.allow_virtual_interfaces_for_tests = allow_virtual_interfaces_for_tests
        self._children: list[subprocess.Popen[Any]] = []

    def _tool(self, name: str) -> str:
        found = shutil.which(name)
        if not found:
            raise LinuxStationError(f"required-tool-missing:{name}")
        return found

    def _run(self, arguments: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        try:
            return self.runner.run(arguments, **kwargs)
        except subprocess.CalledProcessError as error:
            detail = (error.stderr or error.stdout or "").strip()
            raise LinuxStationError(f"command-failed:{arguments[0]}:{detail}") from error

    def _physical_ethernet(self) -> list[str]:
        root = Path("/sys/class/net")
        if not root.exists():
            return []
        found: list[str] = []
        for entry in sorted(root.iterdir()):
            name = entry.name
            try:
                resolved = entry.resolve()
                interface_type = (entry / "type").read_text().strip()
            except OSError:
                continue
            if (
                INTERFACE_RE.fullmatch(name)
                and interface_type == "1"
                and name != "lo"
                and (self.allow_virtual_interfaces_for_tests or "/virtual/" not in str(resolved))
                and not (entry / "wireless").exists()
            ):
                found.append(name)
        return found

    def _default_uplinks(self) -> list[str]:
        ip = shutil.which("ip")
        if not ip:
            return []
        result = self.runner.run([ip, "-j", "route", "show", "default"], check=False)
        if result.returncode != 0:
            return []
        try:
            routes = json.loads(result.stdout)
        except json.JSONDecodeError:
            return []
        return sorted({str(route["dev"]) for route in routes if isinstance(route, dict) and route.get("dev")})

    def _interface_details(self, names: Sequence[str]) -> dict[str, Any]:
        ip = shutil.which("ip")
        details: dict[str, Any] = {}
        for name in names:
            root = Path(f"/sys/class/net/{name}")
            addresses: list[str] = []
            if ip:
                result = self.runner.run([ip, "-j", "address", "show", "dev", name], check=False)
                try:
                    records = json.loads(result.stdout) if result.returncode == 0 else []
                    addresses = [
                        f"{item['local']}/{item['prefixlen']}"
                        for record in records if isinstance(record, dict)
                        for item in record.get("addr_info", []) if isinstance(item, dict) and item.get("local")
                    ]
                except (json.JSONDecodeError, KeyError):
                    addresses = []
            try:
                state = (root / "operstate").read_text().strip()
            except OSError:
                state = "unknown"
            details[name] = {
                "operationalState": state,
                "addresses": addresses,
                "enslaved": (root / "master").exists(),
            }
        return details

    @staticmethod
    def _routable_interface_addresses(addresses: Sequence[str]) -> list[str]:
        routable: list[str] = []
        for address in addresses:
            try:
                if ipaddress.ip_interface(address).ip.is_link_local:
                    continue
            except ValueError:
                pass
            routable.append(address)
        return routable

    @staticmethod
    def _effective_capabilities() -> dict[str, bool | None]:
        capabilities = {"CAP_NET_ADMIN": None, "CAP_NET_RAW": None, "CAP_SYS_ADMIN": None}
        try:
            status = Path("/proc/self/status").read_text(encoding="ascii")
            match = re.search(r"^CapEff:\s*([0-9a-fA-F]+)$", status, re.MULTILINE)
            if not match:
                return capabilities
            mask = int(match.group(1), 16)
            return {
                "CAP_NET_ADMIN": bool(mask & (1 << 12)),
                "CAP_NET_RAW": bool(mask & (1 << 13)),
                "CAP_SYS_ADMIN": bool(mask & (1 << 21)),
            }
        except OSError:
            return capabilities

    def doctor(self, config: SoakConfig | None = None) -> dict[str, Any]:
        tools = {name: shutil.which(name) for name in REQUIRED_TOOLS}
        physical = self._physical_ethernet() if sys.platform.startswith("linux") else []
        uplinks = self._default_uplinks() if sys.platform.startswith("linux") else []
        box_candidates = [name for name in physical if name not in uplinks]
        interface_details = self._interface_details(sorted(set(physical + uplinks))) \
            if sys.platform.startswith("linux") else {}
        configured_box = config.box_interface if config else (box_candidates[0] if len(box_candidates) == 1 else None)
        configured_uplink = config.uplink_interface if config else (uplinks[0] if len(uplinks) == 1 else None)
        problems: list[str] = []
        if not sys.platform.startswith("linux"):
            problems.append("linux-required")
        problems.extend(f"required-tool-missing:{name}" for name, value in tools.items() if not value)
        if config:
            if configured_box not in physical:
                problems.append(f"box-interface-not-physical-ethernet:{configured_box}")
            elif interface_details.get(configured_box, {}).get("enslaved"):
                problems.append(f"box-interface-is-enslaved:{configured_box}")
            elif self._routable_interface_addresses(
                interface_details.get(configured_box, {}).get("addresses", []),
            ):
                problems.append(f"box-interface-has-addresses:{configured_box}")
            if not Path(f"/sys/class/net/{configured_uplink}").exists():
                problems.append(f"uplink-interface-not-found:{configured_uplink}")
            ip = shutil.which("ip")
            if ip:
                route = self.runner.run([ip, "-j", "route", "show", "exact", BOX_NETWORK], check=False)
                try:
                    if route.returncode == 0 and json.loads(route.stdout):
                        problems.append(f"box-subnet-route-conflict:{BOX_NETWORK}")
                except json.JSONDecodeError:
                    problems.append("unable-to-inspect-box-subnet-route")
            if config.observer_group:
                try:
                    grp.getgrnam(config.observer_group)
                except KeyError:
                    problems.append(f"observer-group-not-found:{config.observer_group}")
        else:
            if len(box_candidates) != 1:
                problems.append("box-interface-ambiguous")
            if len(uplinks) != 1:
                problems.append("uplink-interface-ambiguous")
        forwarding = None
        try:
            forwarding = Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() == "1"
        except OSError:
            pass
        if config and config.exposure_policy == "controlled-internet-idle" and forwarding is False \
                and not config.allow_host_forwarding_change:
            problems.append("host-forwarding-disabled-and-change-not-authorized")
        privileged = bool(hasattr(os, "geteuid") and os.geteuid() == 0)
        capabilities = self._effective_capabilities() if sys.platform.startswith("linux") else {
            "CAP_NET_ADMIN": False, "CAP_NET_RAW": False, "CAP_SYS_ADMIN": False,
        }
        if privileged:
            problems.extend(f"effective-capability-missing:{name}" for name, present in capabilities.items() if present is False)
        warnings = [] if privileged else ["root-required-for-enroll-start-and-network-recovery"]
        return {
            "schemaVersion": 1,
            "platform": platform.system(),
            "kernel": platform.release(),
            "effectiveUid": os.geteuid() if hasattr(os, "geteuid") else None,
            "privileged": privileged,
            "effectiveCapabilities": capabilities,
            "tools": tools,
            "physicalEthernet": physical,
            "interfaceDetails": interface_details,
            "defaultUplinks": uplinks,
            "selectedBoxInterface": configured_box,
            "selectedUplinkInterface": configured_uplink,
            "hostIpv4Forwarding": forwarding,
            "systemdAvailable": shutil.which("systemctl") is not None,
            "problems": problems,
            "warnings": warnings,
            "capabilityReady": not problems,
            "ready": not problems and privileged,
        }

    def _assert_root(self) -> None:
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            raise LinuxStationError("root-required")

    def _namespace_exists(self, namespace: str) -> bool:
        result = self.runner.run([self._tool("ip"), "netns", "list"], check=False)
        return any(line.split()[0] == namespace for line in result.stdout.splitlines() if line.strip())

    def _interface_in_namespace(self, names: RuntimeNames, interface: str) -> bool:
        if not self._namespace_exists(names.namespace):
            return False
        result = self.runner.run(
            [self._tool("ip"), "netns", "exec", names.namespace, self._tool("ip"), "link", "show", interface],
            check=False,
        )
        return result.returncode == 0

    def _cleanup_network(self, names: RuntimeNames, box_interface: str, restore_forwarding: str | None = None) -> None:
        ip = self._tool("ip")
        nft = self._tool("nft")
        self._remove_forward_anchor(names)
        self.runner.run([nft, "delete", "table", "inet", names.nft_table], check=False)
        if self._interface_in_namespace(names, box_interface):
            self.runner.run([ip, "netns", "exec", names.namespace, ip, "link", "set", box_interface, "down"], check=False)
            self.runner.run([ip, "netns", "exec", names.namespace, ip, "link", "set", box_interface, "netns", "1"], check=False)
        if self._namespace_exists(names.namespace):
            self.runner.run([ip, "netns", "delete", names.namespace], check=False)
        self.runner.run([ip, "link", "delete", names.host_veth], check=False)
        if Path(f"/sys/class/net/{box_interface}").exists():
            self.runner.run([ip, "link", "set", box_interface, "down"], check=False)
        if restore_forwarding is not None:
            Path("/proc/sys/net/ipv4/ip_forward").write_text(restore_forwarding, encoding="ascii")

    def _seal_network(self, names: RuntimeNames, box_interface: str, restore_forwarding: str | None) -> None:
        """Remove egress while retaining the physical interface in an isolated namespace."""
        ip = self._tool("ip")
        nft = self._tool("nft")
        if self._interface_in_namespace(names, box_interface):
            self.runner.run(
                [ip, "netns", "exec", names.namespace, ip, "link", "set", box_interface, "down"],
                check=False,
            )
        self._remove_forward_anchor(names)
        self.runner.run([nft, "delete", "table", "inet", names.nft_table], check=False)
        self.runner.run([ip, "link", "delete", names.host_veth], check=False)
        if restore_forwarding is not None:
            Path("/proc/sys/net/ipv4/ip_forward").write_text(restore_forwarding, encoding="ascii")

    def _remove_forward_anchor(self, names: RuntimeNames) -> None:
        """Remove only this run's compatibility jump and chain, if present.

        nftables accepts are not final when a later base chain (commonly the
        iptables-nft chain installed by Docker) has a DROP policy. A uniquely
        named iptables chain provides a final accept after our earlier nftables
        policy has admitted a packet. Exact jump deletion and a run-scoped
        chain keep cleanup independent of every unrelated firewall rule.
        """
        iptables = shutil.which("iptables")
        if not iptables:
            return
        comment = f"curebox-soak-{names.firewall_chain.lower()}"
        for direction in ("-i", "-o"):
            while True:
                result = self.runner.run([
                    iptables, "-D", "FORWARD", direction, names.host_veth,
                    "-m", "comment", "--comment", comment,
                    "-j", names.firewall_chain,
                ], check=False)
                if result.returncode != 0:
                    break
        self.runner.run([iptables, "-F", names.firewall_chain], check=False)
        self.runner.run([iptables, "-X", names.firewall_chain], check=False)

    def _install_forward_anchor(self, names: RuntimeNames, config: SoakConfig) -> None:
        """Install a redundant, run-scoped policy for hosts with DROP forwarding."""
        iptables = self._tool("iptables")
        comment = f"curebox-soak-{names.firewall_chain.lower()}"
        self._run([iptables, "-N", names.firewall_chain])
        self._run([
            iptables, "-A", names.firewall_chain,
            "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT",
        ])
        # Duplicate the safety boundary instead of merely accepting everything
        # that the earlier nftables chain admitted. If that table is ever
        # removed independently after a crash, this anchor still cannot expose
        # private destinations, arbitrary ports, or new inbound traffic.
        for network in BLOCKED_IPV4:
            self._run([
                iptables, "-A", names.firewall_chain,
                "-s", BOX_IP, "-d", network, "-j", "DROP",
            ])
        for source in (BOX_IP, names.namespace_transit_ip):
            for server in config.dns_servers:
                for protocol in ("udp", "tcp"):
                    self._run([
                        iptables, "-A", names.firewall_chain,
                        "-s", source, "-d", server, "-p", protocol,
                        "--dport", "53", "-j", "ACCEPT",
                    ])
        self._run([
            iptables, "-A", names.firewall_chain,
            "-s", BOX_IP, "-p", "udp", "-m", "multiport",
            "--dports", "123,443", "-j", "ACCEPT",
        ])
        self._run([
            iptables, "-A", names.firewall_chain,
            "-s", BOX_IP, "-p", "tcp", "-m", "multiport",
            "--dports", "80,443", "-j", "ACCEPT",
        ])
        self._run([iptables, "-A", names.firewall_chain, "-j", "DROP"])
        for direction in ("-i", "-o"):
            self._run([
                iptables, "-I", "FORWARD", "1", direction, names.host_veth,
                "-m", "comment", "--comment", comment,
                "-j", names.firewall_chain,
            ])

    def _nft_rules(self, names: RuntimeNames, config: SoakConfig) -> str:
        blocked = ", ".join(BLOCKED_IPV4)
        dns = ", ".join(config.dns_servers)
        return f"""
add table inet {names.nft_table}
add set inet {names.nft_table} blocked_v4 {{ type ipv4_addr; flags interval; elements = {{ {blocked} }}; }}
add set inet {names.nft_table} dns_v4 {{ type ipv4_addr; elements = {{ {dns} }}; }}
add chain inet {names.nft_table} forward {{ type filter hook forward priority -100; policy accept; }}
add rule inet {names.nft_table} forward iifname \"{names.host_veth}\" ip saddr {BOX_IP} ip daddr @blocked_v4 counter drop
add rule inet {names.nft_table} forward iifname \"{names.host_veth}\" oifname \"{config.uplink_interface}\" ip saddr {names.namespace_transit_ip} ip daddr @dns_v4 udp dport 53 counter accept
add rule inet {names.nft_table} forward iifname \"{names.host_veth}\" oifname \"{config.uplink_interface}\" ip saddr {names.namespace_transit_ip} ip daddr @dns_v4 tcp dport 53 counter accept
add rule inet {names.nft_table} forward iifname \"{names.host_veth}\" oifname \"{config.uplink_interface}\" ip saddr {BOX_IP} ip daddr @dns_v4 udp dport 53 counter accept
add rule inet {names.nft_table} forward iifname \"{names.host_veth}\" oifname \"{config.uplink_interface}\" ip saddr {BOX_IP} udp dport {{ 123, 443 }} counter accept
add rule inet {names.nft_table} forward iifname \"{names.host_veth}\" oifname \"{config.uplink_interface}\" ip saddr {BOX_IP} tcp dport {{ 53, 80, 443 }} counter accept
add rule inet {names.nft_table} forward iifname \"{names.host_veth}\" counter drop
add rule inet {names.nft_table} forward oifname \"{names.host_veth}\" ct state established,related counter accept
add rule inet {names.nft_table} forward oifname \"{names.host_veth}\" counter drop
add chain inet {names.nft_table} postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}
add rule inet {names.nft_table} postrouting iifname \"{names.host_veth}\" oifname \"{config.uplink_interface}\" ip saddr {BOX_IP} counter masquerade
add rule inet {names.nft_table} postrouting iifname \"{names.host_veth}\" oifname \"{config.uplink_interface}\" ip saddr {names.namespace_transit_ip} counter masquerade
""".strip() + "\n"

    def _setup_network(self, config: SoakConfig, names: RuntimeNames, internet: bool) -> str:
        self._assert_root()
        doctor = self.doctor(config)
        blocking = [problem for problem in doctor["problems"] if problem != "host-forwarding-disabled-and-change-not-authorized"]
        if blocking:
            raise LinuxStationError("doctor-refused:" + ",".join(blocking))
        ip = self._tool("ip")
        original_forwarding = Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()
        if internet and original_forwarding != "1":
            if not config.allow_host_forwarding_change:
                raise LinuxStationError("host-forwarding-disabled-and-change-not-authorized")
            Path("/proc/sys/net/ipv4/ip_forward").write_text("1", encoding="ascii")
        self._cleanup_network(names, config.box_interface)
        try:
            self._run([ip, "netns", "add", names.namespace])
            self._run([ip, "link", "set", config.box_interface, "down"])
            # Desktop network managers commonly restore an IPv6 link-local
            # address after cleanup. Doctor permits only that non-routable
            # residue; remove it before transferring the dedicated interface.
            self._run([ip, "address", "flush", "dev", config.box_interface])
            self._run([ip, "link", "set", config.box_interface, "netns", names.namespace])
            self._run([ip, "netns", "exec", names.namespace, ip, "link", "set", "lo", "up"])
            self._run([ip, "netns", "exec", names.namespace, ip, "addr", "replace", f"{STATION_IP}/24", "dev", config.box_interface])
            self._run([ip, "netns", "exec", names.namespace, ip, "link", "set", config.box_interface, "up"])
            if internet:
                self._run([ip, "link", "add", names.host_veth, "type", "veth", "peer", "name", names.namespace_veth])
                self._run([ip, "link", "set", names.namespace_veth, "netns", names.namespace])
                self._run([ip, "addr", "replace", f"{names.host_transit_ip}/30", "dev", names.host_veth])
                self._run([ip, "link", "set", names.host_veth, "up"])
                self._run([ip, "netns", "exec", names.namespace, ip, "addr", "replace", f"{names.namespace_transit_ip}/30", "dev", names.namespace_veth])
                self._run([ip, "netns", "exec", names.namespace, ip, "link", "set", names.namespace_veth, "up"])
                self._run([ip, "netns", "exec", names.namespace, ip, "route", "replace", "default", "via", names.host_transit_ip])
                self._run([ip, "netns", "exec", names.namespace, "sysctl", "-qw", "net.ipv4.ip_forward=1"])
                self._run([
                    ip, "route", "replace", BOX_NETWORK, "via", names.namespace_transit_ip,
                    "dev", names.host_veth,
                ])
                self._run([self._tool("nft"), "-f", "-"], input_text=self._nft_rules(names, config))
                self._install_forward_anchor(names, config)
                self._run([
                    ip, "netns", "exec", names.namespace, self._tool("tc"), "qdisc", "replace",
                    "dev", names.namespace_veth, "root", "tbf", "rate",
                    f"{config.upload_cap_bits_per_second}bit", "burst", "64kb", "latency", "100ms",
                ])
            return original_forwarding
        except Exception:
            self._cleanup_network(names, config.box_interface, original_forwarding)
            raise

    def _dnsmasq_arguments(
        self, config: SoakConfig, names: RuntimeNames, run_directory: Path, mac: str | None, internet: bool,
    ) -> list[str]:
        ip = self._tool("ip")
        arguments = [
            ip, "netns", "exec", names.namespace, self._tool("dnsmasq"),
            "--keep-in-foreground", "--no-hosts", "--no-resolv", "--bind-interfaces",
            f"--interface={config.box_interface}", "--except-interface=lo", "--dhcp-authoritative",
            f"--dhcp-range={BOX_IP},{BOX_IP},255.255.255.0,5m",
            f"--dhcp-leasefile={run_directory / 'dnsmasq.leases'}",
            f"--log-facility={run_directory / 'dnsmasq.log'}", "--log-dhcp", "--log-queries=extra",
        ]
        if mac:
            arguments.append(f"--dhcp-host={mac},{BOX_IP},infinite")
            arguments.append("--dhcp-ignore=tag:!known")
        if internet:
            arguments.extend([f"--dhcp-option=3,{STATION_IP}", f"--dhcp-option=6,{STATION_IP}"])
            arguments.extend(f"--server={server}" for server in config.dns_servers)
        else:
            arguments.extend(["--dhcp-option=3", "--dhcp-option=6"])
        return arguments

    def _start_dnsmasq(
        self, config: SoakConfig, names: RuntimeNames, run_directory: Path, mac: str | None, internet: bool,
    ) -> subprocess.Popen[Any]:
        process = self.runner.popen(self._dnsmasq_arguments(config, names, run_directory, mac, internet))
        self._children.append(process)
        time.sleep(0.3)
        if process.poll() is not None:
            raise LinuxStationError("dnsmasq-failed-to-start")
        return process

    def _wait_for_lease(self, lease_file: Path, timeout_seconds: int = 180) -> str:
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            try:
                lines = lease_file.read_text(encoding="utf-8").splitlines()
            except FileNotFoundError:
                lines = []
            for line in lines:
                fields = line.split()
                if len(fields) >= 3 and fields[2] == BOX_IP and re.fullmatch(r"[0-9a-f:]{17}", fields[1]):
                    return fields[1].lower()
            time.sleep(0.5)
        raise LinuxStationError("enrollment-lease-timeout")

    def _fetch_receipt(
        self,
        names: RuntimeNames,
        *,
        timeout_seconds: float = 30,
        retry_interval_seconds: float = 0.5,
    ) -> bytes:
        """Fetch the mark after DHCP without assuming the publisher is already bound.

        Android can finish DHCP before an init-managed publisher notices that its
        configured address is usable.  Enrollment is the trust boundary, so it
        still validates exactly one fetched document; this retry only covers the
        short connection window between the lease and the listener becoming ready.
        """
        deadline = time.monotonic() + timeout_seconds
        last_error: LinuxStationError | None = None
        while True:
            try:
                result = self._run([
                    self._tool("ip"), "netns", "exec", names.namespace, sys.executable,
                    "-m", "tools.curebox_soak.worker", "fetch-receipt",
                ], timeout=5)
                return result.stdout.encode()
            except LinuxStationError as error:
                last_error = error
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise LinuxStationError(f"receipt-unavailable-after-dhcp:{last_error}") from last_error
            time.sleep(min(retry_interval_seconds, remaining))

    def _verify_enrolled_receipt(self, raw: bytes, enrollment: Enrollment) -> None:
        verified = verify_receipt(raw, load_trusted_keys(self.repository_root))
        if not verified:
            raise LinuxStationError("preflight-receipt-signature-or-schema-invalid")
        digest = hashlib.sha256(raw).hexdigest()
        if digest != enrollment.receipt_sha256:
            raise LinuxStationError(
                f"preflight-receipt-bytes-changed:{digest}:expected:{enrollment.receipt_sha256}"
            )
        if verified.payload != enrollment.receipt:
            raise LinuxStationError("preflight-receipt-payload-changed")

    def _terminate_children(self) -> None:
        for process in reversed(self._children):
            if process.poll() is None:
                process.terminate()
        deadline = time.monotonic() + 5
        for process in reversed(self._children):
            if process.poll() is None:
                try:
                    process.wait(timeout=max(0.1, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    process.kill()
        self._children.clear()

    def enroll(self, config: SoakConfig) -> Enrollment:
        names = RuntimeNames.for_run(f"enroll-{int(time.time())}")
        run_directory = config.data_directory / ".enrollment-runtime"
        run_directory.mkdir(parents=True, exist_ok=True)
        original_forwarding = self._setup_network(config, names, internet=False)
        try:
            self._start_dnsmasq(config, names, run_directory, None, False)
            mac = self._wait_for_lease(run_directory / "dnsmasq.leases")
            raw = self._fetch_receipt(names)
            trusted = load_trusted_keys(self.repository_root)
            verified = verify_receipt(raw, trusted)
            if not verified:
                raise LinuxStationError("signed-receipt-invalid")
            if verified.payload["bundleId"] not in config.expected_bundle_ids:
                raise LinuxStationError(f"unexpected-bundle:{verified.payload['bundleId']}")
            return Enrollment(
                schema_version=1,
                mac=mac,
                receipt_sha256=hashlib.sha256(raw).hexdigest(),
                receipt=verified.payload,
                enrolled_at=utc_now(),
            )
        finally:
            self._terminate_children()
            self._cleanup_network(names, config.box_interface, original_forwarding)

    def _start_capture(
        self, config: SoakConfig, names: RuntimeNames, run_directory: Path,
    ) -> subprocess.Popen[Any]:
        capture_directory = run_directory / "pcap"
        capture_directory.mkdir(exist_ok=True)
        process = self.runner.popen([
            self._tool("ip"), "netns", "exec", names.namespace, self._tool("tcpdump"),
            # tcpdump's compiled-in privilege drop cannot reopen a rotated
            # savefile beneath the root-owned evidence tree.  Keep the capture
            # process root inside the run namespace; systemd and the namespace
            # remain the outer containment boundaries.
            "-Z", "root",
            "-i", config.box_interface, "-n", "-U", "-s", str(config.capture.snap_length),
            "-G", str(config.capture.segment_seconds),
            "-w", str(capture_directory / "segment-%Y%m%dT%H%M%SZ.pcap"),
        ])
        self._children.append(process)
        time.sleep(0.3)
        if process.poll() is not None:
            raise LinuxStationError("tcpdump-failed-to-start")
        return process

    def run(self, config: SoakConfig, enrollment: Enrollment, run_id: str) -> RuntimeHandle:
        names = RuntimeNames.for_run(run_id)
        run_directory = config.data_directory / "runs" / run_id
        run_directory.mkdir(parents=True, exist_ok=False)
        write_json_atomic(run_directory / "config.json", config.as_json())
        write_json_atomic(run_directory / "enrollment.json", enrollment.as_json())
        write_json_atomic(run_directory / "metadata.json", {
            "schemaVersion": 1,
            "runId": run_id,
            "startedAt": utc_now(),
            "host": {"system": platform.system(), "release": platform.release(), "machine": platform.machine()},
            "configSha256": hashlib.sha256(json.dumps(config.as_json(), sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
            "enrollmentSha256": hashlib.sha256(json.dumps(enrollment.as_json(), sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
            "classification": "remediated-with-residual-risk",
            "safetyControlsAreCureEvidence": False,
        })
        original_forwarding = self._setup_network(
            config, names, internet=config.exposure_policy == "controlled-internet-idle",
        )
        runtime = {
            "schemaVersion": 1,
            "runId": run_id,
            "runDirectory": str(run_directory),
            "configPath": str(run_directory / "config.json"),
            "boxInterface": config.box_interface,
            "parentPid": os.getpid(),
            "originalIpv4Forwarding": original_forwarding,
            **names.as_json(),
        }
        try:
            write_json_atomic(config.data_directory / "current.json", runtime)
            write_json_atomic(run_directory / "runtime.json", runtime)
        except Exception:
            self._cleanup_network(names, config.box_interface, original_forwarding)
            raise
        try:
            dnsmasq = self._start_dnsmasq(
                config, names, run_directory, enrollment.mac,
                config.exposure_policy == "controlled-internet-idle",
            )
            try:
                observed_mac = self._wait_for_lease(run_directory / "dnsmasq.leases")
                if observed_mac != enrollment.mac:
                    raise LinuxStationError(
                        f"preflight-device-mac-changed:{observed_mac}:expected:{enrollment.mac}"
                    )
                self._verify_enrolled_receipt(self._fetch_receipt(names), enrollment)
            except Exception as error:
                append_jsonl(run_directory / "events.jsonl", {
                    "schemaVersion": 1,
                    "timestamp": utc_now(),
                    "code": "preflight-quarantine",
                    "severity": "critical",
                    "facts": {"error": str(error)},
                })
                write_json_atomic(run_directory / "state.json", {
                    "schemaVersion": 1,
                    "runId": run_id,
                    "status": "QUARANTINED",
                    "startedAt": utc_now(),
                    "updatedAt": utc_now(),
                    "elapsedSeconds": 0,
                    "durationSeconds": config.duration_seconds,
                    "receiptChecks": 1,
                    "consecutiveReceiptFailures": 1,
                    "portChecks": 0,
                    "peakUploadBitsPerSecond": 0,
                    "peakUploadPacketsPerSecond": 0,
                    "quarantineReason": "preflight-receipt-or-device-mismatch",
                })
                raise
            capture = self._start_capture(config, names, run_directory)
            environment = dict(os.environ)
            environment["PYTHONPATH"] = str(self.repository_root)
            worker = self.runner.popen([
                self._tool("ip"), "netns", "exec", names.namespace, sys.executable,
                "-m", "tools.curebox_soak.worker", "monitor", "--run-directory", str(run_directory),
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=environment)
            self._children.append(worker)
            runtime["processes"] = {
                "dnsmasqPid": dnsmasq.pid,
                "capturePid": capture.pid,
                "workerPid": worker.pid,
            }
            write_json_atomic(config.data_directory / "current.json", runtime)
            write_json_atomic(run_directory / "runtime.json", runtime)

            stopping = False

            def request_stop(_signum: int, _frame: Any) -> None:
                nonlocal stopping
                stopping = True
                if worker.poll() is None:
                    worker.send_signal(signal.SIGTERM)

            previous_term = signal.signal(signal.SIGTERM, request_stop)
            previous_int = signal.signal(signal.SIGINT, request_stop)
            try:
                while worker.poll() is None:
                    failed = [name for name, process in (("dnsmasq", dnsmasq), ("tcpdump", capture)) if process.poll() is not None]
                    if failed:
                        write_json_atomic(run_directory / "quarantine-request.json", {
                            "schemaVersion": 1,
                            "requestedAt": utc_now(),
                            "code": "supervision-process-exited",
                            "reason": ",".join(failed),
                        })
                    time.sleep(0.5)
                exit_code = int(worker.returncode or 0)
            finally:
                signal.signal(signal.SIGTERM, previous_term)
                signal.signal(signal.SIGINT, previous_int)
            terminal_state = read_json(run_directory / "state.json") \
                if (run_directory / "state.json").exists() else {}
            if exit_code != 0 and not stopping and terminal_state.get("status") not in {
                "QUARANTINED", "RECOVERY_REQUIRED",
            }:
                self.runner.run([
                    self._tool("ip"), "netns", "exec", names.namespace,
                    self._tool("ip"), "link", "set", config.box_interface, "down",
                ], check=False)
                append_jsonl(run_directory / "events.jsonl", {
                    "schemaVersion": 1,
                    "timestamp": utc_now(),
                    "code": "supervisor-observed-worker-exit",
                    "severity": "critical",
                    "facts": {"exitCode": exit_code},
                })
                write_json_atomic(run_directory / "state.json", {
                    **terminal_state,
                    "schemaVersion": 1,
                    "runId": run_id,
                    "status": "RECOVERY_REQUIRED",
                    "updatedAt": utc_now(),
                    "elapsedSeconds": int(terminal_state.get("elapsedSeconds", 0)),
                    "quarantineReason": "supervisor-observed-worker-exit",
                })
                return RuntimeHandle(run_id, run_directory, exit_code)
            return RuntimeHandle(run_id, run_directory, exit_code)
        finally:
            self._terminate_children()
            state_path = run_directory / "state.json"
            state = read_json(state_path) if state_path.exists() else {}
            if state.get("status") in {"COMPLETE", "QUARANTINED", "RECOVERY_REQUIRED"}:
                # Remove all egress but retain the box in its isolated namespace until explicit stop.
                self._seal_network(names, config.box_interface, original_forwarding)
            else:
                self._cleanup_network(names, config.box_interface, original_forwarding)
                (config.data_directory / "current.json").unlink(missing_ok=True)

    def quarantine(self, data_directory: Path, reason: str) -> dict[str, Any]:
        self._assert_root()
        current = read_json(data_directory / "current.json")
        ip = self._tool("ip")
        if self._namespace_exists(current["namespace"]):
            self.runner.run([
                ip, "netns", "exec", current["namespace"], ip,
                "link", "set", current["boxInterface"], "down",
            ], check=False)
        elif Path(f"/sys/class/net/{current['boxInterface']}").exists():
            self.runner.run([ip, "link", "set", current["boxInterface"], "down"], check=False)
        marker = {
            "schemaVersion": 1,
            "requestedAt": utc_now(),
            "code": "operator-quarantine",
            "reason": reason,
        }
        write_json_atomic(Path(current["runDirectory"]) / "quarantine-request.json", marker)
        return {"status": "QUARANTINED", **marker}

    def stop(self, data_directory: Path) -> dict[str, Any]:
        self._assert_root()
        current_path = data_directory / "current.json"
        if not current_path.exists():
            return {"status": "NOT_RUNNING"}
        current = read_json(current_path)
        parent_pid = int(current.get("parentPid", 0))
        if parent_pid > 1 and parent_pid != os.getpid():
            try:
                os.kill(parent_pid, signal.SIGTERM)
                return {"status": "STOP_REQUESTED", "pid": parent_pid}
            except ProcessLookupError:
                pass
        names = RuntimeNames.from_json(current)
        self._cleanup_network(names, current["boxInterface"], current.get("originalIpv4Forwarding"))
        current_path.unlink(missing_ok=True)
        return {"status": "STOPPED"}

    def uninstall(self, data_directory: Path) -> dict[str, Any]:
        result = self.stop(data_directory)
        if result["status"] == "STOP_REQUESTED":
            return {
                "status": "UNINSTALL_PENDING_STOP",
                "removed": [],
                "instruction": "Wait for status STOPPED, then run uninstall again.",
                "evidencePreserved": str(data_directory),
            }
        removed: list[str] = []
        for path in (
            Path("/etc/systemd/system/curebox-soak.service"),
            Path("/usr/local/bin/curebox-soak"),
        ):
            if path.exists():
                path.unlink()
                removed.append(str(path))
        install_root = Path("/opt/curebox-soak")
        if install_root.exists():
            shutil.rmtree(install_root)
            removed.append(str(install_root))
        if shutil.which("systemctl"):
            self.runner.run(["systemctl", "daemon-reload"], check=False)
        return {"status": result["status"], "removed": removed, "evidencePreserved": str(data_directory)}
