"""Root-only integration for the real Linux namespace/firewall adapter.

Run with:
  sudo env PYTHONPATH="$PWD" CUREBOX_SOAK_INTEGRATION=1 \
    python3 tools/curebox_soak/tests/integration_linux.py
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from tools.curebox_soak.linux import LinuxStationAdapter, RuntimeNames
from tools.curebox_soak.models import SoakConfig
from tools.curebox_soak.worker import Monitor


ROOT = Path(__file__).resolve().parents[3]


@unittest.skipUnless(
    os.environ.get("CUREBOX_SOAK_INTEGRATION") == "1" and os.geteuid() == 0,
    "requires root Linux opt-in",
)
class LinuxNamespaceIntegrationTest(unittest.TestCase):
    BOX_NS = "cb-it-box"
    REMOTE_NS = "cb-it-remote"
    BOX_IF = "cbitbox0"
    BOX_PEER = "cbitbox1"
    WAN_IF = "cbitwan0"
    WAN_PEER = "cbitwan1"
    PUBLIC_IP = "11.0.0.2"
    PRIVATE_IP = "10.44.0.2"

    def command(
        self, *arguments: str, check: bool = True, timeout: float = 10,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(arguments, check=check, capture_output=True, text=True, timeout=timeout)

    def setUp(self) -> None:
        if os.uname().sysname != "Linux":
            self.skipTest("Linux required")
        self.processes: list[subprocess.Popen[str]] = []
        self.tearDown()
        self.command("ip", "netns", "add", self.BOX_NS)
        self.command("ip", "netns", "add", self.REMOTE_NS)
        self.command("ip", "link", "add", self.BOX_IF, "type", "veth", "peer", "name", self.BOX_PEER)
        self.command("ip", "link", "set", self.BOX_PEER, "netns", self.BOX_NS)
        self.command("ip", "link", "add", self.WAN_IF, "type", "veth", "peer", "name", self.WAN_PEER)
        self.command("ip", "link", "set", self.WAN_PEER, "netns", self.REMOTE_NS)
        self.command("ip", "addr", "add", "11.0.0.1/30", "dev", self.WAN_IF)
        self.command("ip", "link", "set", self.WAN_IF, "up")
        self.command("ip", "netns", "exec", self.REMOTE_NS, "ip", "addr", "add", "11.0.0.2/30", "dev", self.WAN_PEER)
        self.command("ip", "netns", "exec", self.REMOTE_NS, "ip", "addr", "add", "10.44.0.2/24", "dev", self.WAN_PEER)
        self.command("ip", "netns", "exec", self.REMOTE_NS, "ip", "link", "set", self.WAN_PEER, "up")
        self.command("ip", "netns", "exec", self.BOX_NS, "ip", "addr", "add", "192.168.77.2/24", "dev", self.BOX_PEER)
        self.command("ip", "netns", "exec", self.BOX_NS, "ip", "link", "set", self.BOX_PEER, "up")

    def tearDown(self) -> None:
        for process in reversed(getattr(self, "processes", [])):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
        subprocess.run(["ip", "link", "delete", self.BOX_IF], check=False, capture_output=True)
        subprocess.run(["ip", "link", "delete", self.WAN_IF], check=False, capture_output=True)
        subprocess.run(["ip", "netns", "delete", self.BOX_NS], check=False, capture_output=True)
        subprocess.run(["ip", "netns", "delete", self.REMOTE_NS], check=False, capture_output=True)

    def start_process(self, *arguments: str) -> subprocess.Popen[str]:
        process = subprocess.Popen(arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.processes.append(process)
        time.sleep(0.3)
        message = "process exited"
        if process.poll() is not None and process.stderr:
            message = process.stderr.read()
        self.assertIsNone(process.poll(), message)
        return process

    def box_tcp_connect(self, destination: str, port: int, timeout: float = 1.0) -> bool:
        code = (
            "import socket,sys; s=socket.socket(); s.settimeout(float(sys.argv[3])); "
            "sys.exit(s.connect_ex((sys.argv[1],int(sys.argv[2]))))"
        )
        result = self.command(
            "ip", "netns", "exec", self.BOX_NS, "python3", "-c", code,
            destination, str(port), str(timeout), check=False, timeout=timeout + 1,
        )
        return result.returncode == 0

    def test_scoped_gateway_evidence_shaping_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            raw = json.loads((ROOT / "tools/curebox_soak/config.example.json").read_text())
            raw.update({
                "boxInterface": self.BOX_IF,
                "uplinkInterface": self.WAN_IF,
                "dataDirectory": directory,
                "allowHostForwardingChange": True,
                "dnsServers": [self.PUBLIC_IP],
            })
            config = SoakConfig.from_dict(raw)
            adapter = LinuxStationAdapter(ROOT, allow_virtual_interfaces_for_tests=True)
            names = RuntimeNames.for_run("soak-integration-00000001")
            original = adapter._setup_network(config, names, internet=True)
            run_directory = Path(directory) / "run"
            run_directory.mkdir()
            try:
                self.command("ip", "netns", "exec", self.BOX_NS, "ip", "route", "replace", "default", "via", "192.168.77.3")
                box_mac = self.command(
                    "ip", "netns", "exec", self.BOX_NS, "cat", f"/sys/class/net/{self.BOX_PEER}/address",
                ).stdout.strip()

                self.start_process(
                    "ip", "netns", "exec", self.REMOTE_NS, "dnsmasq", "--keep-in-foreground",
                    "--no-hosts", "--no-resolv", "--bind-interfaces", f"--interface={self.WAN_PEER}",
                    "--except-interface=lo", f"--address=/soak.test/{self.PUBLIC_IP}", "--log-facility=-",
                )
                adapter._start_dnsmasq(config, names, run_directory, box_mac, True)
                adapter._start_capture(config, names, run_directory)

                server_code = (
                    "import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); "
                    "s.bind(('0.0.0.0',80)); s.listen(); s.accept()"
                )
                self.start_process("ip", "netns", "exec", self.REMOTE_NS, "python3", "-c", server_code)
                self.assertTrue(self.box_tcp_connect(self.PUBLIC_IP, 80), "public HTTP should be allowed")
                self.assertFalse(self.box_tcp_connect(self.PRIVATE_IP, 80), "private/LAN access must be blocked")
                self.assertFalse(self.box_tcp_connect(self.PUBLIC_IP, 22), "unapproved public TCP must be blocked")

                dns_query = (
                    "import socket; q=b'\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00'"
                    "+b'\\x04soak\\x04test\\x00\\x00\\x01\\x00\\x01'; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
                    "s.bind(('192.168.77.2',0)); s.settimeout(3); s.sendto(q,('192.168.77.3',53)); "
                    "assert len(s.recv(4096)) >= 12"
                )
                self.command("ip", "netns", "exec", self.BOX_NS, "python3", "-c", dns_query)
                time.sleep(0.2)
                monitor = Monitor.__new__(Monitor)
                monitor.run_directory = run_directory
                monitor.flows_path = run_directory / "flows.jsonl"
                monitor.events_path = run_directory / "events.jsonl"
                monitor.last_dns_offset = 0
                monitor._consume_dns_log()
                flows = [json.loads(line) for line in monitor.flows_path.read_text().splitlines()]
                self.assertTrue(any(flow.get("query") == "soak.test" for flow in flows))

                qdisc = self.command(
                    "ip", "netns", "exec", names.namespace, "tc", "qdisc", "show", "dev", names.namespace_veth,
                ).stdout
                self.assertIn("tbf", qdisc)
                self.assertIn("2Mbit", qdisc)
                captures = list((run_directory / "pcap").glob("segment-*.pcap"))
                self.assertTrue(captures and captures[0].stat().st_size > 24)

                rules = self.command("nft", "list", "table", "inet", names.nft_table).stdout
                self.assertIn(names.host_veth, rules)
                self.assertNotIn("flush ruleset", rules)
            finally:
                adapter._terminate_children()
                adapter._cleanup_network(names, config.box_interface, original)
            self.assertNotEqual(
                self.command("nft", "list", "table", "inet", names.nft_table, check=False).returncode,
                0,
            )
            self.assertNotEqual(
                self.command("iptables", "-nL", names.firewall_chain, check=False).returncode,
                0,
            )
            self.assertTrue(Path(f"/sys/class/net/{self.BOX_IF}").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
