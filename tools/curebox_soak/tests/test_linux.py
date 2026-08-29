from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tools.curebox_soak.linux import BOX_NETWORK, LinuxStationAdapter, LinuxStationError, RuntimeNames
from tools.curebox_soak.models import Enrollment, SoakConfig
from tools.curebox_soak.receipt import load_trusted_keys, verify_receipt
from tools.curebox_soak.storage import utc_now


ROOT = Path(__file__).resolve().parents[3]


class LinuxAdapterTest(unittest.TestCase):
    def test_runtime_names_are_scoped_and_deterministic(self) -> None:
        first = RuntimeNames.for_run("soak-20260829t120000z-abcdefgh")
        second = RuntimeNames.for_run("soak-20260829t120000z-abcdefgh")
        self.assertEqual(first, second)
        self.assertLessEqual(len(first.namespace), 15)
        self.assertLessEqual(len(first.host_veth), 15)
        self.assertTrue(first.nft_table.startswith("curebox_soak_"))
        self.assertTrue(first.firewall_chain.startswith("CBSOAK_"))
        self.assertLessEqual(len(first.firewall_chain), 28)
        self.assertEqual(RuntimeNames.from_json(first.as_json()), first)

    def test_nft_program_never_flushes_unrelated_state(self) -> None:
        raw = json.loads((ROOT / "tools/curebox_soak/config.example.json").read_text())
        raw.update({"boxInterface": "box0", "uplinkInterface": "wan0"})
        config = SoakConfig.from_dict(raw)
        adapter = LinuxStationAdapter(ROOT)
        names = RuntimeNames.for_run("soak-20260829t120000z-abcdefgh")
        program = adapter._nft_rules(names, config)
        self.assertIn(f"add table inet {names.nft_table}", program)
        self.assertNotIn("flush ruleset", program)
        self.assertNotIn("delete table", program)
        self.assertIn('oifname "wan0"', program)
        self.assertIn(f"ip saddr {names.namespace_transit_ip}", program)
        self.assertEqual(BOX_NETWORK, "192.168.77.0/24")

    def test_runtime_dhcp_refuses_unknown_macs(self) -> None:
        raw = json.loads((ROOT / "tools/curebox_soak/config.example.json").read_text())
        raw.update({"boxInterface": "box0", "uplinkInterface": "wan0"})
        config = SoakConfig.from_dict(raw)
        adapter = LinuxStationAdapter(ROOT)
        names = RuntimeNames.for_run("soak-20260829t120000z-abcdefgh")
        with patch("tools.curebox_soak.linux.shutil.which", side_effect=lambda name: f"/usr/bin/{name}"):
            arguments = adapter._dnsmasq_arguments(
                config, names, Path("/tmp/evidence"), "02:00:00:00:00:01", True,
            )
        self.assertIn("--dhcp-ignore=tag:!known", arguments)
        self.assertIn("--dhcp-host=02:00:00:00:00:01,192.168.77.2,infinite", arguments)

    def test_only_link_local_residue_is_safe_to_take_over(self) -> None:
        addresses = ["fe80::5004:a495:640f:db06/64"]
        self.assertEqual(LinuxStationAdapter._routable_interface_addresses(addresses), [])
        self.assertEqual(
            LinuxStationAdapter._routable_interface_addresses(addresses + ["192.168.1.20/24"]),
            ["192.168.1.20/24"],
        )

    def test_systemd_adapter_wraps_the_same_foreground_interface(self) -> None:
        unit = (ROOT / "tools/curebox_soak/systemd/curebox-soak.service").read_text()
        self.assertIn("ExecStart=/usr/local/bin/curebox-soak start --config", unit)
        self.assertIn("After=network-online.target", unit)
        self.assertIn("Restart=no", unit)

    def test_capture_rotation_keeps_tcpdump_able_to_open_segments(self) -> None:
        raw = json.loads((ROOT / "tools/curebox_soak/config.example.json").read_text())
        raw.update({"boxInterface": "box0", "uplinkInterface": "wan0"})
        config = SoakConfig.from_dict(raw)
        adapter = LinuxStationAdapter(ROOT)
        process = SimpleNamespace(poll=lambda: None)
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(adapter, "_tool", side_effect=lambda name: f"/usr/bin/{name}"), \
                patch.object(adapter.runner, "popen", return_value=process) as popen, \
                patch("tools.curebox_soak.linux.time.sleep"):
            adapter._start_capture(config, RuntimeNames.for_run("capture-rotation-test"), Path(directory))
        arguments = popen.call_args.args[0]
        self.assertEqual(arguments[arguments.index("-Z"):arguments.index("-Z") + 2], ["-Z", "root"])

    def test_enrollment_retries_receipt_fetch_after_dhcp(self) -> None:
        adapter = LinuxStationAdapter(ROOT)
        names = RuntimeNames.for_run("enroll-test")
        completed = type("Completed", (), {"stdout": "signed receipt"})()
        with patch.object(adapter, "_tool", return_value="/usr/bin/ip"), patch.object(
            adapter,
            "_run",
            side_effect=[LinuxStationError("connection-refused"), completed],
        ) as run, patch("tools.curebox_soak.linux.time.sleep"):
            receipt = adapter._fetch_receipt(names, timeout_seconds=1, retry_interval_seconds=0)
        self.assertEqual(receipt, b"signed receipt")
        self.assertEqual(run.call_count, 2)

    def test_enrollment_reports_listener_timeout_after_dhcp(self) -> None:
        adapter = LinuxStationAdapter(ROOT)
        names = RuntimeNames.for_run("enroll-test")
        with patch.object(adapter, "_tool", return_value="/usr/bin/ip"), patch.object(
            adapter, "_run", side_effect=LinuxStationError("connection-refused"),
        ):
            with self.assertRaisesRegex(LinuxStationError, "receipt-unavailable-after-dhcp"):
                adapter._fetch_receipt(names, timeout_seconds=0, retry_interval_seconds=0)

    def test_run_preflight_requires_the_exact_enrolled_receipt(self) -> None:
        raw = (ROOT / "artifacts/rc8/cure-mark.json").read_bytes()
        verified = verify_receipt(raw, load_trusted_keys(ROOT))
        self.assertIsNotNone(verified)
        enrollment = Enrollment(
            1,
            "02:00:00:00:00:01",
            hashlib.sha256(raw).hexdigest(),
            verified.payload,  # type: ignore[union-attr]
            utc_now(),
        )
        adapter = LinuxStationAdapter(ROOT)
        adapter._verify_enrolled_receipt(raw, enrollment)
        changed = Enrollment(
            1, enrollment.mac, "0" * 64, enrollment.receipt, enrollment.enrolled_at,
        )
        with self.assertRaisesRegex(LinuxStationError, "preflight-receipt-bytes-changed"):
            adapter._verify_enrolled_receipt(raw, changed)


if __name__ == "__main__":
    unittest.main()
