from __future__ import annotations

import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from tools.curebox_soak.adapters import RuntimeHandle
from tools.curebox_soak.models import Enrollment, SoakConfig
from tools.curebox_soak.station import SoakStation
from tools.curebox_soak.storage import append_jsonl, utc_now, write_json_atomic


ROOT = Path(__file__).resolve().parents[3]


class SimulatedAdapter:
    def __init__(self, enrollment: Enrollment):
        self.enrollment = enrollment
        self.actions: list[str] = []

    def doctor(self, config: SoakConfig | None = None) -> dict[str, Any]:
        return {"schemaVersion": 1, "ready": True, "problems": []}

    def enroll(self, config: SoakConfig) -> Enrollment:
        self.actions.append("enroll")
        return self.enrollment

    def run(self, config: SoakConfig, enrollment: Enrollment, run_id: str) -> RuntimeHandle:
        self.actions.append("run")
        directory = config.data_directory / "runs" / run_id
        directory.mkdir(parents=True)
        write_json_atomic(directory / "config.json", config.as_json())
        write_json_atomic(config.data_directory / "current.json", {
            "schemaVersion": 1, "runDirectory": str(directory), "runId": run_id, "parentPid": 0,
        })
        write_json_atomic(directory / "state.json", {
            "schemaVersion": 1, "runId": run_id, "status": "COMPLETE", "startedAt": utc_now(),
            "updatedAt": utc_now(), "elapsedSeconds": config.duration_seconds, "durationSeconds": config.duration_seconds,
            "receiptChecks": 10, "consecutiveReceiptFailures": 0, "portChecks": 2,
            "peakUploadBitsPerSecond": 100, "peakUploadPacketsPerSecond": 2, "quarantineReason": None,
        })
        append_jsonl(directory / "events.jsonl", {
            "schemaVersion": 1, "timestamp": utc_now(), "code": "duration-complete", "severity": "info", "facts": {},
        })
        append_jsonl(directory / "samples.jsonl", {
            "schemaVersion": 1, "timestamp": utc_now(), "intervalSeconds": 10,
            "uploadBitsPerSecond": 100, "uploadPacketsPerSecond": 2, "downloadBitsPerSecond": 0, "linkUp": True,
        })
        return RuntimeHandle(run_id, directory, 0)

    def quarantine(self, data_directory: Path, reason: str) -> dict[str, Any]:
        self.actions.append("quarantine")
        return {"status": "QUARANTINED", "reason": reason}

    def stop(self, data_directory: Path) -> dict[str, Any]:
        self.actions.append("stop")
        return {"status": "STOPPED"}

    def uninstall(self, data_directory: Path) -> dict[str, Any]:
        self.actions.append("uninstall")
        return {"status": "STOPPED", "removed": []}


class StationTest(unittest.TestCase):
    def setUp(self) -> None:
        envelope = json.loads((ROOT / "artifacts/rc8/cure-mark.json").read_text())
        payload = json.loads(base64.urlsafe_b64decode(envelope["payload"] + "=="))
        raw = json.dumps(envelope, separators=(",", ":")).encode()
        self.enrollment = Enrollment(1, "02:00:00:00:00:01", hashlib.sha256(raw).hexdigest(), payload, utc_now())

    def test_lifecycle_through_deep_module_interface(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            raw = json.loads((ROOT / "tools/curebox_soak/config.example.json").read_text())
            raw.update({"boxInterface": "eth0", "uplinkInterface": "eth1", "dataDirectory": directory})
            raw["acceptance"]["requireFactoryResetCheckpoint"] = False
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps(raw))
            adapter = SimulatedAdapter(self.enrollment)
            station = SoakStation(ROOT, adapter)
            station.enroll(config_path)
            result = station.start(config_path)
            self.assertEqual(result["state"]["status"], "COMPLETE")
            report = station.report(Path(directory), 0, persist=True)
            self.assertEqual(report["status"], "COMPLETE")
            self.assertEqual(report["acceptance"], "PASS")
            self.assertEqual(report["nextCursor"], 1)
            persisted_path = Path(result["runDirectory"]) / "report.json"
            persisted_inode = persisted_path.stat().st_ino
            incremental = station.report(Path(directory), 1)
            self.assertEqual(incremental["events"], [])
            self.assertEqual(persisted_path.stat().st_ino, persisted_inode)
            persisted = json.loads(persisted_path.read_text())
            self.assertEqual(len(persisted["events"]), 1)
            self.assertEqual(adapter.actions, ["enroll", "run"])

    def test_factory_reset_checkpoint_is_bounded_and_atomic(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_directory = root / "runs" / "soak-checkpoint-test"
            run_directory.mkdir(parents=True)
            write_json_atomic(root / "current.json", {
                "schemaVersion": 1,
                "runId": run_directory.name,
                "runDirectory": str(run_directory),
                "parentPid": 123,
            })
            write_json_atomic(run_directory / "state.json", {
                "schemaVersion": 1,
                "runId": run_directory.name,
                "status": "RUNNING",
                "updatedAt": utc_now(),
                "elapsedSeconds": 10,
            })
            station = SoakStation(ROOT, SimulatedAdapter(self.enrollment))
            result = station.checkpoint(root, "factory-reset", 600)
            self.assertEqual(result["status"], "CHECKPOINT_REQUESTED")
            request = json.loads((run_directory / "maintenance-request.json").read_text())
            self.assertEqual(request["durationSeconds"], 600)
            with self.assertRaisesRegex(ValueError, "60-to-900"):
                station.checkpoint(root, "factory-reset", 901)

    def test_stale_run_is_quarantined_and_requires_explicit_stop(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = json.loads((ROOT / "tools/curebox_soak/config.example.json").read_text())
            raw.update({"boxInterface": "eth0", "uplinkInterface": "eth1", "dataDirectory": directory})
            config_path = root / "config.json"
            config_path.write_text(json.dumps(raw))
            write_json_atomic(root / "enrollment.json", self.enrollment.as_json())
            write_json_atomic(root / "current.json", {
                "schemaVersion": 1,
                "runId": "soak-stale-test",
                "runDirectory": str(root / "runs" / "soak-stale-test"),
                "parentPid": 999_999_999,
            })
            adapter = SimulatedAdapter(self.enrollment)
            station = SoakStation(ROOT, adapter)
            with self.assertRaisesRegex(RuntimeError, "stale-run-requires-stop"):
                station.start(config_path)
            self.assertEqual(adapter.actions, ["quarantine"])

    def test_running_report_counts_time_since_last_sample_as_a_gap(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run_directory = root / "runs" / "soak-gap-test"
            run_directory.mkdir(parents=True)
            raw = json.loads((ROOT / "tools/curebox_soak/config.example.json").read_text())
            raw.update({"boxInterface": "eth0", "uplinkInterface": "eth1", "dataDirectory": directory})
            write_json_atomic(root / "current.json", {
                "schemaVersion": 1, "runId": run_directory.name,
                "runDirectory": str(run_directory), "parentPid": 123,
            })
            write_json_atomic(run_directory / "config.json", raw)
            write_json_atomic(run_directory / "state.json", {
                "schemaVersion": 1, "runId": run_directory.name, "status": "RUNNING",
                "startedAt": "2026-01-01T00:00:00.000Z", "updatedAt": utc_now(),
                "elapsedSeconds": 10, "durationSeconds": 604800,
            })
            report = SoakStation(ROOT, SimulatedAdapter(self.enrollment)).report(root)
            self.assertEqual(report["acceptance"], "FAIL")
            self.assertGreater(report["maximumMonitoringGapSeconds"], 300)


if __name__ == "__main__":
    unittest.main()
