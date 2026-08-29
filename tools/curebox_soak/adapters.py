from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .models import Enrollment, SoakConfig


@dataclass(frozen=True)
class RuntimeHandle:
    run_id: str
    run_directory: Path
    worker_exit_code: int


class StationAdapter(Protocol):
    def doctor(self, config: SoakConfig | None = None) -> dict[str, Any]: ...

    def enroll(self, config: SoakConfig) -> Enrollment: ...

    def run(self, config: SoakConfig, enrollment: Enrollment, run_id: str) -> RuntimeHandle: ...

    def quarantine(self, data_directory: Path, reason: str) -> dict[str, Any]: ...

    def stop(self, data_directory: Path) -> dict[str, Any]: ...

    def uninstall(self, data_directory: Path) -> dict[str, Any]: ...
