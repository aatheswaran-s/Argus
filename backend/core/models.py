"""Domain dataclasses — the single source of truth for scan data structures."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, List, Optional

if TYPE_CHECKING:  # avoid a runtime import cycle; only needed for type hints
    from backend.core.fingerprint import ServiceInfo


@dataclass
class Vulnerability:
    name: str
    cve: str
    description: str
    confirmed: bool = False
    # Enriched from the synced vulnerability feed (safe defaults keep older
    # constructors / stub matches working unchanged).
    cvss: Optional[float] = None   # CVSS base score, e.g. 7.5
    severity: str = ""             # Critical / High / Medium / Low
    kev: bool = False              # listed in CISA Known Exploited Vulnerabilities


@dataclass
class PortResult:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = "unknown"
    banner: str = ""
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    # S2 recon depth — parsed banner facts (HTTP server/title, TLS cert detail).
    # None unless the scan was run with recon enabled; keeps every existing
    # constructor and the byte-for-byte CLI output path untouched by default.
    service_info: Optional["ServiceInfo"] = None


@dataclass
class ScanMeta:
    target: str
    start_port: int
    end_port: int
    start_time: datetime
    end_time: Optional[datetime] = None
    duration: float = 0.0
    total_ports: int = 0
    open_count: int = 0
    # S2 recon depth — reverse-DNS (PTR) of the target, resolved once per scan
    # when recon is enabled. Empty string otherwise (no behaviour change).
    hostname: str = ""


@dataclass
class ScanResult:
    meta: ScanMeta
    ports: List[PortResult] = field(default_factory=list)

    @property
    def open_ports(self) -> List[PortResult]:
        return [p for p in self.ports if p.state == "open"]
