"""Host-side PCAP capture on the isolated virtual bridge (chimera-br0).

PCAP is captured on the host so malware inside the VM cannot tamper with it.
"""

from __future__ import annotations

import shutil
import signal
import subprocess
from pathlib import Path
from typing import Any


class HostPcapCapture:
    """Manages host-side tcpdump on the isolated libvirt bridge per job."""

    def __init__(self, bridge_iface: str = "chimera-br0", tcpdump_bin: str = "tcpdump") -> None:
        self.bridge_iface = bridge_iface
        self.tcpdump_bin = tcpdump_bin
        self._proc: subprocess.Popen[bytes] | None = None
        self.pcap_path: Path | None = None

    def start(self, output_pcap: Path) -> Path:
        output_pcap.parent.mkdir(parents=True, exist_ok=True)
        self.pcap_path = output_pcap
        self._proc = subprocess.Popen(
            [
                self.tcpdump_bin,
                "-i",
                self.bridge_iface,
                "-nn",
                "-U",  # packet-buffered flush
                "-w",
                str(output_pcap),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return output_pcap

    def stop(self) -> Path | None:
        if self._proc is not None and self._proc.poll() is None:
            try:
                self._proc.send_signal(signal.SIGINT)
                self._proc.wait(timeout=5)
            except Exception:
                self._proc.kill()
                self._proc.wait(timeout=2)
        self._proc = None
        return self.pcap_path

    @staticmethod
    def summarize_pcap(pcap_path: Path) -> dict[str, Any]:
        """Extract DNS queries, HTTP requests, unique IPs, and packet count via tshark if available."""
        summary: dict[str, Any] = {
            "dns_queries": [],
            "dns": [],
            "http_requests": [],
            "http": [],
            "unique_ips": [],
            "ips": [],
            "total_packets": 0,
        }
        if not pcap_path.exists() or shutil.which("tshark") is None:
            return summary

        dns_out = subprocess.run(
            ["tshark", "-r", str(pcap_path), "-Y", "dns.qry.name", "-T", "fields", "-e", "dns.qry.name"],
            capture_output=True,
            text=True,
            check=False,
        )
        summary["dns_queries"] = sorted({line.strip() for line in dns_out.stdout.splitlines() if line.strip()})

        http_out = subprocess.run(
            [
                "tshark",
                "-r",
                str(pcap_path),
                "-Y",
                "http.request",
                "-T",
                "fields",
                "-e",
                "http.request.method",
                "-e",
                "http.host",
                "-e",
                "http.request.uri",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        for line in http_out.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) >= 3:
                summary["http_requests"].append(
                    {"method": parts[0], "host": parts[1], "uri": parts[2]}
                )

        ip_out = subprocess.run(
            ["tshark", "-r", str(pcap_path), "-T", "fields", "-e", "ip.dst"],
            capture_output=True,
            text=True,
            check=False,
        )
        ips = [line.strip() for line in ip_out.stdout.splitlines() if line.strip()]
        summary["total_packets"] = len(ips)
        summary["unique_ips"] = sorted(set(ips))
        summary["dns"] = summary["dns_queries"]
        summary["http"] = summary["http_requests"]
        summary["ips"] = summary["unique_ips"]
        return summary
