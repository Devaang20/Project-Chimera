"""Security regression tests for libvirt isolation XML, fake DNS, and CES replay schema."""

from __future__ import annotations

import importlib.util
import json
import struct
import xml.etree.ElementTree as ET
from pathlib import Path

import jsonschema

from chimera_sandbox.controls import AdminSafetyLimits
from chimera_sandbox.pcap_capture import HostPcapCapture
from chimera_sandbox.vm_manager import SandboxVMManager

REPO_ROOT = Path(__file__).resolve().parents[3]
SANDBOX_DIR = REPO_ROOT / "sandbox"


def test_isolated_libvirt_network_has_no_forward_mode() -> None:
    net_xml = SANDBOX_DIR / "libvirt" / "network-isolated.xml"
    root = ET.fromstring(net_xml.read_text(encoding="utf-8"))
    assert root.find("forward") is None, "Isolated network MUST NOT define <forward> (no NAT/Internet)"
    domain = root.find("domain")
    assert domain is not None and domain.attrib.get("localOnly") == "yes"


def test_rendered_domain_templates_enforce_isolation_invariants() -> None:
    mgr = SandboxVMManager(AdminSafetyLimits(max_vcpus=2, max_memory_mib=2048))
    templates_dir = SANDBOX_DIR / "libvirt"

    for platform in ("linux", "windows"):
        rendered = mgr.render_domain_xml(
            templates_dir=templates_dir,
            platform=platform,
            domain_name=f"chimera-test-{platform}",
            overlay_path=Path("/var/lib/chimera/runs/j_1/overlay.qcow2"),
            virtio_socket_path=Path("/var/lib/chimera/runs/j_1/agent.sock"),
            tap_iface="chimtest1",
        )
        assert "-sandbox" in rendered
        assert "elevateprivileges=deny" in rendered
        assert 'model="apparmor"' in rendered
        assert 'network="chimera-isolated"' in rendered
        assert 'name="org.chimera.agent.0"' in rendered
        assert "<filesystem" not in rendered, "Shared folders must be disabled"
        assert "<hostdev" not in rendered, "USB/PCI passthrough must be disabled"
        assert 'model="none"' in rendered  # USB controller disabled


def test_fake_dns_resolves_any_domain_to_isolated_bridge() -> None:
    spec = importlib.util.spec_from_file_location("fake_dns", SANDBOX_DIR / "network-sim" / "fake_dns.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # Minimal DNS A query for "evil.example"
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"\x04evil\x07example\x00"
    qtail = struct.pack(">HH", 1, 1)  # Type A, Class IN
    resp, parsed_name = mod.build_dns_response(header + qname + qtail, "10.13.37.1")

    assert parsed_name == "evil.example"
    assert resp[:2] == b"\x12\x34"
    assert resp[-4:] == bytes([10, 13, 37, 1])


def test_recorded_windows_etw_replay_matches_ces_schema() -> None:
    schema = json.loads((SANDBOX_DIR / "schemas" / "ces_event.schema.json").read_text(encoding="utf-8"))
    replay_file = SANDBOX_DIR / "replay" / "windows_etw_sample.jsonl"
    lines = [ln for ln in replay_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) >= 50
    for line in lines:
        event = json.loads(line)
        jsonschema.validate(instance=event, schema=schema)
        assert event["platform"] == "windows"


def test_linux_dropper_replay_matches_ces_schema_and_demo_threshold() -> None:
    schema = json.loads((SANDBOX_DIR / "schemas" / "ces_event.schema.json").read_text(encoding="utf-8"))
    replay_file = SANDBOX_DIR / "replay" / "linux_dropper_sample.jsonl"
    events = [json.loads(ln) for ln in replay_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    for ev in events:
        jsonschema.validate(instance=ev, schema=schema)
        assert ev["platform"] == "linux"
    net_connects = [e for e in events if e["type"] == "net.connect"]
    assert len(net_connects) == 18  # Triggers > 15 connections / 60s demo threshold
    assert net_connects[0]["details"]["ip"] == "10.13.37.1"
    assert net_connects[0]["details"]["port"] == 4444
    empty_pcap = HostPcapCapture.summarize_pcap(Path("/nonexistent-chimera-test.pcap"))
    assert empty_pcap["dns"] == empty_pcap["dns_queries"] == []
    assert empty_pcap["http"] == empty_pcap["http_requests"] == []
    assert empty_pcap["ips"] == empty_pcap["unique_ips"] == []


def test_run_result_and_dynamic_worker_control_contract() -> None:
    from chimera_sandbox import classify_coverage, control_dynamic_job

    run_schema = json.loads((SANDBOX_DIR / "schemas" / "run_result.schema.json").read_text(encoding="utf-8"))
    result = classify_coverage(
        job_id="j_contract",
        platform="linux",
        duration_configured_s=60.0,
        duration_actual_s=5.0,
        events_total=24,
        events_lost=0,
        termination_reason="SAMPLE_EXITED",
        evasion_indicators=["dmi_vm_check"],
    )
    jsonschema.validate(instance=result.to_dict(), schema=run_schema)

    ext = control_dynamic_job(
        job_id="j_contract",
        action="extend",
        admin_limits={"max_duration_s": 180},
        requested_duration_s=9999,
    )
    assert ext["effective_s"] == 180


def test_frontend_safety_limit_aliases_and_extend_sec_delta(tmp_path) -> None:
    from chimera_sandbox import build_safety_limits, control_dynamic_job

    limits = build_safety_limits(
        {
            "max_duration_sec": 300,
            "max_vcpus": 2,
            "max_memory_mb": 2048,
            "max_disk_write_mb": 500,
            "max_packets_per_s": 1000,
        }
    )
    assert limits.max_duration_s == 300
    assert limits.max_memory_mib == 2048
    assert limits.max_disk_write_bytes == 500 * 1024 * 1024
    assert limits.max_packets_per_sec == 1000

    run_dir = tmp_path / "j_delta"
    run_dir.mkdir()
    (run_dir / "deadline_s").write_text("120", encoding="utf-8")

    ext1 = control_dynamic_job(
        job_id="j_delta",
        action="extend",
        admin_limits={"max_duration_sec": 150},
        extend_sec=60,
        work_root=tmp_path,
    )
    assert ext1["effective_s"] == 150  # 120 + 60 = 180, clamped to admin max 150
    assert (run_dir / "deadline_s").read_text(encoding="utf-8") == "150"
