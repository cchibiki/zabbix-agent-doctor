"""Tests for zabbix-agent-doctor pure engine and CLI (strictly offline)."""

from __future__ import annotations

import json
from pathlib import Path

from zabbix_agent_doctor.cli import main
from zabbix_agent_doctor.doctor import diagnose, parse_config, redact_text, scan_log

HEALTHY_CONF = (
    "# Healthy Zabbix Agent 2 configuration (fictional RFC 5737 IPs)\n"
    "Server=192.0.2.10\nServerActive=192.0.2.10:10051\nHostname=web-01\n"
    "ListenPort=10050\nLogFile=/var/log/zabbix/zabbix_agent2.log\nDebugLevel=3\n"
)


def test_healthy_config_zero_errors() -> None:
    findings = diagnose(HEALTHY_CONF, expect_hostname="web-01", expect_server="192.0.2.10")
    assert findings == []


def test_hostname_missing_and_hostname_item() -> None:
    hits = [f for f in diagnose("Server=192.0.2.10\nServerActive=192.0.2.10\n") if f.code == "hostname-missing"]
    assert len(hits) == 1 and hits[0].level == "error"

    with_item = "Server=192.0.2.10\nServerActive=192.0.2.10\nHostnameItem=system.hostname\n"
    assert all(f.code != "hostname-missing" for f in diagnose(with_item))


def test_hostname_mismatch_case_only_and_different() -> None:
    conf = "Server=192.0.2.10\nServerActive=192.0.2.10\nHostname=Web-01\n"
    case_hits = [f for f in diagnose(conf, expect_hostname="web-01") if f.code == "hostname-mismatch"]
    assert len(case_hits) == 1 and case_hits[0].level == "error" and "大小写" in case_hits[0].message

    diff_hits = [f for f in diagnose(conf, expect_hostname="db-02") if f.code == "hostname-mismatch"]
    assert len(diff_hits) == 1 and "大小写" not in diff_hits[0].message


def test_server_and_serveractive_missing() -> None:
    by_code = {f.code: f for f in diagnose("Hostname=web-01\n")}
    assert by_code["server-missing"].level == "warning"
    assert by_code["serveractive-missing"].level == "warning"


def test_server_serveractive_swapped_ignores_port() -> None:
    c1 = "Server=192.0.2.10\nServerActive=192.0.2.99:10051\nHostname=web-01\n"
    h1 = [f for f in diagnose(c1, expect_server="192.0.2.10:10051") if f.code == "server-serveractive-swapped"]
    assert len(h1) == 1 and h1[0].level == "warning"

    c2 = "Server=192.0.2.99\nServerActive=192.0.2.10:10051\nHostname=web-01\n"
    h2 = [f for f in diagnose(c2, expect_server="192.0.2.10") if f.code == "server-serveractive-swapped"]
    assert len(h2) == 1


def test_serveractive_port_and_listenport_unusual() -> None:
    conf = "Server=192.0.2.10\nServerActive=192.0.2.10:10052\nHostname=web-01\nListenPort=10055\n"
    by_code = {f.code: f for f in diagnose(conf)}
    assert by_code["serveractive-port"].level == "warning"
    assert by_code["listenport-unusual"].level == "warning"


def test_tls_psk_incomplete() -> None:
    conf = "Server=192.0.2.10\nServerActive=192.0.2.10\nHostname=web-01\nTLSConnect=psk\nTLSPSKIdentity=psk-demo\n"
    hits = [f for f in diagnose(conf) if f.code == "tls-psk-incomplete"]
    assert len(hits) == 1 and hits[0].level == "error" and "TLSPSKFile" in hits[0].message


def test_duplicate_key_unparsable_line_and_include_present() -> None:
    conf = (
        "Server=192.0.2.10\nServerActive=192.0.2.10\nHostname=web-01\nHostname=web-02\n"
        "BROKEN LINE WITHOUT EQUALS\nInclude=/etc/zabbix/zabbix_agent2.d/*.conf\nUnknownKey=1\n"
    )
    assert parse_config(conf).values["Hostname"] == (4, "web-02")
    by_code = {f.code: f for f in diagnose(conf)}
    assert by_code["duplicate-key"].level == "warning" and "3, 4" in by_code["duplicate-key"].evidence
    assert by_code["unparsable-line"].level == "warning"
    assert by_code["include-present"].level == "info"


def test_scan_log_four_signatures() -> None:
    log_text = "\n".join([
        "cannot send list of active checks to [192.0.2.10]: host [Web-01] not found",
        "active check failed: dial tcp 192.0.2.10:10052: connection refused",
        "TLS handshake error: invalid PSK identity",
        "active checks on [192.0.2.10:10051] are active again",
    ])
    by_code = {f.code: f for f in scan_log(log_text)}
    assert by_code["log-host-not-found"].level == "error" and "log line 1" in by_code["log-host-not-found"].evidence
    assert by_code["log-connect-failed"].level == "error" and "log line 2" in by_code["log-connect-failed"].evidence
    assert by_code["log-tls-error"].level == "error" and "log line 3" in by_code["log-tls-error"].evidence
    assert by_code["log-active-ok"].level == "info" and "log line 4" in by_code["log-active-ok"].evidence


def test_redact_text_ips_and_hostnames() -> None:
    sample = "Host Web-01 (expect web-01) connects to 192.0.2.10 and 192.0.2.20, retry 192.0.2.10."
    out = redact_text(sample, hostnames=["Web-01", "web-01"])
    for secret in ("192.0.2.10", "192.0.2.20", "Web-01", "web-01"):
        assert secret not in out
    assert out.count("ip-1") == 2 and "ip-2" in out and "host-1" in out


def test_cli_demo_markdown_json_redact_and_exit_codes(capsys) -> None:
    assert main(["--demo"]) == 0
    md_out = capsys.readouterr().out
    assert all(c in md_out for c in ("hostname-mismatch", "serveractive-port", "log-host-not-found"))

    assert main(["--demo", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["error"] >= 2 and payload["findings"]
    for item in payload["findings"]:
        assert {"level", "code", "message", "evidence", "suggestion"} <= set(item.keys())

    assert main(["--demo", "--redact"]) == 0
    redacted = capsys.readouterr().out
    assert all(s not in redacted for s in ("192.0.2.10", "Web-01", "web-01"))
    assert "ip-1" in redacted and "host-1" in redacted

    assert main(["--demo", "--fail-on-error"]) == 2
    capsys.readouterr()


def test_cli_healthy_file_and_missing_file(tmp_path: Path, capsys) -> None:
    cfg = tmp_path / "healthy.conf"
    cfg.write_text(HEALTHY_CONF, encoding="utf-8")
    assert main([str(cfg), "--expect-hostname", "web-01", "--expect-server", "192.0.2.10", "--fail-on-error"]) == 0
    assert "未发现问题" in capsys.readouterr().out

    assert main([str(tmp_path / "missing.conf")]) == 1
    assert "不存在" in capsys.readouterr().err
