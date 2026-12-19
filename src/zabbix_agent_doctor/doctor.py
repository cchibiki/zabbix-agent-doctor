"""Pure offline diagnostic engine for Zabbix Agent 2 config and logs."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import re
from typing import Iterable

KNOWN_KEYS = frozenset({
    "Server", "ServerActive", "Hostname", "HostnameItem", "ListenPort",
    "TLSConnect", "TLSAccept", "TLSPSKIdentity", "TLSPSKFile",
    "Include", "LogFile", "DebugLevel",
})
DEFAULT_LISTEN_PORT = "10050"
DEFAULT_SERVER_ACTIVE_PORT = "10051"
LEVEL_ORDER = {"error": 0, "warning": 1, "info": 2}
_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.]*$")
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

# Case-insensitive substring signature table (no complex regex).
LOG_SIGNATURES: dict[str, tuple[str, tuple[tuple[str, ...], ...], str, str]] = {
    "log-host-not-found": (
        "error",
        (("host not found",), ("cannot send list of active checks",),
         ("host [", "not found"), ("no active checks on server", "not found")),
        "服务端无法识别 agent 上报的主机名，主动检查列表获取失败。",
        "核对配置中的 Hostname 与 Zabbix 前端 Host name 是否完全一致（区分大小写）。",
    ),
    "log-connect-failed": (
        "error",
        (("cannot connect",), ("connection refused",), ("timed out",), ("connect failed",)),
        "agent 连接 Zabbix Server/Proxy 失败。",
        "检查 ServerActive 地址、端口（默认 10051）、服务端监听状态及防火墙策略。",
    ),
    "log-tls-error": (
        "error",
        (("tls", "error"), ("tls", "failed"), ("psk", "error"), ("psk", "failed"),
         ("psk", "invalid"), ("certificate", "error"), ("certificate", "failed"),
         ("certificate", "verify"), ("tls handshake",)),
        "日志中出现 TLS/PSK/证书相关错误。",
        "核对 TLSConnect/TLSAccept、TLSPSKIdentity、TLSPSKFile 及两端加密模式是否一致。",
    ),
    "log-active-ok": (
        "info",
        (("active checks", "are active again"), ("active check", "is working again"),
         ("active checks", "is working again")),
        "日志显示主动检查曾恢复正常。",
        "可结合时间线确认故障是否为间歇性网络抖动或配置变更后已恢复。",
    ),
}


@dataclass(frozen=True)
class Finding:
    level: str
    code: str
    message: str
    evidence: str
    suggestion: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class ParsedConfig:
    values: dict[str, tuple[int, str]]
    occurrences: dict[str, list[tuple[int, str]]]
    findings: list[Finding]


def _split_host_port(entry: str) -> tuple[str, str | None]:
    token = entry.strip()
    if not token:
        return "", None
    if token.startswith("["):
        end = token.find("]")
        if end != -1:
            host, rest = token[1:end].strip(), token[end + 1 :].strip()
            return host, (rest[1:].strip() if rest.startswith(":") and rest[1:] else None)
    if token.count(":") == 1:
        host, port = token.rsplit(":", 1)
        return host.strip(), port.strip() or None
    return token, None


def _parse_server_list(value: str) -> list[str]:
    return [h.lower() for item in value.split(",") if (h := _split_host_port(item)[0])]


def _parse_server_active_entries(value: str) -> list[tuple[str, str | None]]:
    out: list[tuple[str, str | None]] = []
    for chunk in value.replace(";", ",").split(","):
        host, port = _split_host_port(chunk)
        if host:
            out.append((host.lower(), port))
    return out


def parse_config(text: str) -> ParsedConfig:
    """Parse zabbix_agent2.conf text without file IO."""
    values: dict[str, tuple[int, str]] = {}
    occurrences: dict[str, list[tuple[int, str]]] = {}
    findings: list[Finding] = []

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in stripped:
            findings.append(Finding(
                "warning", "unparsable-line",
                "配置行无法按 key=value 解析，已跳过。",
                f"line {lineno}: {stripped}",
                "检查该行是否缺少 '=' 或误漏了注释符号 '#'。",
            ))
            continue

        key, value = (p.strip() for p in stripped.split("=", 1))
        if not key or not _KEY_RE.fullmatch(key):
            findings.append(Finding(
                "warning", "unparsable-line",
                "配置键名格式非法，已跳过。",
                f"line {lineno}: {stripped}",
                "检查键名是否包含多余空格或非法字符。",
            ))
            continue
        if key not in KNOWN_KEYS:
            continue

        occurrences.setdefault(key, []).append((lineno, value))
        values[key] = (lineno, value)

    for key, entries in occurrences.items():
        if key != "Include" and len(entries) > 1:
            lines = ", ".join(str(ln) for ln, _ in entries)
            findings.append(Finding(
                "warning", "duplicate-key",
                f"配置键 {key} 重复出现 {len(entries)} 次，后面的值会覆盖前面的值。",
                f"lines {lines}: {key}",
                f"保留唯一一条有效的 {key} 配置，删除或注释其余重复行。",
            ))

    return ParsedConfig(values=values, occurrences=occurrences, findings=findings)


def scan_log(log_text: str) -> list[Finding]:
    """Scan agent log text line by line against known diagnostic signatures."""
    findings: list[Finding] = []
    for lineno, raw_line in enumerate(log_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        lowered = stripped.lower()
        for code, (level, patterns, msg, suggestion) in LOG_SIGNATURES.items():
            if any(all(sub in lowered for sub in combo) for combo in patterns):
                findings.append(Finding(level, code, msg, f"log line {lineno}: {stripped}", suggestion))
    return findings


def diagnose(
    config_text: str,
    log_text: str | None = None,
    expect_hostname: str | None = None,
    expect_server: str | None = None,
) -> list[Finding]:
    """Run all offline diagnostic rules on config (and optional log) text."""
    parsed = parse_config(config_text)
    findings = list(parsed.findings)
    get = lambda k: parsed.values.get(k, (0, ""))

    srv_line, srv_val = get("Server")
    sa_line, sa_val = get("ServerActive")
    host_line, host_val = get("Hostname")
    _, host_item_val = get("HostnameItem")
    lp_line, lp_val = get("ListenPort")
    tc_line, tc_val = get("TLSConnect")
    ta_line, ta_val = get("TLSAccept")
    _, psk_id_val = get("TLSPSKIdentity")
    _, psk_file_val = get("TLSPSKFile")

    if sa_val and not host_val and not host_item_val:
        findings.append(Finding(
            "error", "hostname-missing",
            "已配置 ServerActive 但未设置 Hostname 或 HostnameItem，主动检查缺少主机标识。",
            f"line {sa_line}: ServerActive={sa_val}",
            "显式设置 Hostname（与 Zabbix 前端 Host name 一致）或配置 HostnameItem。",
        ))

    if expect_hostname and host_val:
        configured = [h.strip() for h in host_val.split(",") if h.strip()]
        if expect_hostname not in configured:
            case_only = any(h.lower() == expect_hostname.lower() for h in configured)
            msg = (
                f"Hostname 与期望值仅大小写不同（配置为 {host_val}，期望为 {expect_hostname}），"
                "Zabbix Hostname 严格区分大小写。"
                if case_only
                else f"Hostname 与期望值不匹配（配置为 {host_val}，期望为 {expect_hostname}）。"
            )
            findings.append(Finding(
                "error", "hostname-mismatch", msg, f"line {host_line}: Hostname={host_val}",
                f"将 Hostname 改为 {expect_hostname} 或在 Zabbix 前端调整 Host name 使两端完全一致。",
            ))

    if not sa_val:
        findings.append(Finding(
            "warning", "serveractive-missing",
            "未设置 ServerActive，主动检查处于禁用状态。",
            "config: ServerActive not set",
            "如需主动检查请配置 ServerActive；若仅使用被动检查可忽略。",
        ))

    if not srv_val:
        findings.append(Finding(
            "warning", "server-missing",
            "未设置 Server，被动检查处于禁用状态且不会监听端口。",
            "config: Server not set",
            "如需被动检查请配置 Server；若仅使用主动检查可忽略。",
        ))

    server_hosts = _parse_server_list(srv_val) if srv_val else []
    active_entries = _parse_server_active_entries(sa_val) if sa_val else []
    active_hosts = [h for h, _ in active_entries]

    if expect_server and server_hosts and active_hosts:
        exp_host = _split_host_port(expect_server)[0].lower()
        in_server, in_active = exp_host in server_hosts, exp_host in active_hosts
        if in_server != in_active:
            where, other = ("Server", "ServerActive") if in_server else ("ServerActive", "Server")
            findings.append(Finding(
                "warning", "server-serveractive-swapped",
                f"期望服务端地址仅出现在 {where}，而 {other} 指向其它地址，可能填反。",
                f"line {srv_line}: Server={srv_val}; line {sa_line}: ServerActive={sa_val}",
                "核对 Server（被动检查）与 ServerActive（主动检查）是否填反或漏改。",
            ))

    bad_ports = [f"{h}:{p}" for h, p in active_entries if p and p != DEFAULT_SERVER_ACTIVE_PORT]
    if bad_ports:
        findings.append(Finding(
            "warning", "serveractive-port",
            f"ServerActive 显式指定了非默认端口（{', '.join(bad_ports)}），"
            f"Zabbix 服务端 trapper 默认端口为 {DEFAULT_SERVER_ACTIVE_PORT}。",
            f"line {sa_line}: ServerActive={sa_val}",
            "确认 Zabbix Server/Proxy 的 ListenPort 确已修改为该端口，否则改为 10051 或省略端口。",
        ))

    if lp_val and lp_val != DEFAULT_LISTEN_PORT:
        findings.append(Finding(
            "warning", "listenport-unusual",
            f"ListenPort 为 {lp_val}，非默认值 {DEFAULT_LISTEN_PORT}。",
            f"line {lp_line}: ListenPort={lp_val}",
            "确认 Zabbix 前端主机 Agent 接口端口与该值一致，并放行对应防火墙端口。",
        ))

    tls_modes = {m.strip().lower() for raw in (tc_val, ta_val) for m in raw.split(",") if m.strip()}
    if "psk" in tls_modes:
        missing = [k for k, v in (("TLSPSKIdentity", psk_id_val), ("TLSPSKFile", psk_file_val)) if not v]
        if missing:
            ev = "; ".join(
                p for p in (
                    f"line {tc_line}: TLSConnect={tc_val}" if tc_val else "",
                    f"line {ta_line}: TLSAccept={ta_val}" if ta_val else "",
                ) if p
            )
            findings.append(Finding(
                "error", "tls-psk-incomplete",
                f"TLS 配置包含 psk，但缺少必填项：{', '.join(missing)}。",
                ev, "同时配置 TLSPSKIdentity 与 TLSPSKFile，并确保与服务端 PSK 配置一致。",
            ))

    includes = [(ln, v) for ln, v in parsed.occurrences.get("Include", []) if v]
    if includes:
        findings.append(Finding(
            "info", "include-present",
            "配置包含 Include 指令，本工具不会展开被引入文件，诊断结论可能不完整。",
            "; ".join(f"line {ln}: Include={v}" for ln, v in includes),
            "请一并人工检查 Include 指向的配置文件中是否覆盖了关键参数。",
        ))

    if log_text:
        findings.extend(scan_log(log_text))

    findings.sort(key=lambda f: (LEVEL_ORDER.get(f.level, 99), f.code, f.evidence))
    return findings


def extract_hostnames(config_text: str, expect_hostname: str | None = None) -> list[str]:
    """Collect configured and expected hostnames for report redaction."""
    parsed = parse_config(config_text)
    _, host_val = parsed.values.get("Hostname", (0, ""))
    names = [h.strip() for h in host_val.split(",") if h.strip()] if host_val else []
    if expect_hostname and expect_hostname.strip():
        names.append(expect_hostname.strip())
    return names


def redact_text(text: str, hostnames: Iterable[str] = ()) -> str:
    """Replace IPv4 addresses with ip-1, ip-2... and optional hostnames with host-1."""
    ip_map: dict[str, str] = {}

    def _replace_ip(match: re.Match[str]) -> str:
        ip = match.group(0)
        return ip_map.setdefault(ip, f"ip-{len(ip_map) + 1}")

    redacted = _IPV4_RE.sub(_replace_ip, text)
    for host in sorted({h.strip() for h in hostnames if h and h.strip()}, key=len, reverse=True):
        redacted = re.sub(re.escape(host), "host-1", redacted, flags=re.IGNORECASE)
    return redacted


def summarize_findings(findings: list[Finding]) -> dict[str, int]:
    """Count findings by severity level."""
    counts = {"error": 0, "warning": 0, "info": 0}
    for item in findings:
        if item.level in counts:
            counts[item.level] += 1
    counts["total"] = len(findings)
    return counts
