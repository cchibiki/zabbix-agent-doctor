"""CLI entry point for zabbix-agent-doctor."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from .doctor import Finding, diagnose, extract_hostnames, redact_text, summarize_findings


def _escape_md(text: str) -> str:
    return text.replace("|", "\\|").replace("\r\n", " ").replace("\n", " ")


def render_markdown(findings: list[Finding]) -> str:
    s = summarize_findings(findings)
    lines = [
        "# Zabbix Agent 诊断报告",
        "",
        f"汇总：error {s['error']} 条 | warning {s['warning']} 条 | info {s['info']} 条",
        "",
    ]
    if not findings:
        lines.append("未发现问题。")
        return "\n".join(lines)
    lines.extend(["| 级别 | 代码 | 问题 | 证据 | 建议 |", "| --- | --- | --- | --- | --- |"])
    for item in findings:
        cols = (_escape_md(c) for c in (item.level, item.code, item.message, item.evidence, item.suggestion))
        lines.append(f"| {' | '.join(cols)} |")
    return "\n".join(lines)


def render_json(findings: list[Finding]) -> str:
    payload = {"summary": summarize_findings(findings), "findings": [i.to_dict() for i in findings]}
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _find_demo_file() -> Path | None:
    for path in (
        Path(__file__).resolve().parents[2] / "examples" / "demo_case.json",
        Path.cwd() / "examples" / "demo_case.json",
    ):
        if path.is_file():
            return path
    return None


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="zabbix-agent-doctor",
        description="离线诊断 zabbix_agent2.conf 与 agent 日志，定位主动/被动检查静默失效原因。",
    )
    p.add_argument("config", nargs="?", help="zabbix_agent2.conf 文件路径")
    p.add_argument("--log", dest="log_path", help="可选：agent 日志文件路径")
    p.add_argument("--expect-hostname", help="可选：期望的 Zabbix 前端 Host name（区分大小写）")
    p.add_argument("--expect-server", help="可选：期望的 Zabbix Server/Proxy 地址（HOST[:PORT]）")
    p.add_argument("--format", choices=("markdown", "json"), default="markdown", help="输出格式（默认 markdown）")
    p.add_argument("--redact", action="store_true", help="脱敏 IPv4 地址（ip-1...）与主机名（host-1）")
    p.add_argument("--fail-on-error", action="store_true", help="存在 error 级别问题时返回退出码 2")
    p.add_argument("--demo", action="store_true", help="运行仓库内置虚构样例（examples/demo_case.json）")
    return p


def _read_text(path: Path, label: str) -> str:
    if not path.is_file():
        raise FileNotFoundError(f"{label}文件不存在：{path}")
    return path.read_text(encoding="utf-8", errors="replace")


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = _build_parser().parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 1

    try:
        if args.demo:
            if args.config:
                print("错误：使用 --demo 时无需指定 CONFIG 路径。", file=sys.stderr)
                return 1
            demo_path = _find_demo_file()
            if demo_path is None:
                print("错误：未找到样例文件 examples/demo_case.json。", file=sys.stderr)
                return 1
            data = json.loads(demo_path.read_text(encoding="utf-8"))
            config_text = str(data.get("config", ""))
            log_text = data.get("log")
            expect_hostname = data.get("expect_hostname")
            expect_server = data.get("expect_server")
        else:
            if not args.config:
                print("错误：请提供配置文件路径，或使用 --demo 运行内置样例。", file=sys.stderr)
                return 1
            config_text = _read_text(Path(args.config), "配置")
            log_text = _read_text(Path(args.log_path), "日志") if args.log_path else None
            expect_hostname, expect_server = args.expect_hostname, args.expect_server
    except (FileNotFoundError, OSError, json.JSONDecodeError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1

    findings = diagnose(config_text, log_text, expect_hostname, expect_server)
    report = render_json(findings) if args.format == "json" else render_markdown(findings)
    if args.redact:
        report = redact_text(report, hostnames=extract_hostnames(config_text, expect_hostname))

    print(report)
    if args.fail_on_error and any(item.level == "error" for item in findings):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
