"""Offline diagnostic tool for Zabbix Agent 2 configurations and logs."""

from .doctor import (
    Finding, ParsedConfig, diagnose, extract_hostnames,
    parse_config, redact_text, scan_log, summarize_findings,
)

__all__ = [
    "Finding", "ParsedConfig", "diagnose", "extract_hostnames",
    "parse_config", "redact_text", "scan_log", "summarize_findings",
]
