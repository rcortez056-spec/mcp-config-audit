"""mcp-config-audit: static checks for MCP server configuration files."""

from .audit import RULES, SEVERITIES, AuditResult, Finding, audit_config, audit_text, load_config

__version__ = "0.1.0"
__all__ = [
    "RULES",
    "SEVERITIES",
    "AuditResult",
    "Finding",
    "audit_config",
    "audit_text",
    "load_config",
    "__version__",
]
