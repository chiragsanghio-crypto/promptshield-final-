"""PromptShield — A Multi-Layered Security Firewall for LLM Applications."""

from .firewall import PromptShieldFirewall
from .models import (
    Action,
    Finding,
    FirewallConfig,
    FirewallDecision,
    LayerTiming,
    Severity,
    ThreatCategory,
)
from .upstream import UpstreamLLMClient

__version__ = "0.2.0"

__all__ = [
    "Action",
    "Finding",
    "FirewallConfig",
    "FirewallDecision",
    "LayerTiming",
    "PromptShieldFirewall",
    "Severity",
    "ThreatCategory",
    "UpstreamLLMClient",
    "__version__",
]
