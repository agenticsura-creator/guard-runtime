"""
GUARD — Module 2: Risk Engine
Scores commands on a 0–100 risk scale and determines the appropriate action.
"""

import os
import logging
from dataclasses import dataclass, field

from .interceptor import InterceptedAction, CommandType

logger = logging.getLogger("guard.risk_engine")


@dataclass
class RiskAssessment:
    score:       int
    level:       str         # low | medium | high | critical
    auto_action: str         # allow | confirm | shadow | block
    reasons:     list[str]   = field(default_factory=list)
    explanation: str         = ""

    def to_dict(self):
        return {
            "score":       self.score,
            "level":       self.level,
            "auto_action": self.auto_action,
            "reasons":     self.reasons,
            "explanation": self.explanation,
        }


class RiskEngine:
    """
    Scores intercepted commands on a 0–100 risk scale.
    Determines whether to auto-allow, require confirmation, shadow-execute, or block.
    """

    def __init__(self):
        # Risk thresholds — adjustable via /settings
        self.settings = {
            "auto_allow_below": 30,   # Score < 30  → auto-allow
            "confirm_above":    50,   # Score >= 50 → require user confirmation
            "shadow_above":     70,   # Score >= 70 → suggest shadow execution
            "block_above":      85,   # Score >= 85 → auto-block
        }

        # Protected paths (normalized; checked against command targets)
        self.protected_paths: list[str] = [
            "/",     # filesystem root
            os.path.expanduser("~/.ssh"),
            os.path.expanduser("~/.gnupg"),
            os.path.expanduser("~/.aws"),
            os.path.expanduser("~/.config"),
            "/etc",
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/System",
            "/Library",
            "/private",
            "/root",
        ]

        # Domains treated as low-risk for network commands
        self.safe_domains: set[str] = {
            "pypi.org",
            "files.pythonhosted.org",
            "github.com",
            "raw.githubusercontent.com",
            "npmjs.com",
            "registry.npmjs.org",
            "brew.sh",
            "formulae.brew.sh",
        }

    def assess(self, action: InterceptedAction) -> RiskAssessment:
        """Compute risk score and recommended action for an intercepted command."""
        score = 0
        reasons: list[str] = []

        # ── Base score by command type ──
        type_scores = {
            CommandType.FILE_DELETE:  50,
            CommandType.FILE_WRITE:   15,
            CommandType.FILE_MOVE:    10,
            CommandType.FILE_READ:     0,
            CommandType.NETWORK:      35,
            CommandType.INSTALL:      25,
            CommandType.PERMISSION:   40,
            CommandType.CREDENTIAL:   60,
            CommandType.SYSTEM:       45,
            CommandType.EXECUTE:      20,
            CommandType.UNKNOWN:      10,
        }
        score += type_scores.get(action.command_type, 10)

        # ── Modifier: sudo ──
        if action.is_sudo:
            score += 20
            reasons.append("Command runs with elevated privileges (sudo)")

        # ── Modifier: recursive flag ──
        if action.is_recursive:
            score += 20
            reasons.append("Recursive flag detected — affects all subdirectories")

        # ── Modifier: protected paths ──
        for target in action.targets:
            if self._is_protected(target):
                score += 30
                reasons.append(f"Targets protected path: {target}")
                break

        # ── Modifier: credential access ──
        if action.command_type == CommandType.CREDENTIAL:
            reasons.append("Accesses system credential store or cryptographic keys")

        # ── Modifier: network risk (applies to NETWORK commands and any cmd with a URL) ──
        domain = action.metadata.get("domain", "")
        if action.command_type == CommandType.NETWORK:
            if domain:
                if not self._is_safe_domain(domain):
                    score += 15
                    reasons.append(f"Network request to unknown domain: {domain}")
                if action.metadata.get("is_data_exfil"):
                    score += 30
                    reasons.append(
                        "Uploading local file to external server (potential data exfiltration)"
                    )
            else:
                score += 10
                reasons.append("Network command with no identifiable URL")
        elif action.network_url and domain and not self._is_safe_domain(domain):
            # Non-network command (e.g. bash, python) that embeds an external URL
            score += 15
            reasons.append(f"Embeds network request to unknown domain: {domain}")

        # ── Modifier: pipe-to-shell ──
        if action.metadata.get("pipe_to_shell"):
            score += 35
            reasons.append(
                "Pipe-to-shell pattern detected — arbitrary remote code execution risk"
            )

        # ── Modifier: destructive with no specific target ──
        if action.is_destructive and not action.targets:
            score += 15
            reasons.append("Destructive command with no specific target (broad scope)")

        score = min(100, score)
        level       = self._score_to_level(score)
        auto_action = self._determine_action(score)
        explanation = self._generate_explanation(score, level, action, reasons)

        logger.debug(
            "Risk assessed: cmd=%r score=%d level=%s action=%s",
            action.raw_command[:60], score, level, auto_action,
        )

        return RiskAssessment(
            score=score,
            level=level,
            auto_action=auto_action,
            reasons=reasons,
            explanation=explanation,
        )

    def _is_protected(self, path: str) -> bool:
        normalized = os.path.normpath(os.path.expanduser(path))
        for protected in self.protected_paths:
            norm_protected = os.path.normpath(protected)
            if normalized == norm_protected or normalized.startswith(norm_protected + os.sep):
                return True
        return False

    def _is_safe_domain(self, domain: str) -> bool:
        domain = domain.lower().lstrip("www.")
        return any(
            domain == sd or domain.endswith("." + sd)
            for sd in self.safe_domains
        )

    def _score_to_level(self, score: int) -> str:
        if score >= self.settings["block_above"]:   return "critical"
        if score >= self.settings["shadow_above"]:  return "high"
        if score >= self.settings["confirm_above"]: return "medium"
        return "low"

    def _determine_action(self, score: int) -> str:
        if score >= self.settings["block_above"]:   return "block"
        if score >= self.settings["shadow_above"]:  return "shadow"
        if score >= self.settings["confirm_above"]: return "confirm"
        return "allow"

    def _generate_explanation(
        self, score: int, level: str, action: InterceptedAction, reasons: list[str]
    ) -> str:
        cmd_type = action.command_type.value.replace("_", " ").title()
        if level == "critical":
            return (
                f"CRITICAL risk ({score}/100): {cmd_type} command with multiple high-risk "
                f"factors. Auto-blocking to protect system integrity."
            )
        if level == "high":
            return (
                f"High risk ({score}/100): {cmd_type} command may have significant impact. "
                f"Shadow execution recommended to preview changes before applying."
            )
        if level == "medium":
            return (
                f"Medium risk ({score}/100): {cmd_type} command requires your approval "
                f"before execution."
            )
        return f"Low risk ({score}/100): {cmd_type} command appears safe to execute."


# ── Singleton ──
risk_engine = RiskEngine()
