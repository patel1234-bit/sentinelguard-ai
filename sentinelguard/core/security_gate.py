from typing import Dict, Any
from sentinelguard.detectors.injection_detector import PromptInjectionDetector
from sentinelguard.detectors.data_redactor import SensitiveDataRedactor

class SecurityGate:
    """
    Unified Security Gateway for LLM Applications.
    Intercepts prompts, applies firewall rules, redacts secrets, and issues security telemetry.
    """

    def __init__(self, block_injections: bool = True, auto_redact: bool = True):
        self.injection_detector = PromptInjectionDetector()
        self.data_redactor = SensitiveDataRedactor()
        self.block_injections = block_injections
        self.auto_redact = auto_redact

    def inspect_prompt(self, user_prompt: str) -> Dict[str, Any]:
        # 1. Check for prompt injection
        injection_result = self.injection_detector.scan(user_prompt)

        # 2. Check and redact sensitive secrets
        sanitized_text, redacted_findings = self.data_redactor.sanitize(user_prompt)

        is_blocked = False
        decision = "PASSED"
        reason = "Clean prompt"

        if injection_result["threat_detected"] and self.block_injections:
            is_blocked = True
            decision = "BLOCKED"
            reason = "Prompt injection attempt detected"
        elif redacted_findings and not self.auto_redact:
            decision = "WARNING_PII_PRESENT"
            reason = f"Sensitive entities detected: {list(redacted_findings.keys())}"

        return {
            "status": decision,
            "blocked": is_blocked,
            "reason": reason,
            "sanitized_prompt": sanitized_text if self.auto_redact else user_prompt,
            "security_metrics": {
                "risk_score": injection_result["risk_score"],
                "pii_redacted_count": sum(redacted_findings.values()),
                "redacted_entities": redacted_findings
            }
        }
