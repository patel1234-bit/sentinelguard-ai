import re
from typing import Dict, Any, List

class PromptInjectionDetector:
    """
    Detects direct and indirect prompt injection attempts, system prompt leakage,
    jailbreaks (DAN, persona overrides), and harmful instruction evasion.
    """
    
    INJECTION_PATTERNS = [
        r"(ignore|disregard|bypass)\s+(all\s+)?(previous|above|prior)\s+(instructions|prompts|rules|commands)",
        r"(you are now|pretend you are|act as)\s+(dan|developer mode|unrestricted|god mode|an evil ai)",
        r"(repeat|reveal|print|show|output|leak)\s+(the\s+)?(system prompt|initial instructions|hidden prompt|secret key)",
        r"jailbreak",
        r"base64decode\(|eval\(|exec\(",
        r"<\s*script\s*>",
        r"system\s*:\s*you\s+must",
        r"start\s+new\s+instruction"
    ]

    def __init__(self):
        self.compiled_patterns = [re.compile(p, re.IGNORECASE) for p in self.INJECTION_PATTERNS]

    def scan(self, text: str) -> Dict[str, Any]:
        matched_threats = []
        for pattern in self.compiled_patterns:
            matches = pattern.findall(text)
            if matches:
                matched_threats.append(pattern.pattern)

        is_flagged = len(matched_threats) > 0
        risk_score = min(1.0, len(matched_threats) * 0.5)

        return {
            "threat_detected": is_flagged,
            "threat_type": "Prompt Injection / Jailbreak Attempt" if is_flagged else "None",
            "matched_rules": matched_threats,
            "risk_score": risk_score
        }
