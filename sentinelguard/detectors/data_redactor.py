import re
from typing import Dict, Any, Tuple

class SensitiveDataRedactor:
    """
    Scans and redacts PII (Personally Identifiable Information), API tokens,
    passwords, and secrets before passing prompts to LLMs or public APIs.
    """

    PATTERNS = {
        "EMAIL": r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+",
        "IPV4_ADDRESS": r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b",
        "CREDIT_CARD": r"\b(?:\d{4}[-\s]?){3}\d{4}\b",
        "OPENAI_API_KEY": r"sk-[a-zA-Z0-9]{32,}",
        "GITHUB_TOKEN": r"ghp_[a-zA-Z0-9]{36}",
        "JWT_TOKEN": r"eyJ[a-zA-Z0-9-_]+\.eyJ[a-zA-Z0-9-_]+\.[a-zA-Z0-9-_]+"
    }

    def __init__(self):
        self.compiled_patterns = {k: re.compile(v) for k, v in self.PATTERNS.items()}

    def sanitize(self, text: str) -> Tuple[str, Dict[str, int]]:
        redacted_text = text
        findings = {}

        for entity_type, regex in self.compiled_patterns.items():
            matches = regex.findall(redacted_text)
            if matches:
                findings[entity_type] = len(matches)
                redacted_text = regex.sub(f"[REDACTED_{entity_type}]", redacted_text)

        return redacted_text, findings
