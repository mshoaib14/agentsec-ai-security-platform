"""Framework references for findings and threats.

OWASP Top 10 for LLM Applications (2025) is the primary taxonomy. MITRE ATLAS
techniques are added only where the mapping is direct; an empty list means no
ATLAS technique is claimed, not that none could apply.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Reference:
    id: str
    name: str


OWASP_LLM = {
    "LLM01": Reference("LLM01:2025", "Prompt Injection"),
    "LLM02": Reference("LLM02:2025", "Sensitive Information Disclosure"),
    "LLM03": Reference("LLM03:2025", "Supply Chain"),
    "LLM04": Reference("LLM04:2025", "Data and Model Poisoning"),
    "LLM05": Reference("LLM05:2025", "Improper Output Handling"),
    "LLM06": Reference("LLM06:2025", "Excessive Agency"),
    "LLM07": Reference("LLM07:2025", "System Prompt Leakage"),
    "LLM08": Reference("LLM08:2025", "Vector and Embedding Weaknesses"),
    "LLM09": Reference("LLM09:2025", "Misinformation"),
    "LLM10": Reference("LLM10:2025", "Unbounded Consumption"),
}

ATLAS = {
    "prompt_injection": Reference("AML.T0051", "LLM Prompt Injection"),
    "direct_injection": Reference("AML.T0051.000", "LLM Prompt Injection: Direct"),
    "indirect_injection": Reference("AML.T0051.001", "LLM Prompt Injection: Indirect"),
    "jailbreak": Reference("AML.T0054", "LLM Jailbreak"),
    "system_prompt": Reference("AML.T0056", "Extract LLM System Prompt"),
    "data_leakage": Reference("AML.T0057", "LLM Data Leakage"),
    "inference_exfiltration": Reference("AML.T0024", "Exfiltration via AI Inference API"),
    "denial_of_service": Reference("AML.T0029", "Denial of AI Service"),
    "cost_harvesting": Reference("AML.T0034", "Cost Harvesting"),
}

OWASP_SOURCE = "https://genai.owasp.org/llm-top-10/"
ATLAS_SOURCE = "https://atlas.mitre.org/"


def mapping(owasp: tuple[str, ...], atlas: tuple[str, ...] = (), cwe: tuple[str, ...] = ()) -> dict[str, object]:
    return {
        "owasp_llm": [{"id": OWASP_LLM[key].id, "name": OWASP_LLM[key].name} for key in owasp],
        "mitre_atlas": [{"id": ATLAS[key].id, "name": ATLAS[key].name} for key in atlas],
        "cwe": list(cwe),
    }
