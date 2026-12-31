"""확정 차단. stage2 와 AI 를 건너뛸 조건. 판정 엔진의 규칙과는 별개다."""
from __future__ import annotations

from contracts.models_v1_2_3 import FindingBundle, FindingCategory, Severity

_HIGH = {Severity.HIGH, Severity.CRITICAL}
_WHEN_HIGH = {FindingCategory.MALWARE, FindingCategory.MALICIOUS_LOGIC, FindingCategory.TAMPERING}


def is_hard_block(finding: FindingBundle) -> bool:
    """SECRET 은 심각도와 상관없이, 나머지 세 분류는 HIGH·CRITICAL 만."""
    if finding.category == FindingCategory.SECRET:
        return True
    return finding.category in _WHEN_HIGH and finding.severity in _HIGH

# END OF hard_block.py
