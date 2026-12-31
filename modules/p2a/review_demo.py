"""합성 예시 전용 P2A 실행기. python -m modules.p2a.review_demo 로 시작한다."""
from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
from getpass import GetPassWarning, getpass
import hashlib
import json
import os
from pathlib import Path
import sys
import warnings

from contracts.models_v1_2_3 import (
    AIAnalysisResult, AIVerdict, CodeGateRequest, ExecutionStatus,
    FindingBundle, RedactionStatus,
)
from core.app.interfaces import AIAnalysisOutput, ScanContext, StaticAnalysisResult
from core.app.plugins.decision_rules import RuleBasedDecisionEngine
from .dual_adapter import Case, ERRORS, EXAMPLES, KEY_NAMES, MODELS, REASONS, Response, ask

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = {
    "05": ("05_low.json", "ceeb4ce06c6ff1be37525727bb19ea91928b05d6c2a3375831d12125376bed29"),
    "06": ("06_medium.json", "e0334fbc50c721f79cba581bbced190a0c556ca83a3e342b9cb685b5d193ac83"),
}


def load_case(case: Case) -> tuple[ScanContext, StaticAnalysisResult]:
    """배포한 예시와 같은 내용인지 먼저 확인한다. 들여쓰기와 줄바꿈은 무시한다."""
    file, expected = SAMPLES[case]
    data = json.loads((ROOT / "tests/fixtures/commissar_p2a" / file).read_bytes())
    if hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest() != expected:
        raise ValueError("합성 데이터가 달라졌습니다.")
    static = StaticAnalysisResult.model_validate(data)
    request = CodeGateRequest.model_validate_json(
        (ROOT / "docs/examples/code_gate_request.gitea_hook.json").read_bytes())
    return ScanContext(request=request, run_id=static.executions[0].run_id), static


def _result(ctx: ScanContext, finding: FindingBundle | None, provider: str, model: str,
            mode: str, reason: str, verdict: str = "UNCERTAIN",
            status: ExecutionStatus = ExecutionStatus.COMPLETED) -> AIAnalysisResult:
    """기존 팀 계약에 맞게 실행·탐지 식별자를 유지한다."""
    return AIAnalysisResult(
        run_id=ctx.run_id, finding_id=finding.finding_id if finding else None,
        model_provider=provider, model_name=model, execution_mode=mode,
        analysis_status=status, verdict=AIVerdict(verdict), rationale=reason,
        input_redaction_status=RedactionStatus.NOT_REQUIRED,
        analyzed_at=datetime.now(timezone.utc),
    )


class SyntheticAnalyzer:
    """기존 ContextualAnalyzer와 분리한 시험용 분석기. 기본 생성 시 외부 호출은 꺼져 있다."""

    def __init__(self, case: Case = "06", *, live: bool = False) -> None:
        self.case = case
        self.live = live

    async def analyze(self, ctx: ScanContext, findings: list[FindingBundle]) -> AIAnalysisOutput:
        # 실제 프로젝트 요청, 변조된 예시, 사용이 제한된 증적은 외부로 보내지 않는다.
        expected, static = load_case(self.case)
        if (ctx.workspace is not None or ctx.run_id != expected.run_id or
                ctx.request.repository.full_name != expected.request.repository.full_name or
                findings != static.findings or any(e.redaction_status not in
                (RedactionStatus.SANITIZED, RedactionStatus.NOT_REQUIRED)
                for f in findings for e in f.evidences)):
            return AIAnalysisOutput(results=[_result(
                ctx, None, "local", "sample-check", "DEGRADED",
                "지정된 합성 사례만 분석할 수 있습니다.", status=ExecutionStatus.SKIPPED)])

        item = findings[0]
        first = await ask("groq", self.case, live=self.live)
        replies = [first]
        # 06은 독립 검토 두 건. 05는 문구 변경이라는 의견이 명확할 때만 2차 생략.
        if first.opinion and (self.case == "06" or first.opinion.verdict != "FALSE_POSITIVE"):
            replies.append(await ask("gemini", self.case, live=self.live))
        return self._combine(ctx, item, replies)

    def _combine(self, ctx: ScanContext, item: FindingBundle,
                 replies: list[Response]) -> AIAnalysisOutput:
        rows = []
        mode = "LIVE" if self.live else "MOCK"
        for reply in replies:
            provider = reply.provider
            model = MODELS[provider] if self.live else "simulated"
            if reply.opinion is None:
                status = ExecutionStatus.TIMEOUT if reply.error == "TIMEOUT" else ExecutionStatus.FAILED
                rows.append(_result(ctx, item, provider, model, "DEGRADED",
                                    ERRORS.get(reply.error or "", "호출 실패"), status=status))
            else:
                rows.append(_result(ctx, item, provider, model, mode,
                                    REASONS[reply.opinion.reason], reply.opinion.verdict))
        # 공급자 의견이 일치하지 않거나 동작 변경이 의심되면 별도 검토 의견을 붙인다.
        if all(r.opinion for r in replies):
            if len({r.opinion.verdict for r in replies}) > 1:
                rows.append(_result(ctx, item, "local", "consistency", mode, "두 의견이 달라 검토가 필요합니다."))
            elif any(r.opinion.verdict == "LIKELY" for r in replies):
                rows.append(_result(ctx, item, "local", "consistency", mode, "동작 변경 가능성을 검토하세요."))
        return AIAnalysisOutput(results=rows)


async def run(case: Case, live: bool) -> int:
    """팀의 기본 판정 엔진으로 판단하되, 결과 저장이나 실제 차단은 실행하지 않는다."""
    ctx, static = load_case(case)
    result = await SyntheticAnalyzer(case, live=live).analyze(ctx, static.findings)
    final = await RuleBasedDecisionEngine().decide(
        ctx, static.findings, static.executions, result.results)
    for row in result.results:
        print(f"{row.model_provider} | {row.execution_mode} | {row.verdict.value} | {row.rationale}")
    print("기본 판정 엔진 →", final.decision.value, "(시험용, 실제 조치 없음)")
    failed = any(r.execution_mode == "DEGRADED" for r in result.results)
    if failed:
        print("연결 미완료. 위 공급자별 상태를 확인하세요.")
    elif live:
        print("실제 응답 확인:", ", ".join(r.model_provider for r in result.results
                                             if r.model_provider in MODELS))
    else:
        print("모의 시험 완료. 외부 요청 0건.")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="커밋사르 P2A 합성 예시 전용")
    parser.add_argument("--case", choices=["05", "06"], default="06")
    parser.add_argument("--live", action="store_true", help="동의 후 합성 예시로 실제 서비스 호출")
    args = parser.parse_args()
    temporary = []
    try:
        load_case(args.case)
        print("합성 사례", args.case, "\n" + EXAMPLES[args.case])
        if args.live:
            if not sys.stdin.isatty():
                print("직접 입력 가능한 터미널에서 실행하세요.")
                return 2
            print("Groq와 Gemini에 고정 합성 예시와 분석 지침을 보냅니다. 각 서비스의 사용량이 차감될 수 있습니다.")
            if input("실제 호출을 원하면 YES 입력: ").strip() != "YES":
                print("취소했습니다. 외부 요청 0건.")
                return 0
            # 키가 없으면 숨김 입력을 받는다. 평문으로 대체되는 터미널에서는 중단한다.
            with warnings.catch_warnings():
                warnings.simplefilter("error", GetPassWarning)
                for provider, name in KEY_NAMES.items():
                    if not os.environ.get(name):
                        value = getpass(f"{provider} 키 입력 후 Enter (화면에 표시되지 않음): ").strip()
                        if not value:
                            print("키 입력을 취소했습니다. 외부 요청 0건.")
                            return 2
                        os.environ[name] = value
                        temporary.append(name)
                        del value
            if os.environ["GROQ_API_KEY"] == os.environ["GEMINI_API_KEY"]:
                print("두 키가 같습니다. 공급자별 키를 다시 확인하세요. 외부 요청 0건.")
                return 2
        return asyncio.run(run(args.case, args.live))
    except (KeyboardInterrupt, EOFError, GetPassWarning):
        print("입력을 중단했습니다.")
        return 2
    except (ValueError, OSError, KeyError, IndexError):
        print("입력 또는 예제 파일을 확인하세요. 팀 저장소의 원본 05·06 예시가 필요합니다.")
        return 2
    finally:
        for name in temporary:
            os.environ.pop(name, None)


if __name__ == "__main__":
    raise SystemExit(main())
