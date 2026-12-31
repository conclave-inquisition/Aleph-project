"""커밋사르 P2A · Gemini 전용 합성 예시 시험. 기본 실행은 오프라인이다."""
from __future__ import annotations

import argparse
import asyncio
from getpass import GetPassWarning, getpass
import os
import sys
import warnings

from core.app.plugins.decision_rules import RuleBasedDecisionEngine
from .dual_adapter import Case, EXAMPLES, KEY_NAMES, MODELS, ask
from .review_demo import SyntheticAnalyzer, load_case


async def run(case: Case, *, live: bool = False) -> int:
    """기존 자료 검증과 결과 변환을 재사용하며 공급자는 Gemini로 고정한다."""
    ctx, static = load_case(case)
    # 외부 입력과 저장소 파일을 전달하지 않는다. 어댑터가 고정 연습 문제만 사용한다.
    reply = await ask("gemini", case, live=live)
    analyzer = SyntheticAnalyzer(case, live=live)
    # 두 공급자를 차례로 호출하는 analyze 대신 응답 변환 부분만 재사용한다.
    output = analyzer._combine(ctx, static.findings[0], [reply])
    final = await RuleBasedDecisionEngine().decide(
        ctx, static.findings, static.executions, output.results
    )
    for row in output.results:
        print(f"{row.model_provider} | {row.execution_mode} | {row.verdict.value} | {row.rationale}")
    print("기본 판정 엔진 →", final.decision.value, "(시험용, 실제 조치 없음)")
    if reply.error:
        print("Gemini 연결 또는 응답 확인 실패. 위 상태를 확인하세요.")
        return 1
    print("Gemini 실제 응답 확인" if live else "모의 시험 완료. 외부 요청 0건.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="커밋사르 Gemini 단독 시험")
    parser.add_argument("--case", choices=["05", "06"], default="06")
    parser.add_argument("--live", action="store_true", help="동의 후 실제 Gemini 호출")
    args = parser.parse_args()
    name = KEY_NAMES["gemini"]
    temporary = False
    try:
        # 파일 경로와 합성 자료 일치 여부부터 확인한다.
        load_case(args.case)
        print(f"합성 사례 {args.case}\n{EXAMPLES[args.case]}")
        if args.live:
            if not sys.stdin.isatty():
                print("직접 입력 가능한 터미널에서 실행하세요.")
                return 2
            print("대상 모델", MODELS["gemini"])
            print("Gemini에 고정 연습 문제와 분석 지침을 보냅니다. 사용량이 차감될 수 있습니다.")
            print("응답 형식 오류 시 한 번 재시도합니다.")
            if input("실제 호출을 원하면 YES 입력: ").strip() != "YES":
                print("취소했습니다. 외부 요청 0건.")
                return 0
            # 숨김 입력을 지원하지 않는 환경에서는 키를 받지 않는다.
            if not os.environ.get(name):
                with warnings.catch_warnings():
                    warnings.simplefilter("error", GetPassWarning)
                    key = getpass("Gemini 키 입력 후 Enter (화면에 표시되지 않음): ").strip()
                if not key:
                    print("키가 비어 있어 호출을 취소했습니다.")
                    return 2
                os.environ[name] = key
                temporary = True
                del key
            if os.environ[name].startswith("gsk_"):
                print("다른 공급자의 키로 보입니다. 전송하지 않았습니다.")
                return 2
        return asyncio.run(run(args.case, live=args.live))
    except (KeyboardInterrupt, EOFError, GetPassWarning):
        print("입력 또는 실행이 중단됐습니다.")
        return 2
    except (ValueError, OSError, KeyError, IndexError):
        print("팀 저장소의 예제 요청과 선택한 합성 자료를 확인하세요.")
        return 2
    finally:
        if temporary:
            os.environ.pop(name, None)


if __name__ == "__main__":
    raise SystemExit(main())
