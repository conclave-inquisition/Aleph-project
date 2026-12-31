"""커밋사르 06번 예시 전용. 키는 별표로 가려 입력하고, 버튼을 누를 때만 요청한다."""
from __future__ import annotations

import asyncio
import os
from collections.abc import Callable

from .dual_adapter import EXAMPLES, MODELS
from .gemini_demo import run
from .review_demo import load_case


def validate(raw: str) -> tuple[str, str]:
    """재입력 안내만 반환한다. 임의로 키 본문을 바꾸지 않는다."""
    key = raw.strip()
    if not key:
        return "", "입력이 비어 있습니다. Gemini 키를 복사해 붙여넣어 주세요."
    if "\x16" in key:
        return "", "붙여넣기 단축키가 문자로 입력됐습니다. 다시 복사해 주세요."
    if not key.isascii():
        return "", "한글이나 보이지 않는 특수 문자가 있습니다. 원본 키만 복사해 주세요."
    if any(not 33 <= ord(c) <= 126 for c in key):
        return "", "키 중간에 공백, 줄바꿈 또는 제어 문자가 있습니다."
    if key.startswith("gsk_"):
        return "", "Groq 키로 보입니다. Gemini 키를 사용해 주세요."
    if key.startswith(("GEMINI_API_KEY=", "GOOGLE_API_KEY=", "http:", "https:")) or any(
        c in key for c in ("'", '"', "`")
    ):
        return "", "주소, 변수 이름, 따옴표를 빼고 키 값만 붙여넣어 주세요."
    return key, ""


def prompt() -> str | None:
    """클립보드를 자동으로 읽지 않고 사용자가 입력한 값만 받는다."""
    import tkinter as tk
    from tkinter import ttk

    win = tk.Tk()
    win.title("커밋사르 | Gemini 단독 연결")
    win.resizable(False, False)
    box = ttk.Frame(win, padding=20)
    box.grid()
    ttk.Label(box, text="06  입력 검증 위치 변경", font=("Malgun Gothic", 13, "bold")).grid(
        row=0, column=0, columnspan=2, sticky="w")
    ttk.Label(box, text="Gemini 키를 아래 칸에 붙여넣으세요. 입력값은 별표로 가려집니다.").grid(
        row=1, column=0, columnspan=2, sticky="w", pady=(12, 5))
    field = ttk.Entry(box, show="*", width=56, exportselection=False)
    field.grid(row=2, column=0, columnspan=2, sticky="ew")
    warning = ttk.Label(box, text="", foreground="#9e2916", wraplength=430)
    warning.grid(row=3, column=0, columnspan=2, sticky="w", pady=(3, 8))
    ttk.Label(box, text="아래 버튼을 누르면 Gemini에 고정 합성 예시를 전송합니다.\n"
              "사용량이 차감될 수 있습니다. 응답 형식 오류 시 한 번 재시도합니다.").grid(
        row=4, column=0, columnspan=2, sticky="w", pady=(0, 14))
    value: str | None = None

    def submit() -> None:
        nonlocal value
        key, error = validate(field.get())
        field.delete(0, "end")
        if error:
            warning.configure(text=error)
            field.focus_set()
            return
        value = key
        win.destroy()

    ttk.Button(box, text="취소", command=win.destroy).grid(row=5, column=0, sticky="w")
    ttk.Button(box, text="Gemini에 예시 전송", command=submit).grid(row=5, column=1, sticky="e")
    win.bind("<Escape>", lambda event: win.destroy())
    field.focus_set()
    win.mainloop()
    return value


def main(read_key: Callable[[], str | None] = prompt) -> int:
    """06번 자료를 검사하고, 기존 공급자와 판정 모듈을 그대로 사용한다."""
    try:
        load_case("06")
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        print("06_medium.json과 팀 예제 요청 파일을 확인하세요. 외부 요청 0건.")
        return 2
    print("Gemini 단독 시험 |", MODELS["gemini"])
    print(EXAMPLES["06"])
    print("키는 별도 창에만 입력하세요. 이 명령창에는 붙여넣지 마세요.")
    try:
        raw = read_key()
    except ImportError:
        print("창 구성 요소가 없습니다. commissar 환경의 tkinter 설치 상태를 확인하세요.")
        return 2
    except Exception:
        print("입력 창을 열지 못했습니다. 외부 요청 0건.")
        return 2
    if raw is None:
        print("취소했습니다. 외부 요청 0건.")
        return 0
    key, error = validate(raw)
    if error:
        print(error, "외부 요청 0건.")
        return 2
    # 환경변수를 이 프로세스 안에서만 잠시 설정한다. 종료 시 이전 값을 복구한다.
    name = "GEMINI_API_KEY"
    previous = os.environ.get(name)
    try:
        os.environ[name] = key
        print("형식 검사 통과. Gemini 응답을 기다립니다.")
        return asyncio.run(run("06", live=True))
    except (KeyboardInterrupt, EOFError):
        print("실행을 중단했습니다.")
        return 2
    except Exception:
        print("실행 중 오류가 발생했습니다. 키와 응답 원문은 표시하지 않습니다.")
        return 2
    finally:
        if previous is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = previous


if __name__ == "__main__":
    raise SystemExit(main())
