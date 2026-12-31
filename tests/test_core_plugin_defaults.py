"""모듈 설정이 빈 값이어도 기본 모듈을 쓰는지. .env.example 을 그대로 복사하면 빈 값이 들어온다."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAMES = ("COMMISSAR_STATIC_ANALYZER", "COMMISSAR_AI_ANALYZER", "COMMISSAR_DECISION_ENGINE")


def test_blank_plugin_settings_use_defaults() -> None:
    env = {**os.environ, "PYTHONPATH": str(ROOT), **dict.fromkeys(NAMES, "")}
    code = (
        "import core.app.main as m;"
        "[m.load_plugin(s, p) for s, p in ((m.PLUGIN_STATIC, m.StaticAnalyzer),"
        " (m.PLUGIN_AI, m.AIAnalyzer), (m.PLUGIN_DECISION, m.DecisionEngine))]"
    )
    done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, timeout=60)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")

# END OF test_core_plugin_defaults.py
