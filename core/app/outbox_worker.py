"""
커밋사르 Outbox 워커 (PART 3A)

Core가 판정과 같은 트랜잭션에 넣어 둔 integration_deliveries(PENDING)를 꺼내 외부로 보낸다.
  WAZUH   → audit_events 한 줄을 WazuhEventEnvelope(1단계 평면 JSON)로 만들어 events.json 에 추가
            (Wazuh 에이전트/매니저가 이 파일을 json 형식으로 수집 → 규칙 100400~100499)
  SHUFFLE → COMMISSAR_SHUFFLE_URL 이 있을 때만 웹훅 POST. 없으면 PENDING 그대로 둔다(시도 횟수 소모 안 함)

재시도: 실패하면 10초 → 30초 → 90초 뒤 다시, 3번 실패하면 DEAD_LETTER (통합 명세 v1.2.2 합의).
여러 워커가 떠도 FOR UPDATE SKIP LOCKED 로 같은 건을 두 번 보내지 않는다.
DB 접속은 Core와 같은 PG* 환경변수, 앱 계정(commissar_app)은 integration_deliveries UPDATE만 허용.

실행: python -m core.app.outbox_worker
환경변수:
  COMMISSAR_EVENTS_FILE   기본 /var/log/commissar/events.json
  COMMISSAR_SHUFFLE_URL   (선택) Shuffle 웹훅 주소. 비밀값 취급 → env_file 로만 넣는다
  OUTBOX_INTERVAL_SECONDS 기본 3
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import asyncpg

from contracts.models_v1_2_3 import WazuhEventEnvelope

log = logging.getLogger("commissar.outbox")

EVENTS_FILE = os.environ.get("COMMISSAR_EVENTS_FILE", "/var/log/commissar/events.json")
SHUFFLE_URL = os.environ.get("COMMISSAR_SHUFFLE_URL", "").strip()
INTERVAL = float(os.environ.get("OUTBOX_INTERVAL_SECONDS", "3"))
BACKOFF = (10, 30, 90)          # attempt_count 1,2,3 이후 대기(초)
MAX_ATTEMPTS = 3
BATCH = 50

PICK_SQL = """
SELECT d.delivery_id, d.target_system, d.target_workflow, d.attempt_count,
       a.audit_event_id, a.correlation_id, a.event_source, a.event_category, a.event_type, a.severity,
       a.repository_full_name, a.run_id, a.finding_id, a.actor_id, a.message, a.attributes, a.occurred_at
  FROM integration_deliveries d
  JOIN audit_events a ON a.audit_event_id = d.source_event_id
 WHERE d.source_event_type = 'AUDIT_EVENT'
   AND d.target_system = ANY($1::text[])
   AND d.delivery_status IN ('PENDING', 'RETRYING')
   AND (d.last_attempt_at IS NULL
        OR d.last_attempt_at + make_interval(secs => (ARRAY[10,30,90])[LEAST(GREATEST(d.attempt_count,1),3)])
           <= NOW())
 ORDER BY d.first_seen_at
 LIMIT $2
 FOR UPDATE OF d SKIP LOCKED
"""


def flat(value: Any) -> Any:
    """Wazuh JSON 디코더용 1단계 평면 값. dict/list 는 문자열로."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return json.dumps(value, ensure_ascii=False, default=str)


def build_envelope(row: asyncpg.Record) -> Dict[str, Any]:
    attrs = row["attributes"]
    if isinstance(attrs, str):
        attrs = json.loads(attrs or "{}")
    env = WazuhEventEnvelope(
        event_id=row["audit_event_id"],
        event_source=row["event_source"],
        event_category=row["event_category"],
        event_type=row["event_type"],
        severity=row["severity"],
        occurred_at=row["occurred_at"],
        observed_at=datetime.now(timezone.utc),
        correlation_id=row["correlation_id"],
        repository_full_name=row["repository_full_name"],
        run_id=row["run_id"],
        finding_id=row["finding_id"],
        actor_id=row["actor_id"],
        message=row["message"],
        attributes={str(k): flat(v) for k, v in (attrs or {}).items()},
    )
    return json.loads(env.model_dump_json())


def write_event(doc: Dict[str, Any]) -> None:
    line = json.dumps(doc, ensure_ascii=False, separators=(",", ":")) + "\n"
    fd = os.open(EVENTS_FILE, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    try:
        os.write(fd, line.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def post_shuffle(doc: Dict[str, Any], workflow: Optional[str]) -> None:
    body = json.dumps({"workflow": workflow, "event": doc}, ensure_ascii=False).encode()
    req = urllib.request.Request(SHUFFLE_URL, data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        if not 200 <= r.status < 300:
            raise RuntimeError(f"HTTP {r.status}")


async def mark_ok(conn, delivery_id) -> None:
    await conn.execute(
        """UPDATE integration_deliveries
              SET delivery_status='SUCCESS', attempt_count=attempt_count+1, last_attempt_at=NOW(),
                  delivered_at=NOW(), error_code=NULL, last_seen_at=NOW()
            WHERE delivery_id=$1""", delivery_id)


async def mark_fail(conn, delivery_id, attempts_before: int, code: str) -> str:
    status = "DEAD_LETTER" if attempts_before + 1 >= MAX_ATTEMPTS else "RETRYING"
    await conn.execute(
        """UPDATE integration_deliveries
              SET delivery_status=$2, attempt_count=attempt_count+1, last_attempt_at=NOW(),
                  error_code=$3, last_seen_at=NOW()
            WHERE delivery_id=$1""", delivery_id, status, code[:64])
    return status


async def run_once(pool: asyncpg.Pool) -> int:
    targets = ["WAZUH"] + (["SHUFFLE"] if SHUFFLE_URL else [])
    done = 0
    async with pool.acquire() as conn:
        async with conn.transaction():
            rows = await conn.fetch(PICK_SQL, targets, BATCH)
            for row in rows:
                did = row["delivery_id"]
                try:
                    doc = build_envelope(row)
                    if row["target_system"] == "WAZUH":
                        await asyncio.to_thread(write_event, doc)
                    else:
                        await asyncio.to_thread(post_shuffle, doc, row["target_workflow"])
                    await mark_ok(conn, did)
                    done += 1
                except Exception as e:  # 한 건 실패가 다른 건을 막지 않게
                    code = f"{row['target_system']}_{type(e).__name__}"
                    status = await mark_fail(conn, did, row["attempt_count"], code)
                    log.warning("전송 실패 %s %s → %s (%s)", row["target_system"], did, status, code)
    return done


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    os.makedirs(os.path.dirname(EVENTS_FILE), exist_ok=True)
    pool = await asyncpg.create_pool(min_size=1, max_size=2)
    log.info("Outbox 워커 시작: events=%s shuffle=%s 간격=%ss", EVENTS_FILE,
             "설정됨" if SHUFFLE_URL else "미설정(PENDING 유지)", INTERVAL)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    while not stop.is_set():
        try:
            n = await run_once(pool)
            if n:
                log.info("전송 %d건", n)
        except Exception as e:  # DB 일시 장애 등: 로그만 남기고 다음 주기에 재시도
            log.error("주기 처리 실패: %s", type(e).__name__)
        try:
            await asyncio.wait_for(stop.wait(), timeout=INTERVAL)
        except asyncio.TimeoutError:
            pass
    await pool.close()
    log.info("Outbox 워커 종료")


if __name__ == "__main__":
    asyncio.run(main())
