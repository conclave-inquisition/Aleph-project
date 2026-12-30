"""
커밋사르 Outbox 워커 (PART 3A)

Core가 판정과 같은 트랜잭션에 넣어 둔 integration_deliveries(PENDING)를 꺼내 외부로 보낸다.
  WAZUH   → audit_events 한 줄을 WazuhEventEnvelope(1단계 평면 JSON)로 만들어 events.json 에 추가
            (Wazuh 에이전트/매니저가 이 파일을 json 형식으로 수집 → 규칙 100400~100499)
  SHUFFLE → COMMISSAR_SHUFFLE_URL 이 있을 때만 웹훅 POST. 없으면 PENDING 그대로 둔다(시도 횟수 소모 안 함)

알림 피로 줄이기 (SHUFFLE만, Wazuh에는 전부 그대로 기록):
  - 같은 묶음(레포 + 푸시한 사람 + 판정 + 사유 분류)의 첫 건은 즉시 1건 전송
  - 그 뒤 묶음 창(기본 10분) 안에 생긴 같은 묶음은 모았다가 창이 끝나면 요약 1건
  - 오래 밀린 건(기본 30분 이상 지난 판정, 워커가 꺼져 있었거나 웹훅 미설정 시절)은 개별로 보내지 않고 요약 1건
  묶여서 요약으로 나간 건은 delivery_status=SUCCESS, error_code='GROUPED'(반복) / 'GROUPED_STALE'(밀린 건)
  으로 남는다(오류 아님, 처리 방식 표시).

재시도: 실패하면 10초 → 30초 → 90초 뒤 다시, 3번 실패하면 DEAD_LETTER (통합 명세 v1.2.2 합의).
여러 워커가 떠도 FOR UPDATE SKIP LOCKED 로 같은 건을 두 번 보내지 않는다.
DB 접속은 Core와 같은 PG* 환경변수, 앱 계정(commissar_app)은 integration_deliveries UPDATE만 허용.

실행: python -m core.app.outbox_worker
환경변수:
  COMMISSAR_EVENTS_FILE   기본 /var/log/commissar/events.json
  COMMISSAR_SHUFFLE_URL   (선택) Shuffle 웹훅 주소. 비밀값 취급 → env_file 로만 넣는다
  COMMISSAR_DISCORD_MAP   (선택) Gitea 이름 → Discord ID. 기본 /etc/commissar/discord-map.json
  OUTBOX_INTERVAL_SECONDS 기본 3
  ALERT_GROUP_WINDOW_SECONDS 기본 600 (같은 묶음 요약 창)
  ALERT_STALE_SECONDS     기본 1800 (이보다 오래된 판정은 밀린 알림 요약으로)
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
from core.app import track2

log = logging.getLogger("commissar.outbox")

EVENTS_FILE = os.environ.get("COMMISSAR_EVENTS_FILE", "/var/log/commissar/events.json")
SHUFFLE_URL = os.environ.get("COMMISSAR_SHUFFLE_URL", "").strip()
INTERVAL = float(os.environ.get("OUTBOX_INTERVAL_SECONDS", "3"))
BACKOFF = (10, 30, 90)          # attempt_count 1,2,3 이후 대기(초)
MAX_ATTEMPTS = 3
BATCH = 50
GROUP_WINDOW = float(os.environ.get("ALERT_GROUP_WINDOW_SECONDS", "600"))
STALE_AFTER = float(os.environ.get("ALERT_STALE_SECONDS", "1800"))
GROUPED = "GROUPED"             # 반복 요약으로 나감
GROUPED_STALE = "GROUPED_STALE" # 밀린 알림 요약으로 나감 (새 묶음 판단에는 쓰지 않음)
# 프로세스당 하나. 파일 mtime 이 바뀌면 DiscordMap 이 다시 읽는다.
discord_map = track2.DiscordMap()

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


RECENT_SQL = """
SELECT d.delivered_at, a.repository_full_name, a.actor_id, a.attributes
  FROM integration_deliveries d
  JOIN audit_events a ON a.audit_event_id = d.source_event_id
 WHERE d.target_system = 'SHUFFLE' AND d.delivery_status = 'SUCCESS'
   AND d.delivered_at > NOW() - make_interval(secs => $1)
   AND d.error_code IS DISTINCT FROM 'GROUPED_STALE'
"""


def _attrs(row) -> Dict[str, Any]:
    a = row["attributes"]
    if isinstance(a, str):
        a = json.loads(a or "{}")
    return a or {}


def category(row) -> str:
    """사유 문자열 'SECRET:rule | TAMPERING:rule' 에서 분류만 뽑아 정렬."""
    reasons = str(_attrs(row).get("reasons") or "")
    cats = sorted({r.split(":", 1)[0].strip() for r in reasons.split("|") if ":" in r})
    return "+".join(cats) or "-"


def group_key(row) -> str:
    a = _attrs(row)
    return "|".join([row["repository_full_name"] or "-", row["actor_id"] or "-",
                     str(a.get("decision") or "-"), category(row)])


def summary_event(rows, kind: str) -> Dict[str, Any]:
    """Shuffle 템플릿이 그대로 쓰도록 개별 이벤트와 같은 모양으로 요약을 만든다."""
    rows = sorted(rows, key=lambda r: r["occurred_at"])
    n = len(rows)
    count: Dict[str, int] = {}
    for r in rows:
        k = f"{_attrs(r).get('decision', '-')}:{category(r)}"
        count[k] = count.get(k, 0) + 1
    repos = sorted({r["repository_full_name"] or "-" for r in rows})
    actors = sorted({r["actor_id"] or "-" for r in rows})
    shas = [str(_attrs(r).get("head_sha") or "")[:8] for r in rows[-3:]]
    first, last = rows[0]["occurred_at"], rows[-1]["occurred_at"]
    label = "밀린 알림 요약" if kind == "stale" else "반복 요약"
    return {
        "event_source": "commissar-outbox",
        "event_type": f"codegate.alert.summary.{kind}",
        "summary": True,
        "count": n,
        "repository_full_name": repos[0] if len(repos) == 1 else f"{len(repos)}개 레포 ({', '.join(repos[:3])})",
        "actor_id": actors[0] if len(actors) == 1 else ", ".join(actors[:5]),
        "occurred_at": last.isoformat(),
        "message": f"[{label}] {n}건 ({first.isoformat()} ~ {last.isoformat()})",
        "attributes": {
            "decision": f"{label} {n}건",
            "reasons": ", ".join(f"{k} {v}건" for k, v in sorted(count.items())),
            "head_sha": "최근 " + ", ".join(s for s in shas if s),
        },
    }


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


def post_shuffle(doc: Dict[str, Any], workflow: Optional[str], targeted: Optional[Dict[str, Any]] = None) -> None:
    body_obj: Dict[str, Any] = {"workflow": workflow, "event": doc}
    if targeted is not None:
        body_obj["targeted"] = targeted
    body = json.dumps(body_obj, ensure_ascii=False).encode()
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


async def _wazuh(conn) -> int:
    done = 0
    for row in await conn.fetch(PICK_SQL, ["WAZUH"], BATCH):
        did = row["delivery_id"]
        try:
            await asyncio.to_thread(write_event, build_envelope(row))
            await mark_ok(conn, did)
            done += 1
        except Exception as e:  # 한 건 실패가 다른 건을 막지 않게
            status = await mark_fail(conn, did, row["attempt_count"], f"WAZUH_{type(e).__name__}")
            log.warning("전송 실패 WAZUH %s → %s (%s)", did, status, type(e).__name__)
    return done


async def _mark_grouped(conn, ids, code: str = GROUPED) -> None:
    await conn.execute(
        """UPDATE integration_deliveries
              SET delivery_status='SUCCESS', attempt_count=attempt_count+1, last_attempt_at=NOW(),
                  delivered_at=NOW(), error_code=$2, last_seen_at=NOW()
            WHERE delivery_id = ANY($1::uuid[])""", list(ids), code)


async def _targeted_for_row(conn, row, kind: str, repeat_extra: Optional[int] = None) -> Optional[Dict[str, Any]]:
    """실패하면 None. 호출한 쪽은 Track 1 전송을 그대로 한다."""
    try:
        attrs = _attrs(row)
        if not track2.should_target(attrs.get("decision"), kind):
            return None
        try:
            # run_once 가 연 트랜잭션 안이다. 여기서 쿼리가 실패하면 PostgreSQL 은 트랜잭션 전체를
            # "aborted" 로 만들어 뒤의 mark_ok 까지 실패한다 → 롤백 → 다음 주기에 같은 알림을 또 보낸다.
            # 그래서 savepoint(중첩 트랜잭션)로 감싸 실패를 이 조회에만 가둔다.
            async with conn.transaction():
                fetched = await conn.fetch(track2.FINDINGS_SQL, row["run_id"])
        except Exception as exc:  # noqa: BLE001  조회 실패는 targeted 만 뺀다
            log.warning("findings 조회 실패, targeted 생략 (%s)", type(exc).__name__)
            return None
        findings = [{
            "category": rec["category"], "rule_id": rec["rule_id"], "file_path": rec["file_path"],
            "title": rec["title"], "remediation": rec["remediation"],
        } for rec in fetched]
        try:
            discord_id = discord_map.get(row["actor_id"])
        except Exception as exc:  # noqa: BLE001
            log.warning("discord-map 조회 실패, targeted 생략 (%s)", type(exc).__name__)
            return None
        return track2.try_targeted(
            actor=row["actor_id"], repo=row["repository_full_name"],
            head_sha=attrs.get("head_sha") or "", findings=findings,
            reasons=attrs.get("reasons") or "", discord_id=discord_id, repeat_extra=repeat_extra,
        )
    except Exception as exc:  # noqa: BLE001  경로·내용은 로그에 넣지 않는다
        log.warning("targeted 생략 (%s)", type(exc).__name__)
        return None


async def _send_summary(conn, rows, kind: str) -> bool:
    ids = [r["delivery_id"] for r in rows]
    targeted = None
    if kind == "repeat":
        last = max(rows, key=lambda r: r["occurred_at"])
        extra = len(rows) - 1
        targeted = await _targeted_for_row(conn, last, "repeat", extra if extra > 0 else None)
    try:
        await asyncio.to_thread(post_shuffle, summary_event(rows, kind), rows[0]["target_workflow"], targeted)
    except Exception as e:
        for r in rows:
            await mark_fail(conn, r["delivery_id"], r["attempt_count"], f"SHUFFLE_{type(e).__name__}")
        log.warning("요약 전송 실패 (%d건): %s", len(rows), type(e).__name__)
        return False
    await _mark_grouped(conn, ids, GROUPED_STALE if kind == "stale" else GROUPED)
    log.info("요약 전송 [%s] %d건", kind, len(rows))
    return True


async def _shuffle(conn) -> int:
    rows = await conn.fetch(PICK_SQL, ["SHUFFLE"], BATCH)
    if not rows:
        return 0
    now = await conn.fetchval("SELECT NOW()")
    stale = [r for r in rows if (now - r["occurred_at"]).total_seconds() > STALE_AFTER]
    stale_ids = {r["delivery_id"] for r in stale}
    fresh = [r for r in rows if r["delivery_id"] not in stale_ids]
    done = 0
    if stale and await _send_summary(conn, stale, "stale"):
        done += len(stale)

    last_sent: Dict[str, Any] = {}
    for r in await conn.fetch(RECENT_SQL, GROUP_WINDOW):
        k = group_key(r)
        if k not in last_sent or r["delivered_at"] > last_sent[k]:
            last_sent[k] = r["delivered_at"]

    groups: Dict[str, list] = {}
    for r in sorted(fresh, key=lambda x: x["occurred_at"]):
        groups.setdefault(group_key(r), []).append(r)

    for k, items in groups.items():
        held = items
        waited = (now - items[0]["occurred_at"]).total_seconds() >= GROUP_WINDOW
        if k not in last_sent and waited:           # 창 동안 모아 둔 건 → 요약으로 한 번에
            if await _send_summary(conn, items, "repeat"):
                done += len(items)
            continue
        if k not in last_sent:                      # 이 묶음의 첫 알림 → 즉시
            leader, held = items[0], items[1:]
            try:
                targeted = await _targeted_for_row(conn, leader, "single")
                await asyncio.to_thread(post_shuffle, build_envelope(leader), leader["target_workflow"], targeted)
                await mark_ok(conn, leader["delivery_id"])
                last_sent[k] = now
                done += 1
            except Exception as e:
                status = await mark_fail(conn, leader["delivery_id"], leader["attempt_count"],
                                         f"SHUFFLE_{type(e).__name__}")
                log.warning("전송 실패 SHUFFLE %s → %s", leader["delivery_id"], status)
                continue
        if held and (now - last_sent[k]).total_seconds() >= GROUP_WINDOW:
            if await _send_summary(conn, held, "repeat"):
                done += len(held)
        # 창이 안 끝났으면 PENDING 그대로 (시도 횟수 소모 안 함)
    return done


async def run_once(pool: asyncpg.Pool) -> int:
    done = 0
    async with pool.acquire() as conn:
        async with conn.transaction():
            done += await _wazuh(conn)
            if SHUFFLE_URL:
                done += await _shuffle(conn)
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
# END OF outbox_worker.py
