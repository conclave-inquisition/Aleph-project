"""
커밋사르(Commissar) 게이트 코어 v0.4 — PART 3A

엔드포인트
  POST /api/v1/code-gate/scan        HMAC 서명·타임스탬프·멱등키 검증 → 입구 차단 → (PART 1 → 2A → 2B) → 판정
  PUT  /api/v1/code-gate/runs/{id}/bundle   required 모드에서만. 묶음 검증 후 검사 시작
  GET  /api/v1/code-gate/runs/{id}   판정 조회 (CLI 폴링용, 서명 필요)
  GET  /health                       상태 확인 (민감정보 없음)

COMMISSAR_BUNDLE_MODE
  off(기본): 0.2 와 같은 흐름. 응답에 bundle_required 를 넣지 않는다.
  required:  scan 은 묶음 대기로 202 를 주고, PUT 이 와야 process_run 이 시작된다.
  그 외 값: 시작 시 오류로 멈춘다.

모듈 교체 (core/app/interfaces.py 참고)
  COMMISSAR_STATIC_ANALYZER  기본 core.app.plugins.static_stub:StubStaticAnalyzer
  COMMISSAR_AI_ANALYZER      기본 core.app.plugins.ai_stub:StubAIAnalyzer
  COMMISSAR_DECISION_ENGINE  기본 core.app.plugins.decision_rules:RuleBasedDecisionEngine

불변 원칙
  - policy_decisions / audit_events / enforcement_results 는 INSERT 만 (DB 트리거·권한으로도 강제)
  - 판정 + 감사 + Outbox 는 한 트랜잭션 (Transactional Outbox)
  - 어떤 예외도 PASS 로 끝나지 않는다 (Fail-Closed → ERROR)
  - 시크릿 원문은 로그·DB·응답 어디에도 남기지 않는다
  - 묶음 대기 목록은 이 프로세스 메모리뿐이다. Core 워커는 1개가 전제다.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import importlib
import json
import logging
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, List, Optional
from uuid import UUID

import asyncpg
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from contracts.models_v1_2_3 import (
    AIAnalysisResult,
    AnalyzerExecution,
    CodeGateRequest,
    Decision,
    ExecutionStatus,
    FindingBundle,
    RequiredCheckStatus,
    RiskAssessment,
    RunStatus,
    Severity,
)
from core.app.bundle import (
    BundleError,
    BundleWaitRegistry,
    accept_bundle,
    bundle_limits,
    bundle_mode,
    claim_bundle_run,
    finalize_queued_run,
    purge_workspace_root,
    remove_run_dir,
    run_dir_path,
    workspace_root,
)
from core.app.hard_block import is_hard_block
from core.app.interfaces import (
    AIAnalysisOutput,
    AIAnalyzer,
    DecisionEngine,
    DecisionOutcome,
    ScanContext,
    StaticAnalyzer,
)
from core.app.prescan import prescan

CORE_VERSION = "0.4"
log = logging.getLogger("commissar.core")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

# ---------------------------------------------------------------------------
# 설정. DB 접속은 asyncpg 표준 PG* 환경변수(PGHOST/PGUSER/PGPASSWORD/PGDATABASE)를 쓴다.
# ---------------------------------------------------------------------------
HMAC_SECRET = os.environ.get("GATE_HMAC_SECRET", "").encode()
MAX_SKEW = int(os.environ.get("GATE_MAX_SKEW_SECONDS", "300"))
MAX_BODY = int(os.environ.get("GATE_MAX_BODY_BYTES", str(1024 * 1024)))
ADMIN_USERS = [u.strip() for u in os.environ.get("CODEGATE_ADMIN_USERS", "").split(",") if u.strip()]
# 값이 비어 있어도(.env.example 그대로) 기본 모듈을 쓴다
PLUGIN_STATIC = os.environ.get("COMMISSAR_STATIC_ANALYZER") or "core.app.plugins.static_stub:StubStaticAnalyzer"
PLUGIN_AI = os.environ.get("COMMISSAR_AI_ANALYZER") or "core.app.plugins.ai_stub:StubAIAnalyzer"
PLUGIN_DECISION = os.environ.get("COMMISSAR_DECISION_ENGINE") or "core.app.plugins.decision_rules:RuleBasedDecisionEngine"

CHECK_STATUS = {Decision.PASS: RequiredCheckStatus.SUCCESS, Decision.REVIEW: RequiredCheckStatus.PENDING,
                Decision.BLOCK: RequiredCheckStatus.FAILURE, Decision.ERROR: RequiredCheckStatus.FAILURE}
EVENT_SEVERITY = {Decision.PASS: Severity.INFO, Decision.REVIEW: Severity.MEDIUM,
                  Decision.ERROR: Severity.HIGH, Decision.BLOCK: Severity.CRITICAL}


def load_plugin(spec: str, protocol: type) -> Any:
    module_name, _, class_name = spec.partition(":")
    obj = getattr(importlib.import_module(module_name), class_name)()
    if not isinstance(obj, protocol):
        raise TypeError(f"{spec} 는 {protocol.__name__} 규격을 따르지 않습니다")
    return obj


class State:
    pool: Optional[asyncpg.Pool] = None
    static: StaticAnalyzer
    ai: AIAnalyzer
    decision: DecisionEngine
    tasks: set = set()
    # deadlines·pending 은 이 프로세스 안에만 있다. 워커를 둘 이상 띄우면 안 된다.
    registry: BundleWaitRegistry | None = None
    pending: dict
    inflight: set  # PUT 을 처리 중인 run. 같은 run 의 PUT 이 겹치면 뒤의 것은 409
    watcher: asyncio.Task | None = None


S = State()
S.pending = {}
S.inflight = set()


def _registry() -> BundleWaitRegistry:
    """대기 목록은 메모리. 상태 전환 DB 호출은 여기서 트랜잭션으로 감싼다."""
    if S.registry is None:
        S.registry = BundleWaitRegistry(
            get_status=_db_status,
            claim_running=_db_claim,
            finalize_if_queued=_db_finalize,
            wait_seconds=bundle_limits().wait_seconds,
        )
    return S.registry


async def _db_status(run_id: UUID) -> str | None:
    async with S.pool.acquire() as conn:
        return await conn.fetchval("SELECT run_status FROM analysis_runs WHERE run_id=$1", run_id)


async def _db_claim(run_id: UUID) -> bool:
    async with S.pool.acquire() as conn:
        return await claim_bundle_run(conn, run_id)


async def _db_finalize(run_id: UUID, error_code: str, run_status: str) -> bool:
    async with S.pool.acquire() as conn, conn.transaction():
        return await finalize_queued_run(
            conn, run_id, error_code=error_code, run_status=run_status, core_version=CORE_VERSION,
        )


def _remove_quiet(run_id: UUID) -> None:
    try:
        remove_run_dir(workspace_root(), run_id)
    except OSError:
        log.exception("run %s 작업 폴더 정리 실패", run_id)


def _prepare_workspace_root() -> None:
    root = workspace_root()
    root.mkdir(parents=True, exist_ok=True)
    if root.is_symlink() or not root.is_dir():
        raise RuntimeError("COMMISSAR_WORKSPACE_ROOT 를 만들 수 없습니다")
    purge_workspace_root(root)


def _mkdir_run(run_id: UUID) -> Path:
    root = workspace_root()
    if root.is_symlink() or not root.is_dir():
        raise BundleError("WORKSPACE_ERROR")
    dest = run_dir_path(root, run_id)
    if dest is None:
        raise BundleError("WORKSPACE_ERROR")
    try:
        os.mkdir(dest, 0o700)
    except OSError:
        raise BundleError("WORKSPACE_ERROR") from None
    return dest


async def _reject(run_id: UUID, code: str) -> int:
    """서명이 확인된 뒤의 위반만 run 을 마감한다. 진 쪽은 폴더를 지우지 않는다."""
    result = await _registry().reject_bundle(run_id, code)
    if result == 400:
        S.pending.pop(run_id, None)
        _remove_quiet(run_id)
    log.info("bundle reject run=%s code=%s", run_id, code)
    return result


async def expire_waiting_bundles() -> None:
    if S.registry is None:
        return
    for run_id in await S.registry.expire_due():
        S.pending.pop(run_id, None)
        if run_id not in S.inflight:  # 처리 중인 PUT 이 있으면 그쪽이 폴더를 지운다
            _remove_quiet(run_id)


async def _fail_queued_after_restart() -> None:
    async with S.pool.acquire() as conn:
        rows = await conn.fetch("SELECT run_id FROM analysis_runs WHERE run_status='QUEUED'")
    ended = await _registry().close_restart(row["run_id"] for row in rows)
    for run_id in ended:
        S.pending.pop(run_id, None)
        _remove_quiet(run_id)


async def _watch_bundles() -> None:
    while True:
        await asyncio.sleep(1)
        try:
            await expire_waiting_bundles()
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("묶음 대기 확인 실패")


async def _read_capped(request: Request, limit: int) -> tuple:
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > limit:
        return b"", True
    buf = bytearray()
    async for chunk in request.stream():
        if len(buf) + len(chunk) > limit:
            return b"", True
        buf.extend(chunk)
    return bytes(buf), False


def _media_type(value: str) -> str:
    return value.split(";", 1)[0].strip().lower()


@asynccontextmanager
async def lifespan(_: FastAPI):
    if len(HMAC_SECRET) < 32:
        raise RuntimeError("GATE_HMAC_SECRET 가 없거나 너무 짧습니다 (32바이트 이상)")
    mode = bundle_mode()
    S.static = load_plugin(PLUGIN_STATIC, StaticAnalyzer)
    S.ai = load_plugin(PLUGIN_AI, AIAnalyzer)
    S.decision = load_plugin(PLUGIN_DECISION, DecisionEngine)
    S.pool = await asyncpg.create_pool(min_size=1, max_size=5, command_timeout=10)
    log.info("core %s 시작 | mode=%s | 관리자 %d명 | static=%s | ai=%s | decision=%s",
             CORE_VERSION, mode, len(ADMIN_USERS), PLUGIN_STATIC, PLUGIN_AI, PLUGIN_DECISION)
    if mode == "required":
        # off 는 0.2 와 같이 작업 폴더와 QUEUED 행을 건드리지 않는다.
        _prepare_workspace_root()
        _registry()
        await _fail_queued_after_restart()
        S.watcher = asyncio.create_task(_watch_bundles())
    yield
    if S.watcher is not None:
        S.watcher.cancel()
        try:
            await S.watcher
        except asyncio.CancelledError:
            pass
        S.watcher = None
    await S.pool.close()


app = FastAPI(title="Commissar Gate Core", version=CORE_VERSION, lifespan=lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)


# ---------------------------------------------------------------------------
# HMAC 서명: hex(HMAC-SHA256(secret, f"{ts}\n{METHOD}\n{path}\n" + body))
# ---------------------------------------------------------------------------
def sign(secret: bytes, ts: str, method: str, path: str, body: bytes) -> str:
    return hmac.new(secret, f"{ts}\n{method.upper()}\n{path}\n".encode() + body, hashlib.sha256).hexdigest()


def verify_signature(request: Request, body: bytes) -> None:
    ts = request.headers.get("X-CodeGate-Timestamp", "")
    sig = request.headers.get("X-CodeGate-Signature", "")
    if not ts.isdigit() or not sig:
        raise HTTPException(401, "서명 헤더 누락")
    if abs(time.time() - int(ts)) > MAX_SKEW:
        raise HTTPException(401, "타임스탬프 만료")
    if not hmac.compare_digest(sign(HMAC_SECRET, ts, request.method, request.url.path, body), sig.lower()):
        raise HTTPException(401, "서명 불일치")


async def read_body(request: Request) -> bytes:
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > MAX_BODY:
        raise HTTPException(413, "요청이 너무 큽니다")
    body = await request.body()
    if len(body) > MAX_BODY:
        raise HTTPException(413, "요청이 너무 큽니다")
    return body


# ---------------------------------------------------------------------------
# 저장 (모듈은 DB 에 직접 쓰지 않는다)
# ---------------------------------------------------------------------------
def _dumps(v: Any) -> str:
    return json.dumps(v, default=str, ensure_ascii=False)


async def insert_request(conn: asyncpg.Connection, req: CodeGateRequest) -> Optional[UUID]:
    r, rev, ex = req.repository, req.revision, req.execution
    return await conn.fetchval(
        """INSERT INTO code_gate_requests (request_id, correlation_id, schema_version, request_type,
               trigger_event_type, scm_provider, repository_id, repository_full_name, visibility,
               head_sha, base_sha, source_ref, target_ref, pull_request_number, changed_files,
               recent_commits_summary, initiator_user_id, initiator_username, actor_type,
               ci_provider, pipeline_id, ci_run_id, runner_type, gate_stage, policy_profile_id,
               policy_version, github_native_security, idempotency_key, requested_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29)
           ON CONFLICT (idempotency_key) DO NOTHING RETURNING request_id""",
        req.request_id, req.correlation_id, req.schema_version, req.request_type.value,
        req.trigger.event_type.value, r.scm_provider, r.repository_id, r.full_name, r.visibility.value,
        rev.head_sha, rev.base_sha, rev.source_ref, rev.target_ref, rev.pull_request_number,
        _dumps(rev.changed_files[:2000]), _dumps(rev.recent_commits_summary[:20]),
        req.initiator.platform_user_id, req.initiator.username, req.initiator.actor_type.value,
        ex.ci_provider.value, ex.pipeline_id, ex.ci_run_id, ex.runner_type.value, req.gate.gate_stage.value,
        req.gate.policy_profile_id, req.gate.policy_version, req.github_native_security.model_dump_json(),
        req.tracking.idempotency_key, req.requested_at)
async def insert_executions(conn: asyncpg.Connection, items: List[AnalyzerExecution]) -> None:
    for e in items:
        await conn.execute(
            """INSERT INTO analyzer_executions (analyzer_execution_id, run_id, analyzer_name, analyzer_version,
                   analyzer_category, required, execution_status, exit_code, findings_count, output_ref,
                   error_code, error_message, started_at, completed_at)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)""",
            e.analyzer_execution_id, e.run_id, e.analyzer_name, e.analyzer_version, e.analyzer_category,
            e.required, e.execution_status.value, e.exit_code, e.findings_count, e.output_ref,
            e.error_code, e.error_message, e.started_at, e.completed_at)


async def insert_findings(conn: asyncpg.Connection, items: List[FindingBundle]) -> None:
    for f in items:
        await conn.execute(
            """INSERT INTO findings (finding_id, run_id, occurrence_id, repository_full_name, fingerprint, rule_id,
                   analyzer_name, category, severity, status, title, description, file_path, start_line, end_line,
                   confidence, identifiers, target, remediation, observed_at)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)""",
            f.finding_id, f.run_id, f.occurrence_id, f.repository_full_name, f.fingerprint, f.rule_id,
            f.analyzer_name, f.category.value, f.severity.value, f.status.value, f.title, f.description,
            f.file_path, f.start_line, f.end_line, f.confidence, _dumps(f.identifiers), _dumps(f.target),
            f.remediation, f.observed_at)
        for ev in f.evidences:
            await conn.execute(
                """INSERT INTO finding_evidences (evidence_id, finding_id, occurrence_id, evidence_type,
                       sanitized_content, content_ref, content_hash, redaction_status, created_at)
                   VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)""",
                ev.evidence_id, f.finding_id, ev.occurrence_id or f.occurrence_id, ev.evidence_type,
                ev.sanitized_content, ev.content_ref, ev.content_hash, ev.redaction_status.value, ev.created_at)
        if f.credential_detail:
            c = f.credential_detail
            await conn.execute(
                """INSERT INTO credential_finding_details (finding_id, credential_type, credential_provider,
                       credential_scope, credential_fingerprint, fingerprint_key_id, detection_method,
                       validation_status, credential_state, response_status, environment_type,
                       credential_owner_ref, provider_resource_ref)
                   VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)""",
                f.finding_id, c.credential_type, c.credential_provider, c.credential_scope,
                c.credential_fingerprint, c.fingerprint_key_id, c.detection_method, c.validation_status,
                c.credential_state, c.response_status, c.environment_type, c.credential_owner_ref,
                c.provider_resource_ref)


async def insert_ai_results(conn: asyncpg.Connection, items: List[AIAnalysisResult]) -> None:
    for a in items:
        await conn.execute(
            """INSERT INTO ai_analysis_results (ai_analysis_id, run_id, finding_id, model_provider, model_name,
                   model_version, prompt_version, execution_mode, analysis_status, verdict, exploitability,
                   impact, rationale, recommended_action, confidence, input_redaction_status, analyzed_at)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)""",
            a.ai_analysis_id, a.run_id, a.finding_id, a.model_provider, a.model_name, a.model_version,
            a.prompt_version, a.execution_mode, a.analysis_status.value, a.verdict.value,
            a.exploitability.value if a.exploitability else None, a.impact.value if a.impact else None,
            a.rationale, a.recommended_action, a.confidence, a.input_redaction_status.value, a.analyzed_at)


async def insert_risks(conn: asyncpg.Connection, items: List[RiskAssessment]) -> None:
    for r in items:
        await conn.execute(
            """INSERT INTO risk_assessments (assessment_id, run_id, finding_id, assessment_scope, risk_score,
                   risk_level, cross_validation, risk_factors, scoring_method_version, assessed_at)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)""",
            r.assessment_id, r.run_id, r.finding_id, r.assessment_scope, r.risk_score, r.risk_level.value,
            r.cross_validation.model_dump_json() if r.cross_validation else None, _dumps(r.risk_factors),
            r.scoring_method_version, r.assessed_at)


async def finalize(conn: asyncpg.Connection, req: CodeGateRequest, run_id: UUID, out: DecisionOutcome,
                   run_status: RunStatus, finding_count: int, stage: str) -> UUID:
    """판정 + 위험도 + 실행 종료 + 감사 + Outbox 를 한 트랜잭션에서 기록한다."""
    repo = req.repository.full_name
    await insert_risks(conn, ([out.run_risk] if out.run_risk else []) + list(out.finding_risks))
    decision_id = await conn.fetchval(
        """INSERT INTO policy_decisions (run_id, decision, policy_version, decision_reasons,
               blocking_finding_ids, required_check_status, error_code)
           VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING decision_id""",
        run_id, out.decision.value, req.gate.policy_version, _dumps(out.reasons),
        _dumps([str(b) for b in out.blocking_finding_ids]), CHECK_STATUS[out.decision].value, out.error_code)
    await conn.execute(
        "UPDATE analysis_runs SET run_status=$2, total_finding_count=$3, error_code=$4, completed_at=NOW() WHERE run_id=$1",
        run_id, run_status.value, finding_count, out.error_code)
    sev = EVENT_SEVERITY[out.decision]
    attrs = {  # 1단계 평면 key-value (Wazuh JSON 디코더 호환). 시크릿·코드 원문 없음
        "decision": out.decision.value, "decision_id": str(decision_id), "request_id": str(req.request_id),
        "head_sha": req.revision.head_sha, "source_ref": req.revision.source_ref,
        "scm_provider": req.repository.scm_provider, "ci_provider": req.execution.ci_provider.value,
        "gate_stage": req.gate.gate_stage.value, "stage": stage, "finding_count": finding_count,
        "reasons": " | ".join(out.reasons)[:500], "error_code": out.error_code, "core_version": CORE_VERSION,
    }
    audit_id = await conn.fetchval(
        """INSERT INTO audit_events (correlation_id, event_source, event_category, event_type, severity,
               repository_full_name, run_id, actor_id, message, attributes)
           VALUES ($1,'commissar-core','POLICY_DECISION',$2,$3,$4,$5,$6,$7,$8) RETURNING audit_event_id""",
        req.correlation_id, f"codegate.decision.{out.decision.value.lower()}", sev.value, repo, run_id,
        req.initiator.username,
        f"[{out.decision.value}] {repo}@{req.revision.head_sha[:8]} ({stage}) by {req.initiator.username or 'unknown'}",
        _dumps(attrs))
    targets = [("WAZUH", None)]
    if out.decision in (Decision.BLOCK, Decision.ERROR):
        targets.append(("SHUFFLE", "WF-GLOBAL-ALERT"))
    for system, workflow in targets:
        await conn.execute(
            """INSERT INTO integration_deliveries (source_event_type, source_event_id, target_system,
                   target_workflow, dedupe_key, payload_redaction_status)
               VALUES ('AUDIT_EVENT',$1,$2,$3,$4,'NOT_REQUIRED')""",
            audit_id, system, workflow, f"{repo}:{req.revision.head_sha}:{out.decision.value}")
    log.info("판정 %s run=%s repo=%s sha=%s stage=%s", out.decision.value, run_id, repo,
             req.revision.head_sha[:8], stage)
    return decision_id


async def process_run(req: CodeGateRequest, run_id: UUID, workspace: Path | None = None) -> None:
    """입구 통과 후 백그라운드 처리: PART 1 → 2A → 2B. 어떤 예외든 ERROR 로 마감 (Fail-Closed)."""
    try:
        ctx = ScanContext(request=req, run_id=run_id, workspace=workspace, settings={"stage": "full"})
        static = await S.static.analyze(ctx)
        for f in static.findings:
            if f.run_id != run_id:
                raise ValueError("모듈이 다른 run_id 의 결과를 반환했습니다")
        # 확정 차단이거나 필수 도구가 끝나지 않았으면 코드를 AI 로 보내지 않는다.
        unfinished = not static.executions or any(
            item.required and item.execution_status != ExecutionStatus.COMPLETED for item in static.executions
        )
        if unfinished or any(is_hard_block(item) for item in static.findings):
            ai_out = AIAnalysisOutput()
        else:
            ai_out = await S.ai.analyze(ctx, static.findings)
        for item in list(ai_out.results) + list(ai_out.new_findings):
            if item.run_id != run_id:
                raise ValueError("모듈이 다른 run_id 의 결과를 반환했습니다")
        findings = list(static.findings) + list(ai_out.new_findings)
        outcome = await S.decision.decide(ctx, findings, static.executions, ai_out.results)
        all_done = all(e.execution_status.value == "COMPLETED" for e in static.executions) and bool(static.executions)
        async with S.pool.acquire() as conn:
            async with conn.transaction():
                await insert_executions(conn, static.executions)
                await insert_findings(conn, findings)          # AI 단독 탐지 Finding 먼저 (ai_analysis_results FK)
                await insert_ai_results(conn, ai_out.results)
                await finalize(conn, req, run_id, outcome, RunStatus.COMPLETED if all_done else RunStatus.PARTIAL,
                               len(findings), "full")
    except Exception as exc:
        log.exception("run %s 처리 실패 → ERROR", run_id)
        err = DecisionOutcome(decision=Decision.ERROR, reasons=[f"내부 처리 오류: {type(exc).__name__}"],
                              error_code="CORE_INTERNAL_ERROR")
        try:
            async with S.pool.acquire() as conn:
                async with conn.transaction():
                    if not await conn.fetchval("SELECT 1 FROM policy_decisions WHERE run_id=$1", run_id):
                        await finalize(conn, req, run_id, err, RunStatus.FAILED, 0, "error")
        except Exception:
            log.exception("run %s ERROR 기록 실패 (CLI 는 시간 초과로 Fail-Closed)", run_id)
    finally:
        if workspace is not None:
            _remove_quiet(run_id)


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
@app.get("/health")
async def health() -> dict:
    try:
        async with S.pool.acquire() as conn:
            await conn.fetchval("SELECT 1")
        db = "ok"
    except Exception:
        db = "down"
    return {"status": "ok" if db == "ok" else "degraded", "db": db, "version": CORE_VERSION}


@app.post("/api/v1/code-gate/scan")
async def scan(request: Request) -> JSONResponse:
    mode = bundle_mode()
    body = await read_body(request)
    verify_signature(request, body)
    try:
        req = CodeGateRequest.model_validate_json(body)
    except ValidationError as ve:
        # 어느 필드가 틀렸는지만 알리고 입력값은 되돌려주지 않는다 (시크릿 반사 방지)
        fields = sorted({".".join(str(x) for x in e["loc"]) for e in ve.errors()})[:20]
        raise HTTPException(422, {"error": "INPUT_VALIDATION", "fields": fields})

    async with S.pool.acquire() as conn:
        async with conn.transaction():
            request_id = await insert_request(conn, req)
            if request_id is None:  # 멱등키 중복 → 기존 실행 반환
                row = await conn.fetchrow(
                    """SELECT r.run_id, r.run_status, d.decision FROM code_gate_requests q
                       JOIN analysis_runs r ON r.request_id=q.request_id
                       LEFT JOIN policy_decisions d ON d.run_id=r.run_id
                       WHERE q.idempotency_key=$1 ORDER BY r.started_at DESC LIMIT 1""",
                    req.tracking.idempotency_key)
                if row is None:
                    raise HTTPException(409, "같은 멱등키의 요청이 처리 중입니다")
                payload = {"run_id": str(row["run_id"]), "status": row["run_status"],
                           "decision": row["decision"], "duplicate": True}
                if mode == "required" and row["run_status"] == "QUEUED" and not row["decision"]:
                    payload["bundle_required"] = True
                    payload["bundle_upload"] = f"/api/v1/code-gate/runs/{row['run_id']}/bundle"
                return JSONResponse(payload)
            run_id = await conn.fetchval(
                """INSERT INTO analysis_runs (request_id, correlation_id, run_status, analyzed_file_count)
                   VALUES ($1,$2,'RUNNING',$3) RETURNING run_id""",
                request_id, req.correlation_id, len(req.revision.changed_files))

            blocked = prescan(req, run_id, ADMIN_USERS)
            if blocked:  # 입구 즉시 BLOCK — 스캐너·AI 생략. 묶음도 받지 않는다.
                ctx = ScanContext(request=req, run_id=run_id, settings={"stage": "prescan"})
                outcome = await S.decision.decide(ctx, blocked, [], [])
                if outcome.decision != Decision.BLOCK:  # 입구 차단은 판정 엔진 교체와 무관하게 BLOCK 이어야 한다
                    outcome = DecisionOutcome(decision=Decision.BLOCK,
                                              reasons=[f"{f.category.value}:{f.rule_id}" for f in blocked],
                                              blocking_finding_ids=[f.finding_id for f in blocked])
                await insert_findings(conn, blocked)
                await finalize(conn, req, run_id, outcome, RunStatus.COMPLETED, len(blocked), "prescan")
                return JSONResponse({"run_id": str(run_id), "status": "COMPLETED",
                                     "decision": outcome.decision.value, "reasons": outcome.reasons})
            if mode == "required":
                await conn.execute(
                    "UPDATE analysis_runs SET run_status='QUEUED' WHERE run_id=$1 AND run_status='RUNNING'",
                    run_id)

    if mode == "required":
        _registry().register(run_id)
        S.pending[run_id] = req
        return JSONResponse({
            "run_id": str(run_id), "status": "QUEUED", "bundle_required": True,
            "bundle_upload": f"/api/v1/code-gate/runs/{run_id}/bundle",
        }, status_code=202)

    task = asyncio.create_task(process_run(req, run_id))
    S.tasks.add(task)
    task.add_done_callback(S.tasks.discard)
    return JSONResponse({"run_id": str(run_id), "status": "QUEUED"}, status_code=202)


@app.put("/api/v1/code-gate/runs/{run_id}/bundle")
async def put_bundle(run_id: UUID, request: Request) -> JSONResponse:
    """본문 크기(413)와 서명(401)은 run 을 끝내지 않는다. 그 다음만 마감한다."""
    if bundle_mode() != "required":
        raise HTTPException(404, "Not Found")
    body, too_big = await _read_capped(request, bundle_limits().max_compressed)
    if too_big:
        await _registry().admit_put(run_id, body_too_large=True, signature_ok=False)
        raise HTTPException(413, "요청이 너무 큽니다")
    try:
        verify_signature(request, body)
    except HTTPException as exc:
        if exc.status_code == 401:
            await _registry().admit_put(run_id, body_too_large=False, signature_ok=False)
        raise
    gate = await _registry().admit_put(run_id, body_too_large=False, signature_ok=True)
    if gate == 404:
        raise HTTPException(404, "run 없음")
    if gate is not None:
        raise HTTPException(409, "이미 처리 중인 run")
    if run_id in S.inflight:
        raise HTTPException(409, "이미 처리 중인 run")
    S.inflight.add(run_id)
    try:
        return await _handle_bundle(run_id, request, body)
    finally:
        S.inflight.discard(run_id)


async def _handle_bundle(run_id: UUID, request: Request, body: bytes) -> JSONResponse:
    """서명이 확인된 PUT 하나만 들어온다(S.inflight). 실패하면 만든 폴더를 반드시 지운다."""
    req = S.pending.get(run_id)
    if req is None:
        await _reject(run_id, "CORE_INTERNAL_ERROR")
        raise HTTPException(400, "CORE_INTERNAL_ERROR")
    if _media_type(request.headers.get("content-type", "")) != "application/gzip":
        await _reject(run_id, "BUNDLE_BAD_ARCHIVE")
        raise HTTPException(400, "BUNDLE_BAD_ARCHIVE")
    try:
        dest = _mkdir_run(run_id)
        # 풀기는 파일 입출력이 많아 이벤트 루프를 막지 않도록 스레드에서 한다.
        digest = await asyncio.to_thread(
            accept_bundle,
            body, dest, req.revision.head_sha, req.revision.changed_files,
            request.headers.get("X-CodeGate-Bundle-SHA256"), bundle_limits(),
        )
    except BundleError as exc:
        status = await _reject(run_id, exc.code)
        _remove_quiet(run_id)
        if status != 400:
            raise HTTPException(409, "이미 처리 중인 run") from None
        raise HTTPException(400, exc.code) from None
    if await _registry().accept_for_scan(run_id) != 202:
        # 시간 초과 등이 먼저 마감했다. 풀어 둔 폴더는 여기서 지운다.
        _remove_quiet(run_id)
        raise HTTPException(409, "이미 처리 중인 run")
    S.pending.pop(run_id, None)
    task = asyncio.create_task(process_run(req, run_id, dest))
    S.tasks.add(task)
    task.add_done_callback(S.tasks.discard)
    return JSONResponse({"run_id": str(run_id), "status": "RUNNING", "bundle_sha256": digest}, status_code=202)


@app.get("/api/v1/code-gate/runs/{run_id}")
async def get_run(run_id: UUID, request: Request) -> JSONResponse:
    verify_signature(request, b"")
    async with S.pool.acquire() as conn:
        row = await conn.fetchrow(
            """SELECT r.run_id, r.run_status, r.total_finding_count, d.decision, d.decision_reasons,
                      d.required_check_status, d.error_code, d.decided_at
               FROM analysis_runs r LEFT JOIN policy_decisions d ON d.run_id=r.run_id WHERE r.run_id=$1""",
            run_id)
        if row is None:
            raise HTTPException(404, "run 없음")
        findings = await conn.fetch(
            """SELECT category, severity, rule_id, file_path, start_line, title, remediation
               FROM findings WHERE run_id=$1 ORDER BY severity""", run_id)
    return JSONResponse({
        "run_id": str(row["run_id"]), "status": row["run_status"], "decision": row["decision"],
        "reasons": json.loads(row["decision_reasons"]) if row["decision_reasons"] else [],
        "required_check_status": row["required_check_status"], "error_code": row["error_code"],
        "finding_count": row["total_finding_count"], "findings": [dict(f) for f in findings],
        "decided_at": row["decided_at"].isoformat() if row["decided_at"] else None,
    })

# END OF main.py
