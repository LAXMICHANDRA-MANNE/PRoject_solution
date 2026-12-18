"""FastAPI router for support ticket category prediction, trend summaries, evaluation, and reporting."""

from __future__ import annotations

import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Literal, Optional, Tuple

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field

from config.settings import settings
from src.analytics.ticket_service import (
    TicketAnalyticsError,
    TicketAnalyticsService,
    TicketModelUnavailableError,
    format_report_csv,
    format_report_markdown,
)
from src.api.auth import get_current_user, require_admin
from src.api.user_store import UserAccount
from src.audit.logger import AuditEntry
from src.db.connector import DatabaseConnector
from src.engine import MaskingEngineError
from src.policy.registry import PolicyEngine

router = APIRouter(prefix="/analytics/tickets", tags=["Support Ticket Analytics"])


class TicketPredictRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=5000, description="Support ticket message")
    top_k: int = Field(default=3, ge=1, le=17, description="Number of top category scores to return")


class TicketBatchPredictRequest(BaseModel):
    messages: List[str] = Field(..., min_length=1, max_length=200, description="Batch of ticket messages")
    top_k: int = Field(default=3, ge=1, le=17)


class TicketRetrainRequest(BaseModel):
    backend: str = Field(default=settings.default_backend)
    connection_id: Optional[str] = Field(default=None)
    source: Literal["auto", "database", "default_csv"] = Field(default="auto")


def _get_state(request: Request) -> Any:
    return request.app.state.masking_state


def _get_service(state: Any) -> TicketAnalyticsService:
    svc = getattr(state, "ticket_analytics", None)
    if svc is None:
        svc = TicketAnalyticsService()
        state.ticket_analytics = svc
    return svc


def _log_ticket_event(
    state: Any,
    *,
    user: UserAccount,
    backend: str,
    status_val: str,
    summary_text: str,
    purpose: str,
    row_count: int = 0,
    latency_ms: float = 0.0,
    error_code: Optional[str] = None,
    error_message: Optional[str] = None,
    rewritten_sql: Optional[str] = None,
    client_ip: str = "",
) -> None:
    state.audit_logger.log_event(
        AuditEntry(
            ts_utc=datetime.now(timezone.utc).isoformat(),
            username=user.username,
            role=user.role,
            backend=backend,
            status=status_val,
            original_sql=summary_text,
            rewritten_sql=rewritten_sql,
            error_code=error_code,
            error_message=error_message,
            tags_triggered=[],
            row_count=row_count,
            latency_ms=latency_ms,
            department=user.department,
            manager_username=user.manager_username or "",
            purpose=purpose or user.purpose_scope,
            event_category="TICKET_ANALYTICS",
            risk_score=0.0,
            client_ip=client_ip,
        )
    )


@contextmanager
def _resolve_connector_and_policy(
    state: Any,
    backend: str,
    connection_id: Optional[str],
) -> Iterator[Tuple[DatabaseConnector, PolicyEngine]]:
    connector: Optional[DatabaseConnector] = None
    try:
        connector = state.get_connector(backend, connection_id=connection_id)
        connector.ping()
    except Exception as exc:
        if connection_id and connector is not None:
            connector.close()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Database backend '{backend}' is unreachable: {exc}",
        ) from exc

    try:
        if connection_id:
            report = state.scanner.scan_database(connector)
            policy_engine = PolicyEngine()
            policy_engine.load_scan_tags(report.to_tag_map())
        else:
            if not state.policy_engine.tag_map:
                state.run_scan(connector.backend)
            policy_engine = state.policy_engine
        yield connector, policy_engine
    finally:
        if connection_id and connector is not None:
            connector.close()


@router.post("/predict")
def predict_ticket_category(
    payload: TicketPredictRequest,
    request: Request,
    user: UserAccount = Depends(get_current_user),
) -> Dict[str, Any]:
    state = _get_state(request)
    service = _get_service(state)
    started = time.perf_counter()
    try:
        result = service.predict_category(payload.text, top_k=payload.top_k, role=user.role)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except TicketModelUnavailableError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    _log_ticket_event(
        state,
        user=user,
        backend="ml_ticket_classifier",
        status_val="ALLOWED",
        summary_text=(
            f"TICKET_PREDICT category={result['suggested_category']} "
            f"conf={result['confidence']:.3f} text={result['scrubbed_text'][:120]}"
        ),
        purpose="Support ticket category prediction",
        row_count=1,
        latency_ms=elapsed_ms,
        client_ip=request.client.host if request.client else "",
    )
    return result


@router.post("/predict/batch")
def predict_ticket_categories_batch(
    payload: TicketBatchPredictRequest,
    request: Request,
    user: UserAccount = Depends(get_current_user),
) -> Dict[str, Any]:
    state = _get_state(request)
    service = _get_service(state)
    started = time.perf_counter()
    try:
        result = service.predict_batch(payload.messages, top_k=payload.top_k, role=user.role)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except TicketModelUnavailableError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    _log_ticket_event(
        state,
        user=user,
        backend="ml_ticket_classifier",
        status_val="ALLOWED",
        summary_text=f"TICKET_PREDICT_BATCH count={result['count']}",
        purpose="Batch support ticket category prediction",
        row_count=result["count"],
        latency_ms=elapsed_ms,
        client_ip=request.client.host if request.client else "",
    )
    return result


@router.get("/model/evaluation")
def get_ticket_model_evaluation(
    request: Request,
    include_confusion_matrix: bool = Query(default=True),
    _user: UserAccount = Depends(get_current_user),
) -> Dict[str, Any]:
    state = _get_state(request)
    service = _get_service(state)
    try:
        return service.get_model_evaluation(include_confusion_matrix=include_confusion_matrix)
    except TicketModelUnavailableError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc


@router.post("/model/retrain")
def retrain_ticket_model(
    payload: TicketRetrainRequest,
    request: Request,
    admin: UserAccount = Depends(require_admin),
) -> Dict[str, Any]:
    state = _get_state(request)
    service = _get_service(state)
    started = time.perf_counter()

    try:
        if payload.source == "default_csv":
            evaluation = service.retrain_model()
        elif payload.source == "database":
            with _resolve_connector_and_policy(state, payload.backend, payload.connection_id) as (
                connector,
                _policy,
            ):
                evaluation = service.retrain_model(connector=connector)
        else:
            # auto: use database when CSV is absent, or database explicitly when connection_id given
            if payload.connection_id:
                with _resolve_connector_and_policy(state, payload.backend, payload.connection_id) as (
                    connector,
                    _policy,
                ):
                    evaluation = service.retrain_model(connector=connector)
            else:
                try:
                    evaluation = service.retrain_model()
                except TicketAnalyticsError:
                    with _resolve_connector_and_policy(
                        state, payload.backend, payload.connection_id
                    ) as (connector, _policy):
                        evaluation = service.retrain_model(connector=connector)
    except TicketAnalyticsError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    _log_ticket_event(
        state,
        user=admin,
        backend=payload.connection_id or payload.backend,
        status_val="ALLOWED",
        summary_text=(
            f"TICKET_MODEL_RETRAIN source={payload.source} "
            f"accuracy={evaluation['accuracy']:.4f} macro_f1={evaluation['macro_f1']:.4f}"
        ),
        purpose="Admin retrained support ticket classifier",
        row_count=evaluation["rows"],
        latency_ms=elapsed_ms,
        client_ip=request.client.host if request.client else "",
    )
    return {"status": "retrained", "evaluation": evaluation}


@router.get("/trends")
def get_ticket_trends(
    request: Request,
    backend: str = Query(default=settings.default_backend),
    connection_id: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    channel: Optional[str] = Query(default=None),
    priority: Optional[str] = Query(default=None),
    ticket_status: Optional[str] = Query(default=None, alias="status"),
    category: Optional[str] = Query(default=None),
    bucket: Literal["day", "week", "month"] = Query(default="month"),
    user: UserAccount = Depends(get_current_user),
) -> Dict[str, Any]:
    state = _get_state(request)
    service = _get_service(state)

    with _resolve_connector_and_policy(state, backend, connection_id) as (connector, policy_engine):
        try:
            trends = service.summarize_trends(
                connector,
                policy_engine,
                role=user.role,
                start_date=start_date,
                end_date=end_date,
                channel=channel,
                priority=priority,
                status=ticket_status,
                category=category,
                bucket=bucket,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except MaskingEngineError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": exc.code, "message": str(exc)},
            ) from exc

    _log_ticket_event(
        state,
        user=user,
        backend=connection_id or trends["backend"],
        status_val="ALLOWED",
        summary_text=f"TICKET_TRENDS bucket={bucket} total={trends['total_tickets']}",
        purpose="Support ticket volume and resolution trend summary",
        row_count=trends["total_tickets"],
        latency_ms=trends["masking_metrics"]["total_ms"],
        rewritten_sql=trends["masking_metrics"]["rewritten_sql"],
        client_ip=request.client.host if request.client else "",
    )
    return trends


@router.get("/recent")
def get_recent_tickets_triage(
    request: Request,
    backend: str = Query(default=settings.default_backend),
    connection_id: Optional[str] = Query(default=None),
    limit: int = Query(default=20, ge=1, le=100),
    ticket_status: Optional[str] = Query(default=None, alias="status"),
    category: Optional[str] = Query(default=None),
    priority: Optional[str] = Query(default=None),
    channel: Optional[str] = Query(default=None),
    user: UserAccount = Depends(get_current_user),
) -> Dict[str, Any]:
    state = _get_state(request)
    service = _get_service(state)

    with _resolve_connector_and_policy(state, backend, connection_id) as (connector, policy_engine):
        try:
            triage = service.get_recent_tickets_enriched(
                connector,
                policy_engine,
                role=user.role,
                limit=limit,
                status=ticket_status,
                category=category,
                priority=priority,
                channel=channel,
            )
        except TicketModelUnavailableError as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
        except MaskingEngineError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": exc.code, "message": str(exc)},
            ) from exc

    _log_ticket_event(
        state,
        user=user,
        backend=connection_id or triage["backend"],
        status_val="ALLOWED",
        summary_text=f"TICKET_RECENT_TRIAGE count={triage['count']} role={user.role}",
        purpose="Masked support ticket category and sentiment triage",
        row_count=triage["count"],
        latency_ms=triage["masking_metrics"]["total_ms"],
        rewritten_sql=triage["masking_metrics"]["rewritten_sql"],
        client_ip=request.client.host if request.client else "",
    )
    return triage


@router.get("/report")
def get_ticket_analytics_report(
    request: Request,
    backend: str = Query(default=settings.default_backend),
    connection_id: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    channel: Optional[str] = Query(default=None),
    priority: Optional[str] = Query(default=None),
    ticket_status: Optional[str] = Query(default=None, alias="status"),
    category: Optional[str] = Query(default=None),
    bucket: Literal["day", "week", "month"] = Query(default="month"),
    sample_limit: int = Query(default=15, ge=1, le=50),
    include_confusion_matrix: bool = Query(default=False),
    export_format: Literal["json", "markdown", "csv"] = Query(default="json", alias="format"),
    user: UserAccount = Depends(get_current_user),
) -> Any:
    state = _get_state(request)
    service = _get_service(state)

    with _resolve_connector_and_policy(state, backend, connection_id) as (connector, policy_engine):
        try:
            report = service.generate_report(
                connector,
                policy_engine,
                role=user.role,
                start_date=start_date,
                end_date=end_date,
                channel=channel,
                priority=priority,
                status=ticket_status,
                category=category,
                bucket=bucket,
                sample_limit=sample_limit,
                include_confusion_matrix=include_confusion_matrix,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except TicketModelUnavailableError as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
        except MaskingEngineError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": exc.code, "message": str(exc)},
            ) from exc

    _log_ticket_event(
        state,
        user=user,
        backend=connection_id or report["backend"],
        status_val="ALLOWED",
        summary_text=(
            f"TICKET_REPORT format={export_format} total={report['executive_summary']['total_tickets']}"
        ),
        purpose="Support ticket analytics executive report",
        row_count=report["executive_summary"]["total_tickets"],
        latency_ms=report["trends"]["masking_metrics"]["total_ms"],
        rewritten_sql=report["trends"]["masking_metrics"]["rewritten_sql"],
        client_ip=request.client.host if request.client else "",
    )

    if export_format == "markdown":
        return Response(
            content=format_report_markdown(report),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="support_ticket_report.md"'},
        )
    if export_format == "csv":
        return Response(
            content=format_report_csv(report),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="support_ticket_report.csv"'},
        )
    return report
