"""Estate evidence graph API — one discovery, six BOM projections (spec 93).

This router exposes the *estate engine*, not six scanners:

* ``POST /estate/evidence/discover`` ingests one discovery payload (assets,
  evidence, relationships, collector outcomes, expected/collected counts), builds
  the graph, and returns the coverage matrix, the unknown inventory and — on
  request — all six BOM projections from that same snapshot;
* ``GET /estate/evidence/{summary,graph,coverage,boms}`` read the latest
  discovery for the tenant back out of the stored run.

Three things this router refuses to do:

* it never turns a failed collector into "none" — the response carries ``FAILED``
  with an impact statement for the BOMs that depended on it;
* it never reports coverage as "percent of crypto discovered" — it reports
  attempted/expected targets;
* it never lets a relationship exist without a basis and evidence (the engine
  records it as ``UNKNOWN`` instead).

The pre-existing ``/estate`` router (cloud campaign planning) is untouched; these
routes live under ``/estate/evidence`` so the two never shadow each other.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from api import (
    estate_catalog,
    estate_conflicts,
    estate_crypto_intel,
    estate_lifecycle,
    estate_trust,
    estate_observations,
    estate_remediation,
    estate_search,
    estate_change_feed,
    estate_discovery,
    estate_drift,
    estate_evidence_objects,
    estate_graph_loader,
    estate_schedule,
    estate_simulation,
    estate_simulation_store,
    estate_surfaces,
    estate_twin_chain,
    estate_twin_history,
    estate_twin_store,
)
from api.dependencies import get_current_user, get_db_session
from db.repositories.scan_run_repository import ScanRunRepository
from db.tenancy import current_tenant
from api.security import anchor_export
from api.security.estate_bom_anchor import AnchorError, create_anchor, list_anchors, verify_anchor
from shared_models import attack_patterns, bom_export, estate_ground_truth, estate_twin, estate_chain
from shared_models.estate_graph import BOM_KINDS, SCHEMA, build_graph

import logging

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/estate/evidence", tags=["estate-evidence"])

RUN_KIND = "estate-discovery"


class EstateAnchorRequest(BaseModel):
    """Sign the current projected BOM set into an exportable receipt."""

    note: str | None = Field(default=None, max_length=400)


class EstateScheduleRequest(BaseModel):
    """A saved cadence for the estate job."""

    name: str = Field(min_length=1, max_length=100)
    every: str | None = Field(default=None, max_length=20, description="interval, e.g. 6h")
    cron: str | None = Field(default=None, max_length=120, description="five-field UTC cron")
    scope: str = Field(default="production", max_length=80)
    estate: str = Field(default="default", max_length=120)
    planes: list[str] | None = Field(default=None, max_length=12)
    enabled: bool = True


class EstateScheduleToggle(BaseModel):
    enabled: bool


class EstateTickRequest(BaseModel):
    worker: str = Field(default="api-tick", max_length=120)
    lease_seconds: int = Field(default=900, ge=30, le=86400)
    limit: int = Field(default=20, ge=1, le=200)


class EstateAnchorExportRequest(BaseModel):
    anchor_id: str | None = Field(default=None, max_length=80)


class EstateAnchorVerifyRequest(BaseModel):
    """Verify one stored receipt against the BOMs projected from the stored graph."""

    anchor_id: str | None = Field(default=None, max_length=80)


class EstateScanRequest(BaseModel):
    """One estate-discovery job over the planes this deployment can read."""

    estate: str = Field(default="default", max_length=160)
    scope: str | None = Field(default=None, max_length=160)
    planes: list[str] | None = Field(
        default=None,
        max_length=len(estate_discovery.PLANES),
        description="subset of the discovery planes; omitting it runs every plane",
    )
    include_boms: bool = True
    persist: bool = True
    force: bool = Field(
        default=False,
        description="store a revision even when the estate has not changed since the stored run",
    )


#: How many assets one discovery request may carry. This is a batch size, not a
#: scale ceiling: the estate is sent in slices, each declaring itself a slice
#: (``complete=false``), and the catalogue reconciles them. The limit exists
#: because the body is parsed whole — 20,000 assets with their evidence is the
#: point at which a single request stops being a reasonable unit of work.
ESTATE_BATCH_ASSETS = 20000


class EstateDiscoverRequest(BaseModel):
    """One estate discovery payload — the same evidence feeds every BOM."""

    estate: str = Field(default="default", max_length=160)
    scope: str | None = Field(default=None, max_length=160)
    inventory_id: str = Field(default="default", max_length=160)
    assets: list[dict[str, Any]] = Field(
        default_factory=list, max_length=ESTATE_BATCH_ASSETS,
        description=(
            f"at most {ESTATE_BATCH_ASSETS} assets per request; a larger estate is sent as "
            "slices with complete=false, and only the request that declares itself the whole "
            "estate retires what it does not carry"
        ),
    )
    evidence: list[dict[str, Any]] = Field(default_factory=list, max_length=100000)
    relationships: list[dict[str, Any]] = Field(default_factory=list, max_length=100000)
    collectors: list[dict[str, Any]] = Field(default_factory=list, max_length=100)
    coverage: list[dict[str, Any]] = Field(default_factory=list, max_length=500)
    include_boms: bool = True
    persist: bool = True
    #: Whether this payload **is** the estate or a slice of it. A bank-scale
    #: estate arrives in slices (one request carries at most 20,000 assets), so
    #: a slice must not retire the assets another slice just described. Defaults
    #: to true: an operator sending the whole estate keeps whole-estate semantics.
    complete: bool = True


def _build(body: EstateDiscoverRequest):
    try:
        return build_graph(
            {
                "estate": body.estate,
                "scope": body.scope,
                "assets": body.assets,
                "evidence": body.evidence,
                "relationships": body.relationships,
                "collectors": body.collectors,
                "coverage": body.coverage,
            }
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail={
                "error": "estate_payload_rejected",
                "reason": str(exc),
                "note": (
                    "evidence must target a declared asset, and a relationship needs a basis plus "
                    "evidence — an unsupported edge is refused, never assumed"
                ),
            },
        ) from exc


def _latest_run(db: Session) -> Any:
    runs = ScanRunRepository(db).list_runs(limit=1, target_kind=RUN_KIND, owner=current_tenant())
    if not runs:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "no_estate_discovery",
                "reason": (
                    "no estate discovery has run for this tenant — run POST /estate/evidence/discover; "
                    "an empty estate is NOT_OBSERVED, not an estate without crypto"
                ),
            },
        )
    return runs[0]


def _latest_twin_graph_or_none(db: Session) -> Any | None:
    """The newest twin, or ``None`` when nothing has been observed yet.

    Conflicts do not need a live run to be answerable — the durable per-fact record holds
    disputes on its own — so this returns None rather than raising, and the caller
    reports the history half instead of a 404.
    """
    runs = ScanRunRepository(db).list_runs(limit=1, target_kind=RUN_KIND, owner=current_tenant())
    if not runs:
        return None
    try:
        return _graph_from_run(runs[0])
    except Exception:  # noqa: BLE001 — a corrupt run must not hide the recorded disputes
        logger.warning("estate_graph_run_unreadable", run_id=getattr(runs[0], "id", None), exc_info=True)
        return None


def _graph_from_run(run) -> Any:
    """Rebuild the twin from a stored run.

    ``build_graph`` is the only constructor on purpose: an unknown predicate or a
    dangling endpoint raises here rather than being quietly dropped, so a corrupt
    stored run surfaces as an error instead of a smaller-looking estate.
    """
    payload = (run.result or {}).get("estate_discovery") or {}
    return build_graph(payload)


def _report_from_run(run) -> dict[str, Any]:
    """Rebuild one stored discovery into the report shape the drift module reads."""
    graph = _graph_from_run(run)
    payload = ((run.result or {}).get("estate_discovery") or {})
    projections = graph.project_all()
    return {
        "run_id": run.id,
        "projection_id": graph.fingerprint(),
        "estate": payload.get("estate"),
        "scope": payload.get("scope"),
        "summary": graph.summary(),
        "coverage": graph.coverage(),
        "collectors": payload.get("collectors") or [],
        "boms": projections["boms"],
    }


@router.get("/drift")
def estate_drift_view(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Drift between the two newest stored discovery snapshots.

    One run is ``NO_BASELINE`` rather than "no drift", and a plane that stopped
    collecting is reported as coverage debt, not as the estate losing assets.
    """
    runs = ScanRunRepository(db).list_runs(limit=2, target_kind=RUN_KIND, owner=current_tenant())
    reports = [_report_from_run(run) for run in runs]
    return estate_drift.compare_latest(reports)


@router.post("/boms/anchor")
def estate_boms_anchor(
    body: EstateAnchorRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Sign the projected BOM set with a key the database does not hold."""
    run = _latest_run(db)
    graph = _graph_from_run(run)
    projections = graph.project_all()
    try:
        return create_anchor(
            db,
            boms=projections["boms"],
            projection_id=projections["projection_id"],
            tenant_id=current_tenant(),
            run_id=run.id,
            user=user,
            note=body.note,
        )
    except AnchorError as exc:
        raise HTTPException(
            status_code=409, detail={"error": exc.code, "reason": exc.reason}
        ) from exc


@router.get("/boms/anchors")
def estate_boms_anchors(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Stored projected-BOM anchor receipts, oldest first."""
    return list_anchors(db, tenant_id=current_tenant())


@router.post("/boms/anchor/verify")
def estate_boms_anchor_verify(
    body: EstateAnchorVerifyRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Recompute the current BOM digests and compare them with a stored receipt."""
    from api.security.network_evidence_anchor import anchor_key

    stored = list_anchors(db, tenant_id=current_tenant())["anchors"]
    if not stored:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "no_bom_anchor",
                "reason": (
                    "no projected BOM set has been anchored for this tenant — POST /estate/evidence/boms/anchor; "
                    "an unanchored projection is not evidence of what was published"
                ),
            },
        )
    receipt = None
    if body.anchor_id:
        receipt = next((item for item in stored if item.get("anchor_id") == body.anchor_id), None)
        if receipt is None:
            raise HTTPException(
                status_code=404,
                detail={"error": "unknown_bom_anchor", "reason": f"no receipt with id {body.anchor_id!r}"},
            )
    else:
        receipt = stored[-1]
    run = _latest_run(db)
    graph = _graph_from_run(run)
    projections = graph.project_all()
    key, _source = anchor_key()
    verification = verify_anchor(receipt, projections["boms"], key=key)
    verification["run_id"] = run.id
    verification["current_projection_id"] = projections["projection_id"]
    return verification


@router.get("/boms/anchor/export/status")
def estate_boms_anchor_export_status(user: str = Depends(get_current_user)):
    """Whether an external export sink is configured, and which one."""
    return anchor_export.sink_status()


@router.post("/boms/anchor/export")
def estate_boms_anchor_export(
    body: EstateAnchorExportRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Push a stored anchor receipt to storage CryptoScan does not control.

    A signed receipt inside our own database proves nothing about the outside
    world: this is the step that puts it where the bank's auditors can read it
    without asking us. The sink confirms the write; without confirmation the
    anchor is *not* external and the call fails.
    """
    stored = list_anchors(db, tenant_id=current_tenant())["anchors"]
    if not stored:
        raise HTTPException(
            status_code=404,
            detail={"error": "no_bom_anchor",
                    "reason": "create an anchor receipt first (POST /estate/evidence/boms/anchor)"},
        )
    receipt = None
    if body.anchor_id:
        receipt = next((item for item in stored if item.get("anchor_id") == body.anchor_id), None)
        if receipt is None:
            raise HTTPException(
                status_code=404,
                detail={"error": "unknown_bom_anchor", "reason": f"no receipt with id {body.anchor_id!r}"},
            )
    else:
        receipt = stored[-1]
    try:
        return anchor_export.export_receipt(receipt)
    except anchor_export.AnchorExportError as exc:
        raise HTTPException(
            status_code=409 if exc.code in {"anchor_export_not_configured", "already_exported"} else 502,
            detail={"error": exc.code, "reason": exc.reason, **exc.detail},
        ) from exc


@router.get("/schedules")
def estate_schedules(user: str = Depends(get_current_user), db: Session = Depends(get_db_session)):
    """Saved estate cadences with the outcome of their last run."""
    rows = _schedule_rows(db)
    return {
        "model": "cryptoscan.estate-schedules/1",
        "schedules": rows,
        "note": (
            "a schedule is a database row, not a crontab line: it survives deploys, the console can see it, "
            "and each run records its verdict so a nightly PARTIAL_COVERAGE estate cannot pass unnoticed"
        ),
    }


def _schedule_rows(db: Session) -> list[dict[str, Any]]:
    tenant = current_tenant()
    return [estate_schedule.as_dict(row) for row in estate_schedule.list_schedules(
        db, tenant_id=tenant, exact_tenant=True)]


def _schedule_actor(db: Session, request: Request, user: str) -> str:
    from api.assurance.store import actor

    return actor(db, request, user, "monitor.manage")


@router.post("/schedules", status_code=201)
def estate_schedule_create(
    body: EstateScheduleRequest,
    request: Request,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """A current monitor manager schedules only explicitly selected persisted planes."""
    actor_id = _schedule_actor(db, request, user)
    try:
        row = estate_schedule.create_schedule(
            db,
            name=body.name,
            tenant_id=current_tenant(),
            scope=body.scope,
            estate=body.estate,
            every=body.every,
            cron=body.cron,
            planes=body.planes,
            enabled=body.enabled,
            user=actor_id,
        )
    except estate_schedule.ScheduleError as exc:
        raise HTTPException(status_code=409 if exc.code == "schedule_exists" else 422,
                            detail={"error": exc.code, "reason": exc.reason}) from exc
    return estate_schedule.as_dict(row)


@router.patch("/schedules/{identifier}")
def estate_schedule_toggle(
    identifier: str,
    body: EstateScheduleToggle,
    request: Request,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Pause or resume a schedule without deleting its history."""
    _schedule_actor(db, request, user)
    try:
        row = estate_schedule.set_enabled(db, identifier, body.enabled, tenant_id=current_tenant())
    except estate_schedule.ScheduleError as exc:
        raise HTTPException(status_code=404 if exc.code == "schedule_not_found" else 409,
                            detail={"error": exc.code, "reason": exc.reason}) from exc
    return estate_schedule.as_dict(row)


@router.delete("/schedules/{identifier}")
def estate_schedule_delete(
    identifier: str,
    request: Request,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    _schedule_actor(db, request, user)
    try:
        estate_schedule.delete_schedule(db, identifier, tenant_id=current_tenant())
    except estate_schedule.ScheduleError as exc:
        raise HTTPException(status_code=404 if exc.code == "schedule_not_found" else 409,
                            detail={"error": exc.code, "reason": exc.reason}) from exc
    raise HTTPException(status_code=500, detail="Schedule deletion has no retained tombstone receipt")


@router.post("/tick")
def estate_tick(
    body: EstateTickRequest,
    request: Request,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Run what is due now. The lease makes a manual tick and a sidecar safe together."""
    _schedule_actor(db, request, user)
    return estate_schedule.tick(
        db, worker=body.worker, lease_seconds=body.lease_seconds, limit=body.limit,
        tenant_id=current_tenant(), exact_tenant=True,
    )


@router.get("/realtime")
def estate_realtime(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
) -> dict[str, Any]:
    """Is the estate actually running right now? (§18, 24/7)

    Three facts, none of which the API's own liveness can fake:

    * the daemon heartbeat (``LIVE`` / ``STALE`` / ``STOPPED`` / ``NEVER_STARTED``)
      with its age and next wake;
    * the schedules — how many are enabled, when the next one is due, and whether
      any lease is held (a held lease means a run is in flight *somewhere*);
    * the runs — the most recent scheduled runs and how long ago the last one
      completed, so "the daemon is up" is never confused with "scans are happening".
    """
    from datetime import datetime, timedelta, timezone

    from db.models.estate_schedule import EstateScheduleRun

    from api import estate_daemon_store
    from api.estate_daemon import stale_state

    now = datetime.now(timezone.utc)
    beat = estate_daemon_store.latest(db)
    liveness = stale_state(beat, now=now)

    schedules = estate_schedule.list_schedules(db, tenant_id=current_tenant(), include_disabled=True,
                                               exact_tenant=True)
    enabled = [row for row in schedules if row.enabled]
    next_due = min((estate_schedule._utc(row.next_run_at) for row in enabled), default=None)
    leases = [
        {"name": row.name, "worker": row.claimed_by,
         "until": estate_schedule._iso(row.claimed_until) if row.claimed_until else None}
        for row in enabled if row.claimed_until and estate_schedule._utc(row.claimed_until) > now
    ]

    recent = (
        db.query(EstateScheduleRun)
        .filter(EstateScheduleRun.tenant_id == current_tenant())
        .order_by(EstateScheduleRun.started_at.desc())
        .limit(10)
        .all()
    )
    runs = [
        {
            "schedule_id": row.schedule_id,
            "started_at": estate_schedule._iso(row.started_at),
            "finished_at": estate_schedule._iso(row.finished_at),
            "status": row.status,
            "verdict": row.verdict,
            "coverage_state": row.coverage_state,
            "run_id": row.estate_run_id,
            "detail": row.detail,
        }
        for row in recent
    ]
    last_finished = next((row.finished_at for row in recent if row.finished_at), None)
    last_run_age = round((now - estate_schedule._utc(last_finished)).total_seconds(), 3) if last_finished else None

    if liveness["state"] != "LIVE":
        verdict = "NOT_RUNNING"
        reason = liveness["meaning"]
        next_action = liveness["next_action"]
    elif not enabled:
        verdict = "IDLE_NO_SCHEDULES"
        reason = "the daemon is alive but no schedule is enabled: nothing is being re-scanned"
        next_action = "select an authorized persisted-evidence plane — `cryptoscan schedule add nightly --every 6h --plane STATIC`; this reprojects stored observations, it does not collect source"
    elif leases:
        verdict = "RUNNING"
        reason = f"{len(leases)} schedule(s) are leased right now: a run is in flight"
        next_action = None
    elif any(row.last_verdict in {"ERROR", "PARTIAL_COVERAGE"} or row.last_coverage_state in
             {"NOT_OBSERVED", "PARTIAL", "FAILED"} for row in enabled if row.last_run_at):
        verdict = "DEGRADED"
        reason = "a scheduled projection reported an error or incomplete coverage; a live daemon cannot clear that result"
        next_action = "inspect the failed run and its source receipts before claiming current coverage"
    elif next_due is not None and next_due < now - timedelta(seconds=180):
        verdict = "DEGRADED"
        reason = "an enabled schedule is overdue despite a live daemon"
        next_action = "inspect its lease and daemon log; the cadence is not being met"
    else:
        verdict = "WAITING"
        reason = "the daemon is alive and the next run is not yet due"
        next_action = None

    return {
        "schema": "cryptoscan.estate-realtime/1",
        "at": now.isoformat(),
        "verdict": verdict,
        "reason": reason,
        "next_action": next_action,
        "daemon": {"heartbeat": beat, "liveness": liveness},
        "schedules": {
            "total": len(schedules),
            "enabled": len(enabled),
            "next_due_at": estate_schedule._iso(next_due) if next_due else None,
            "seconds_until_due": round((next_due - now).total_seconds(), 3) if next_due else None,
            "leases": leases,
        },
        "runs": {
            "recent": runs,
            "last_finished_at": estate_schedule._iso(last_finished) if last_finished else None,
            "last_run_age_seconds": last_run_age,
        },
        "meaning": (
            "a live daemon is not proof of coverage: read the run verdict and the coverage state, and treat "
            "STALE/NEVER_STARTED as 'nothing is being scanned'"
        ),
    }


@router.get("/plan")
def estate_plan(user: str = Depends(get_current_user)):
    """The collector plan: which planes run, from which source, and what each cannot see."""
    return estate_discovery.plan()


@router.post("/scan")
def estate_scan(
    body: EstateScanRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Run **one** estate-discovery job and project the six BOMs from its graph.

    This is the fan-out the directive asked for: a single job reads every plane's
    persisted evidence, joins it into one graph, and reports coverage per plane.
    A collector that fails is reported as ``FAILED`` with an impact statement —
    never as an empty plane — and the response carries the lifecycle phases that
    actually ran.
    """
    try:
        return estate_discovery.run(
            db,
            estate=body.estate,
            scope=body.scope,
            planes=body.planes,
            persist=body.persist,
            include_boms=body.include_boms,
            trigger="api",
            # store only a change: an estate that fingerprints to the stored projection
            # writes no run, no catalogue, no history and no BOM revision
            change_only=not body.force,
            # every run compares itself with the previous one, so a console (or
            # an alert rule) learns about change without polling /drift
            previous=(estate_discovery.previous_report(db, tenant_id=current_tenant())
                      if body.persist else None),
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail={
                "error": "estate_scan_rejected",
                "reason": str(exc),
                "note": "a known plane must be requested; an unseen plane is NOT_ATTEMPTED, not empty",
            },
        ) from exc


def run_discovery(
    db: Session,
    user: str,
    body: EstateDiscoverRequest,
    *,
    graph: Any | None = None,
    extra_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Discover the estate once and project the BOMs from the same evidence graph.

    Every response carries its coverage matrix and unknown inventory, because a
    BOM without them invites the reader to assume the estate is complete.

    Kept as a plain function as well as a route: a live observation (spec 100) must reach
    the *same* constructor and the *same* history, or a pushed estate would be a second,
    quieter kind of observation. ``graph`` lets the caller pass the graph it already built
    for change detection, so one observation is normalised once.
    """
    graph = graph if graph is not None else _build(body)
    projections = graph.project_all() if body.include_boms else None
    payload = {
        "estate": body.estate,
        "scope": body.scope,
        "inventory_id": body.inventory_id,
        "assets": body.assets,
        "evidence": body.evidence,
        "relationships": body.relationships,
        "collectors": body.collectors,
        "coverage": body.coverage,
    }
    if extra_payload:
        # per-agent slices (api.estate_contributions): the lists above are their
        # composition, so every reader that rebuilds the twin still reads one estate
        payload.update(extra_payload)
    # the observation before this one, read *before* this run is stored — comparing
    # a run with itself would report "no change" forever
    previous_run = None
    if body.persist:
        earlier = ScanRunRepository(db).list_runs(limit=1, target_kind=RUN_KIND, owner=current_tenant())
        previous_run = earlier[0] if earlier else None

    run_id = None
    if body.persist:
        row = ScanRunRepository(db).create_run(
            {
                "estate_discovery": payload,
                "estate_summary": graph.summary(),
                "coverage": graph.coverage(),
            },
            target_kind=RUN_KIND,
        )
        db.commit()
        run_id = row.id

    # -- live change detection --------------------------------------------- #
    # Ingesting an observation *is* observing the estate, so it goes through the same
    # detector as the collector path. A previous observation that cannot be rebuilt is
    # reported as an unknown baseline rather than silently compared against nothing.
    detection: dict[str, Any] | None = None
    if body.persist:
        previous_error = None
        previous_graph = None
        if previous_run is not None:
            try:
                previous_graph = _graph_from_run(previous_run)
            except Exception as exc:  # noqa: BLE001 — an unreadable baseline is stated, not guessed
                previous_error = f"{type(exc).__name__}: {exc}"
        detection = estate_change_feed.observe(
            db,
            previous_graph,
            graph,
            tenant_id=current_tenant(),
            run_id=run_id,
            trigger="ingest",
            detected_by=user,
            previous_error=previous_error,
        )

    response: dict[str, Any] = {
        "schema": SCHEMA,
        "model": "cryptoscan.estate-discovery/1",
        "run_id": run_id,
        "estate": body.estate,
        "projection_id": graph.fingerprint(),
        "summary": graph.summary(),
        "coverage": graph.coverage(),
        "unknown": graph.unknown_inventory(),
        "conflicts": graph.conflicts(),
        "unresolved_relationships": graph.unresolved_relationships(),
        "merged_identities": graph.merged_identities(),
        "note": (
            "coverage is attempted/expected targets, never 'percent of crypto discovered'; "
            "a failed collector leaves its plane UNKNOWN"
        ),
    }
    if projections is not None:
        response["boms"] = projections["boms"]
        response["bom_counts"] = projections["counts"]
        response["consistency"] = projections["consistency"]
    # the catalogue is the twin's memory: an ingested observation is materialised the
    # same way a collected one is, so history does not depend on how the run arrived
    if body.persist:
        try:
            catalog = estate_catalog.sync(
                db, graph, tenant_id=current_tenant(), run_id=run_id,
                complete=body.complete,
            )
            response["catalog"] = catalog
        except Exception as exc:  # noqa: BLE001 — the observation already happened
            db.rollback()
            response["catalog"] = {"error": f"{type(exc).__name__}: {exc}"}
        # ...and so is the evidence store: without this the facts behind a projected BOM
        # would exist in the graph response only, and no later reader could walk from a
        # claim back to the record it rests on
        try:
            response["evidence_store"] = estate_observations.sync_all(
                db, graph, tenant_id=current_tenant(), complete=body.complete
            )
        except Exception as exc:  # noqa: BLE001 — reported, never silently skipped
            db.rollback()
            response["evidence_store"] = {"error": f"{type(exc).__name__}: {exc}"}

    if detection is not None:
        response["detection"] = {
            "verdict": detection["verdict"],
            "severity": detection["severity"],
            "headline": detection["headline"],
            "changes": detection["changes"],
            "counts": detection["counts"],
            "next_action": detection["next_action"],
            "recorded": detection.get("recorded"),
            "note": detection["meaning"],
        }
    return response


@router.post("/discover")
def estate_discover(
    body: EstateDiscoverRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Discover the estate once and project the BOMs from the same evidence graph."""
    return run_discovery(db, user, body)


@router.get("/summary")
def estate_summary(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Latest estate discovery: asset/evidence counts, coverage and unknown totals."""
    run = _latest_run(db)
    graph = _graph_from_run(run)
    return {
        "schema": SCHEMA,
        "model": "cryptoscan.estate-summary/1",
        "run_id": run.id,
        "captured_at": str(getattr(run, "created_at", "") or ""),
        "summary": graph.summary(),
        "coverage": graph.coverage(),
        "unknown": graph.unknown_inventory(),
    }


@router.get("/graph")
def estate_graph_view(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """The canonical graph: nodes, established edges and unresolved edges."""
    run = _latest_run(db)
    graph = _graph_from_run(run)
    return {
        "schema": SCHEMA,
        "model": "cryptoscan.estate-graph-view/1",
        "run_id": run.id,
        "projection_id": graph.fingerprint(),
        "nodes": [
            {
                "asset_id": asset["asset_id"],
                "type": asset["type"],
                "name": asset["name"],
                "environment": asset.get("environment"),
                "owner": asset.get("owner"),
                "evidence_ids": asset.get("evidence_refs") or [],
            }
            for asset in graph.assets()
        ],
        "edges": [
            {
                "from": edge["subject"],
                "to": edge["object"],
                "predicate": edge["predicate"],
                "basis": edge["basis"],
                "confidence": edge.get("confidence"),
                "evidence_ids": edge["evidence_ids"],
            }
            for edge in graph.relationships()
        ],
        "unresolved_edges": graph.unresolved_relationships(),
        "note": "an unresolved edge is UNKNOWN, not drawn as a relationship",
    }


@router.get("/coverage")
def estate_coverage(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """The coverage matrix — attempted versus expected, per target class."""
    run = _latest_run(db)
    return {"run_id": run.id, **_graph_from_run(run).coverage()}


@router.get("/discovery/surfaces")
def estate_discovery_surfaces(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """What this build can read, per crypto surface — and what the last run read.

    Three axes that are never collapsed: ``kind`` (how the surface is read),
    ``maturity`` (the ceiling of what the collector can establish, with the gaps
    it declares) and ``configuration`` / ``observed`` (whether *this* deployment
    could ask, and what came back). A surface with no detector resolves to
    ``NOT_IMPLEMENTED`` on its own, so the matrix cannot claim more than the code.
    """
    runs = ScanRunRepository(db).list_runs(limit=1, target_kind=RUN_KIND, owner=current_tenant())
    collectors = None
    run_id = None
    if runs:
        run_id = runs[0].id
        collectors = ((runs[0].result or {}).get("estate_discovery") or {}).get("collectors")
    return {"run_id": run_id, **estate_surfaces.registry(collectors=collectors)}


@router.get("/discovery/surfaces/{surface_id}")
def estate_discovery_surface(
    surface_id: str,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """One surface, same resolution rules, with its own refusal for an unknown id."""
    runs = ScanRunRepository(db).list_runs(limit=1, target_kind=RUN_KIND, owner=current_tenant())
    collectors = None
    if runs:
        collectors = ((runs[0].result or {}).get("estate_discovery") or {}).get("collectors")
    try:
        return estate_surfaces.surface(surface_id, collectors=collectors)
    except estate_surfaces.UnknownSurface:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "unknown_surface",
                "reason": (
                    "no such discovery surface. Known surfaces: "
                    + ", ".join(sorted(estate_surfaces.SURFACE_INDEX))
                ),
            },
        ) from None


@router.get("/pqc")
def estate_pqc(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Post-quantum exposure per layer, deliberately without a single score."""
    run = _latest_run(db)
    return {"run_id": run.id, **_graph_from_run(run).pqc_readiness()}


@router.get("/unknown")
def estate_unknown_workflow(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """The unknown inventory as a workflow: one state per asset, plus open work.

    ``IMPORTED``, ``VENDOR_DECLARED`` and ``INFERRED`` appear here as *open work*
    with a next action — never as answers about how the bank uses crypto.
    """
    run = _latest_run(db)
    return {"run_id": run.id, **_graph_from_run(run).unknown_workflow()}


@router.get("/boms")
def estate_boms(
    bom: str | None = Query(default=None, description="SBOM | CBOM | HBOM | NBOM | VBOM | TECHBOM"),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """All six BOMs (or one) projected from the stored evidence graph."""
    kind = (bom or "").strip().upper()
    if kind and kind not in BOM_KINDS:
        raise HTTPException(
            status_code=422,
            detail={"error": "unknown_bom", "reason": f"expected one of {', '.join(BOM_KINDS)}"},
        )
    run = _latest_run(db)
    graph = _graph_from_run(run)
    if kind:
        return {"run_id": run.id, "projection_id": graph.fingerprint(), **graph.project(kind)}
    projections = graph.project_all()
    return {
        "run_id": run.id,
        "projection_id": projections["projection_id"],
        "boms": projections["boms"],
        "counts": projections["counts"],
        "consistency": projections["consistency"],
    }


@router.get("/boms/{kind}/export")
def export_bom(
    kind: str,
    fmt: str = Query(default="cyclonedx", pattern="^(cyclonedx|json)$"),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Download a BOM projected from the *current* twin — no scan, no stored document.

    The file carries the projection id it was computed from, so two downloads can be shown
    to describe the same evidence state. ``fmt=cyclonedx`` renders CycloneDX 1.6;
    ``fmt=json`` returns the native projection with its boundary and unknowns intact.
    """
    wanted = str(kind or "").strip().upper()
    if wanted not in BOM_KINDS:
        raise HTTPException(
            status_code=422,
            detail={
                "error": "unknown_bom",
                "reason": f"expected one of {', '.join(BOM_KINDS)}",
                "download_any": "/api/v1/estate/evidence/boms/export",
            },
        )
    run = _latest_run(db)
    graph = _graph_from_run(run)
    projection = graph.project(wanted)
    document = bom_export.to_document(projection, fmt)
    name = bom_export.filename(projection, fmt)
    return JSONResponse(
        content=document,
        headers={
            "Content-Disposition": f'attachment; filename="{name}"',
            "X-Cryptoscan-Projection-Id": str(projection.get("projection_id") or ""),
            "X-Cryptoscan-Run-Id": str(run.id),
            "X-Cryptoscan-Not-Authoritative": "the digital twin is the source of truth",
        },
    )


@router.get("/boms/export")
def export_all_boms(
    fmt: str = Query(default="json", pattern="^(cyclonedx|json)$"),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Every projection from the same twin, as one download, sharing one projection id."""
    run = _latest_run(db)
    graph = _graph_from_run(run)
    projections = graph.project_all()
    documents = {
        kind: bom_export.to_document(projections["boms"][kind], fmt) for kind in projections["boms"]
    }
    return JSONResponse(
        content={
            "schema": bom_export.SCHEMA,
            "format": fmt,
            "estate": graph.estate,
            "projection_id": projections["projection_id"],
            "run_id": run.id,
            "projections": documents,
            "counts": projections["counts"],
            "consistency": projections["consistency"],
            "not_authoritative": (
                "these are projections of the current twin; downloading them again after a "
                "change produces a different document, which is a real change and not an error"
            ),
            "limits": bom_export.LIMITS,
        },
        headers={
            "Content-Disposition": (
                f'attachment; filename="cryptoscan-boms-{str(projections["projection_id"])[:12]}.json"'
            ),
            "X-Cryptoscan-Projection-Id": str(projections["projection_id"]),
            "X-Cryptoscan-Run-Id": str(run.id),
        },
    )


# --------------------------------------------------------------------------- #
# Digital Twin (spec 94)
# --------------------------------------------------------------------------- #


class TwinImpactRequest(BaseModel):
    """A blast-radius selector: an algorithm, protocol, key size, version or asset."""

    algorithm: str | None = Field(default=None, max_length=120)
    protocol: str | None = Field(default=None, max_length=120)
    mode: str | None = Field(default=None, max_length=120)
    curve: str | None = Field(default=None, max_length=120)
    key_size: int | str | None = Field(default=None, max_length=20)
    version: str | None = Field(default=None, max_length=80)
    asset: str | None = Field(default=None, max_length=200)
    depth: int = Field(default=3, ge=1, le=6)


class TwinImpactAsOfRequest(TwinImpactRequest):
    """A blast radius asked of a stored evidence state, and of now.

    ``snapshot`` is a snapshot id, projection id or row id — the version whose
    radius was signed off, or the one an auditor is asking about.
    """

    snapshot: str = Field(max_length=120, description="snapshot id, projection id or row id")


class TwinSimulationRequest(BaseModel):
    """A scenario applied to a *copy* of the twin — never to the live estate."""

    kind: str = Field(
        description=(
            "a scenario (REPLACE_ALGORITHM | RETIRE_ALGORITHM | DISABLE_PROTOCOL | UPGRADE_COMPONENT | "
            "REMOVE_COMPONENT | CHANGE_KEY_SIZE | MIGRATE_QUANTUM_VULNERABLE | CUSTOM), a cascade "
            "(CASCADE_ASSET_UNAVAILABLE | CASCADE_CRYPTO_COMPROMISE | CASCADE_ALGORITHM_BREAK | "
            "CASCADE_TRUST_COMPROMISE) or COMPOSITE, an ordered list of up to five of those scenarios"
        )
    )
    steps: list[dict[str, Any]] | None = Field(
        default=None,
        description=(
            "the COMPOSITE sequence, as data: a list of primitive scenarios applied to one copy in "
            "the order given. Cascades and composites do not nest, and more than five steps is a "
            "migration plan rather than a simulation"
        ),
    )
    expression: dict[str, Any] | None = Field(
        default=None,
        description=(
            "the CUSTOM scenario, as data: {'when': <condition tree over one evidence record's "
            "facts>, 'then': {'set': {...}, 'unset': [...]}}. Never code; provenance fields are "
            "refused, and the expression is echoed in the result so a run can be reproduced exactly"
        ),
    )
    from_: str | None = Field(default=None, alias="from", max_length=160)
    to: str | None = Field(default=None, max_length=160)
    key_size: int | None = Field(default=None, ge=1, le=100000)
    targets: list[str] | None = Field(default=None, max_length=200)
    depth: int = Field(default=3, ge=1, le=8, description="cascade hops to walk; ignored by a scenario")
    label: str | None = Field(default=None, max_length=160)
    persist: bool = Field(
        default=False,
        description=(
            "store the result, quarantined: a stored simulation is never counted as estate state, and it "
            "records which evidence state it was computed against"
        ),
    )

    model_config = {"populate_by_name": True}


class TwinSimulationAsOfRequest(TwinSimulationRequest):
    """Re-run one scenario against a stored evidence state and against now."""

    snapshot: str = Field(max_length=120, description="snapshot id, projection id or row id")


@router.get("/twin")
def estate_twin_overview(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """The Digital Twin: placement, summary and completeness for one snapshot."""
    run = _latest_run(db)
    graph = _graph_from_run(run)
    return {"run_id": run.id, "captured_at": str(getattr(run, "created_at", "") or ""),
            **estate_twin.overview(graph)}


@router.get("/twin/chain")
def estate_twin_chain_read(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """The twin's chain, link by link: what each stage holds *for this estate*.

    Estate → Assets → Relationships → Crypto graph → Evidence graph → History →
    Impact analysis → Simulation. The stage order is the dependency order, and
    each row carries the endpoint that serves its full view.

    History and stored simulations live in the database rather than in the graph,
    so they are read here and their failures are reported as ``NOT_EVALUATED``
    with the reason — a store we could not read is never drawn as empty.
    """
    run = _latest_run(db)
    graph = _graph_from_run(run)
    history: dict | None = None
    history_error: str | None = None
    try:
        history = estate_observations.summary(db, tenant_id=current_tenant())
    except Exception as exc:  # a failed history read is a fact about the read
        history_error = f"observation store unreadable: {exc}"[:240]
    simulations: list | None = None
    simulations_error: str | None = None
    try:
        simulations = estate_simulation_store.list_simulations(
            db, tenant_id=current_tenant(), limit=100
        )
    except Exception as exc:
        simulations_error = f"simulation store unreadable: {exc}"[:240]
    return {
        "run_id": run.id,
        **estate_twin_chain.chain(
            graph,
            history=history,
            history_error=history_error,
            simulations=simulations,
            simulations_error=simulations_error,
            simulation_limit=100,
        ),
    }


class PathHopOut(BaseModel):
    """One hop the walk took, with the evidence that established it."""

    index: int
    subject: str
    predicate: str
    object: str
    basis: str | None = None
    evidence_ids: list[str] = Field(default_factory=list)
    confidence: str | None = None
    usage_state: str | None = None
    from_type: str | None = None
    to_type: str | None = None


class PathStopOut(BaseModel):
    """The hop the walk could not take, and why. Never a silently shorter path."""

    at: str | None = None
    expected: str | None = None
    predicate: str | None = None
    to_type: str | None = None
    reason: str | None = None
    refused_basis: str | None = None
    refused_evidence_ids: list[str] = Field(default_factory=list)
    available_predicates: list[str] = Field(default_factory=list)
    branch_count: int | None = None


class TwinPathOut(BaseModel):
    """An evidence-backed path, or a precise statement of where it stops."""

    model_config = {"populate_by_name": True}

    schema_: str = Field(alias="schema")
    run_id: str
    start: str
    status: str = Field(
        description="COMPLETE | NO_EDGE | NO_ASSET | REFUSED_EDGE | PATTERN_EXHAUSTED"
    )
    complete: bool
    hops: list[PathHopOut] = Field(default_factory=list)
    stop: PathStopOut | None = None
    rendered: str
    weakest_confidence: str | None = None
    hop_count: int
    requires_runtime_observation: bool = Field(
        description=(
            "true when any `uses*` hop rests on configuration rather than a runtime "
            "observation — a complete path is not automatically an executed one"
        )
    )
    unobserved_hop_indexes: list[int] = Field(
        default_factory=list,
        description="which hops are configuration claims rather than observations",
    )
    pattern: list[str] = Field(default_factory=list, description="the hop pattern actually walked")


@router.get("/twin/path", response_model=TwinPathOut)
def estate_twin_path(
    asset: str = Query(..., min_length=1, max_length=200, description="asset id or exact asset name"),
    pattern: str = Query(
        default="crypto-path",
        max_length=400,
        description=(
            "a named pattern (crypto-path | crypto-usage) or a hop list such as "
            "runs_on:CONTAINER,runs_on:CLUSTER,uses_crypto_library:LIBRARY"
        ),
    ),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Walk one evidence-backed path through the twin, and stop where the evidence stops.

    This is the chain the twin exists for — application → container → cluster →
    library → algorithm → load balancer → HSM — asked of *this* estate rather than
    asserted in a diagram. Every hop carries the evidence ids that established it;
    the first hop the evidence cannot carry is returned as ``stop`` with the
    graph's own reason, so a six-link answer to a seven-link question says so.
    """
    try:
        hops = estate_chain.parse_pattern(pattern)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": "unwalkable_pattern", "reason": str(exc)[:400]},
        ) from exc
    run = _latest_run(db)
    graph = _graph_from_run(run)
    asset_id, candidates = estate_chain.resolve_asset(graph, asset)
    if asset_id is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "asset_not_resolved",
                "reason": (
                    "no asset with that id or exact name in this snapshot; names are not "
                    "unique, so an ambiguous name is listed rather than guessed"
                ),
                "candidates": candidates[:20],
            },
        )
    doc = estate_chain.trace(graph, asset_id, hops)
    unobserved = estate_chain.unobserved_use_hops(doc)
    return {
        **doc,
        "run_id": run.id,
        "requires_runtime_observation": bool(unobserved),
        "unobserved_hop_indexes": unobserved,
        "pattern": [str(hop.describe()) for hop in hops],
    }


@router.get("/twin/placement")
def estate_twin_placement(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """§4 — where everything belongs, at every level the evidence supports.

    The upper levels (region, data centre, cloud account) appear only when a collector
    asserted them. What nothing asserts is listed under ``unassigned`` with the reason,
    and levels with no data at all are named in ``levels_unobserved`` rather than drawn
    as empty boxes — an empty box gets filled in by the reader's imagination.
    """
    run = _latest_run(db)
    return estate_twin.placement_model(_graph_from_run(run))


@router.get("/twin/completeness")
def estate_twin_completeness(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """How completely the twin describes the estate — explicitly not a posture score."""
    run = _latest_run(db)
    graph = _graph_from_run(run)
    return {"run_id": run.id, **estate_twin.completeness(graph)}


@router.get("/twin/snapshot")
def estate_twin_snapshot(
    include_payload: bool = Query(default=False, description="include the full evidence payload"),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """The current twin snapshot (content-addressed by the projection id)."""
    run = _latest_run(db)
    graph = _graph_from_run(run)
    snap = estate_twin.snapshot(graph)
    if not include_payload:
        snap = {key: value for key, value in snap.items() if key != "payload"}
    return {"run_id": run.id, **snap}


@router.get("/twin/snapshots")
def estate_twin_snapshots(
    limit: int = Query(default=10, ge=1, le=50),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Twin snapshots, newest first — the history a drift comparison runs over.

    Persisted snapshots win, because a snapshot is content-addressed and survives
    the scan runs it came from. When nothing has been captured yet the stored runs
    are listed instead, with ``persisted: false`` — the two are not the same object
    and the response says which one you are looking at.
    """
    rows = estate_twin_store.list_snapshots(db, tenant_id=current_tenant(), limit=limit)
    if rows:
        return {
            "model": "cryptoscan.estate-twin-snapshots/1",
            "persisted": True,
            "snapshots": [estate_twin_store.public(row) for row in rows],
            "count": len(rows),
            "note": (
                "a snapshot is identified by its projection id, so identical evidence appears once with "
                "an observation count. Compare any two with GET /twin/compare"
            ),
        }

    runs = ScanRunRepository(db).list_runs(limit=limit, target_kind=RUN_KIND, owner=current_tenant())
    entries: list[dict[str, Any]] = []
    for run in runs:
        graph = _graph_from_run(run)
        entries.append(
            {
                "run_id": run.id,
                "created_at": str(getattr(run, "created_at", "") or ""),
                "snapshot_id": f"twin:{graph.fingerprint()}",
                "projection_id": graph.fingerprint(),
                "estate": graph.estate,
                "counts": {
                    "assets": len(graph.assets()),
                    "evidence": len(graph.evidence()),
                    "relationships": len(graph.relationships()),
                    "unresolved_relationships": len(graph.unresolved_relationships()),
                },
                "completeness_percent": estate_twin.completeness(graph)["overall_percent"],
            }
        )
    return {
        "model": "cryptoscan.estate-twin-snapshots/1",
        "persisted": False,
        "snapshots": entries,
        "count": len(entries),
        "note": (
            "these are derived from stored estate-discovery runs, not captured snapshots. POST "
            "/twin/snapshots to persist one, which is what makes it comparable years later"
        ),
    }


@router.get("/twin/search")
def estate_twin_search(
    q: str = Query(min_length=1, max_length=200, description="algorithm, key size, protocol, name, type or owner"),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Search the twin — by algorithm, key size, protocol, name, type or owner."""
    run = _latest_run(db)
    graph = _graph_from_run(run)
    return {"run_id": run.id, **estate_twin.search(graph, q)}


@router.get("/twin/assets/{ref}")
def estate_twin_asset(
    ref: str,
    depth: int = Query(default=3, ge=1, le=6),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Asset investigation: crypto, dependencies, neighbourhood, evidence strength."""
    run = _latest_run(db)
    graph = _graph_from_run(run)
    view = estate_twin.investigate(graph, ref, depth=depth)
    if view is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "unknown_asset",
                "reason": (
                    f"no asset matches {ref!r}. This is not 'the asset has no crypto' — the twin has "
                    "no evidence describing it at all"
                ),
            },
        )
    return {"run_id": run.id, **view}


@router.get("/twin/why")
def estate_twin_why(
    subject: str | None = Query(default=None, max_length=200),
    predicate: str | None = Query(default=None, max_length=60),
    object: str | None = Query(default=None, max_length=200),
    evidence_id: str | None = Query(default=None, max_length=120),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Why is this relationship present? Collector, source, timestamp and hash — or a refusal."""
    if not any((subject, predicate, object, evidence_id)):
        raise HTTPException(
            status_code=422,
            detail={"error": "empty_query", "reason": "ask about a subject, predicate, object or evidence id"},
        )
    run = _latest_run(db)
    graph = _graph_from_run(run)
    return {"run_id": run.id, **estate_twin.why(
        graph, subject=subject, predicate=predicate, obj=object, evidence_id=evidence_id
    )}


@router.post("/twin/impact")
def estate_twin_impact(
    body: TwinImpactRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Blast radius for an algorithm, protocol, key size or asset, with its blind spots."""
    run = _latest_run(db)
    graph = _graph_from_run(run)
    selector = {key: value for key, value in body.model_dump().items() if key != "depth" and value not in (None, "")}
    return {"run_id": run.id, **estate_twin.impact(graph, selector, depth=body.depth)}


@router.post("/twin/simulate")
def estate_twin_simulate(
    body: TwinSimulationRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Simulate a cryptographic change on a copy of the twin.

    The live graph is read-only here: the scenario is applied to a snapshot
    payload, the six BOMs are re-projected from the copy, and the response states
    whether the live projection id changed (it must not).
    """
    run = _latest_run(db)
    graph = _graph_from_run(run)
    scenario = {
        "kind": body.kind,
        "from": body.from_,
        "to": body.to,
        "key_size": body.key_size,
        "targets": body.targets or [],
        "label": body.label,
        "expression": body.expression,
        "steps": body.steps,
    }
    if estate_simulation.mode_of(body.kind) == "CASCADE":
        scenario["depth"] = body.depth
    as_of = _resolve_as_of(db, scenario)
    _refuse_unknown_as_of(as_of["missing"])
    result = estate_twin.simulate(graph, scenario, as_of_graphs=as_of["graphs"])
    response: dict[str, Any] = {"run_id": run.id, **result}
    if body.persist:
        if result.get("status") != "SIMULATED":
            response["persisted"] = False
            response["persist_refused_because"] = (
                f"status {result.get('status')!r} is not a simulation result. Storing 'the scenario "
                "matched nothing' as a run would make an empty answer look like a finding"
            )
        else:
            row, created = estate_simulation_store.record_simulation(
                db,
                result,
                tenant_id=current_tenant(),
                created_by=user,
                label=body.label,
            )
            response["persisted"] = True
            response["simulation_record"] = estate_simulation_store.public_simulation(
                row, current_projection_id=graph.fingerprint()
            )
            response["persist_note"] = (
                "stored as a new quarantined run"
                if created
                else "this exact scenario against this exact evidence was already stored; the observation "
                "counter advanced instead of creating a second result"
            )
    return response


# -- twin history, compare, crypto graph, graph export ----------------------- #


class TwinCaptureRequest(BaseModel):
    """Capture the current evidence as a twin snapshot."""

    note: str | None = Field(default=None, max_length=400)


@router.post("/twin/snapshots", status_code=201)
def estate_twin_capture(
    body: TwinCaptureRequest | None = None,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Persist the current twin as a content-addressed snapshot.

    Capturing the same evidence twice returns the same snapshot with a higher
    ``observations`` count — ``created`` says which happened, because "we re-observed
    the same estate" and "the estate moved" are different operational facts.
    """
    run = _latest_run(db)
    graph = _graph_from_run(run)
    row, created = estate_twin_store.record_snapshot(
        db,
        graph,
        tenant_id=current_tenant(),
        captured_by=user,
        source_run_id=str(getattr(run, "id", "") or "") or None,
        note=(body.note if body else None),
    )
    return {
        "created": created,
        "snapshot": estate_twin_store.public(row),
        "note": (
            "this evidence was already captured; the observation counter advanced and nothing was "
            "duplicated"
            if not created
            else "new snapshot: this evidence state had not been seen before"
        ),
    }


@router.get("/twin/compare")
def estate_twin_compare(
    before: str | None = Query(default=None, description="snapshot id, projection id or row id"),
    after: str | None = Query(default=None),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Diff two twins: assets, relationships, crypto usage state, coverage, evidence.

    With no arguments this compares the two most recent **distinct** snapshots.
    A coverage loss outranks a crypto change in the verdict: once a plane stopped
    collecting, everything below it is unreliable.
    """
    tenant = current_tenant()
    if before or after:
        before_row = estate_twin_store.get_snapshot(db, before or "", tenant_id=tenant) if before else None
        after_row = estate_twin_store.get_snapshot(db, after or "", tenant_id=tenant) if after else None
        if (before and before_row is None) or (after and after_row is None):
            raise HTTPException(
                status_code=404,
                detail={
                    "error": "unknown_snapshot",
                    "reason": (
                        "one of the requested snapshots does not exist for this tenant. Capture history "
                        "with POST /twin/snapshots first — an absent snapshot is not 'no change'"
                    ),
                },
            )
    else:
        recent = estate_twin_store.list_snapshots(db, tenant_id=tenant, limit=2)
        before_row = recent[1] if len(recent) > 1 else None
        after_row = recent[0] if recent else None

    if before_row is None or after_row is None:
        return {
            "model": "cryptoscan.estate-twin-compare/1",
            "verdict": "NOT_COMPARABLE",
            "reason": (
                "fewer than two persisted snapshots exist for this tenant, so there is no baseline. "
                "This is not 'no drift'"
            ),
            "snapshots": len([row for row in (before_row, after_row) if row is not None]),
        }

    result = estate_twin.compare(
        estate_twin_store.graph_from_row(before_row),
        estate_twin_store.graph_from_row(after_row),
    )
    return {
        "before_snapshot": estate_twin_store.public(before_row),
        "after_snapshot": estate_twin_store.public(after_row),
        **result,
    }


@router.get("/twin/crypto-graph")
def estate_twin_crypto_graph(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Capability, configuration, runtime and wire observations on separate planes."""
    run = _latest_run(db)
    return {"run_id": run.id, **estate_twin.crypto_graph(_graph_from_run(run))}


@router.get("/twin/graph")
def estate_twin_graph_export(
    seed: str | None = Query(None, max_length=300,
                             description="node id to expand from; omit for the "
                                         "best-connected overview"),
    depth: int = Query(1, ge=0, le=3),
    limit: int = Query(200, ge=1, le=500),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Typed nodes and edges for a graph-database projection (spec 94 §20).

    The export is a projection of the canonical evidence records: if a graph store
    and this export disagree, the evidence wins and the store is rebuilt.

    BOUNDED by default (the bank rule: never load the estate whole into a
    browser): the overview keeps the best-connected nodes; a seed walks
    outward to ``depth``, capped at ``limit``. ``omitted_nodes`` /
    ``omitted_edges`` count what was left out and ``frontier`` names the
    next nodes to expand into — truncation is disclosed, never hidden.
    """
    run = _latest_run(db)
    export = estate_twin.graph_export(_graph_from_run(run))
    nodes = export.get("nodes") or []
    relationships = export.get("relationships") or []
    adjacency: dict[str, set[str]] = {}
    for edge in relationships:
        adjacency.setdefault(edge["from"], set()).add(edge["to"])
        adjacency.setdefault(edge["to"], set()).add(edge["from"])
    if seed is not None:
        ids = {n["id"] for n in nodes}
        if seed not in ids:
            matches = [n["id"] for n in nodes
                       if str((n.get("properties") or {}).get("name")) == seed]
            if len(matches) == 1:
                seed = matches[0]
            else:
                raise HTTPException(status_code=404,
                                    detail=f"node not found in twin graph: {seed}")
        kept: set[str] = set()
        frontier = {seed}
        for _ in range(depth + 1):
            current, frontier = frontier, set()
            for node in current:
                if node in kept:
                    continue
                if len(kept) < limit:
                    kept.add(node)
                    frontier |= adjacency.get(node, set())
                else:
                    frontier.add(node)
            frontier -= kept
            if not frontier:
                break
    else:
        ranked = sorted(nodes, key=lambda n: (-len(adjacency.get(n["id"], ())), n["id"]))
        kept = {n["id"] for n in ranked[:limit]}
        frontier = {n["id"] for n in ranked[limit:limit + 50]}
    bounded_nodes = [n for n in nodes if n["id"] in kept]
    bounded_rels = [e for e in relationships if e["from"] in kept and e["to"] in kept]
    return {
        "run_id": run.id,
        **{k: v for k, v in export.items() if k not in {"nodes", "relationships"}},
        "nodes": bounded_nodes,
        "relationships": bounded_rels,
        "omitted_nodes": len(nodes) - len(bounded_nodes),
        "omitted_edges": len(relationships) - len(bounded_rels),
        "frontier": sorted(frontier),
        "bounded": True,
    }


# -- the evidence object tier (spec 94 §7) ---------------------------------- #
# PostgreSQL holds the evidence record and its hash; the object tier holds the artefact.
# The two are read together and never confused: a record with no archived object is a
# tier gap, and the routes say so rather than returning an empty artifact list.


class EvidenceArtifactStatusOut(BaseModel):
    schema_: str = Field(alias="schema")
    configured: bool
    sink: str | None = None
    detail: dict[str, Any] | None = None
    reason: str | None = None
    note: str

    model_config = {"populate_by_name": True}


class EvidenceArtifactStoreOut(BaseModel):
    schema_: str = Field(alias="schema")
    sink: str
    bytes: int
    address: str
    verified: bool
    stored: bool
    already_stored: bool
    location: str
    digest: str
    note: str | None = None
    etag: str | None = None
    object_version: str | None = None
    evidence_id: str
    run_id: str

    model_config = {"populate_by_name": True}


class EvidenceArtifactOut(BaseModel):
    schema_: str = Field(alias="schema")
    sink: str
    address: str
    location: str
    verified: bool
    bytes: int
    record: dict[str, Any]

    model_config = {"populate_by_name": True}


@router.get("/twin/artifacts", response_model=EvidenceArtifactStatusOut)
def estate_twin_artifact_status(
    user: str = Depends(get_current_user),
):
    """Which object tier holds this estate's artefacts — and what its absence means."""
    return estate_evidence_objects.tier_status()


@router.post("/twin/artifacts", response_model=EvidenceArtifactStoreOut)
def estate_twin_artifact_store(
    evidence_id: str = Query(description="the evidence record to archive, by id"),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Archive one evidence record by content address. Idempotent; never destructive.

    The record comes from the twin, not from the request body: an archive that stores
    whatever the caller sent is an upload endpoint wearing an evidence endpoint's name.
    """
    run = _latest_run(db)
    graph = _graph_from_run(run)
    record = next(
        (item for item in graph.evidence() if str(item.get("evidence_id")) == evidence_id),
        None,
    )
    if record is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "no_such_evidence",
                "reason": (
                    f"the twin holds no evidence record {evidence_id!r}. That is not 'it has no "
                    "artefact': the record itself is not in this projection"
                ),
            },
        )
    try:
        config = estate_evidence_objects.scoped_config(
            estate_evidence_objects.tier_config(), current_tenant())
        result = estate_evidence_objects.store(record, config=config)
    except estate_evidence_objects.EvidenceObjectError as exc:
        raise HTTPException(
            status_code=409 if exc.code == "not_configured" else 502,
            detail={"error": exc.code, "reason": exc.reason, **exc.detail},
        ) from exc
    return {**result, "evidence_id": evidence_id, "run_id": run.id}


@router.get("/twin/artifacts/{digest}", response_model=EvidenceArtifactOut)
def estate_twin_artifact_read(
    digest: str,
    run_id: str | None = Query(default=None, description="stored discovery run that cites this historical object"),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Read only evidence cited by this tenant's current or named stored twin."""
    address = digest.removeprefix("sha256:").lower()
    if len(address) != 64 or any(char not in "0123456789abcdef" for char in address):
        raise HTTPException(422, detail={"error": "invalid_digest", "reason": "expected a sha256 address"})
    if run_id is None:
        run = _latest_run(db)
    else:
        run = ScanRunRepository(db).get_run(run_id, owner=current_tenant())
        if run is None or run.target_kind != RUN_KIND:
            raise HTTPException(404, detail={"error": "no_such_estate_run_for_tenant"})
    graph = _graph_from_run(run)
    if not any(estate_evidence_objects.content_address(record) == address
               for record in graph.evidence()):
        raise HTTPException(404, detail={"error": "no_such_evidence_for_tenant",
                                         "reason": "the selected tenant twin does not cite this object"})
    try:
        config = estate_evidence_objects.scoped_config(
            estate_evidence_objects.tier_config(), current_tenant())
        return estate_evidence_objects.fetch(address, config=config)
    except estate_evidence_objects.EvidenceObjectError as exc:
        status = {
            "not_configured": 409,
            "not_stored": 404,
            "invalid_digest": 422,
            "integrity_mismatch": 502,
        }.get(exc.code, 502)
        raise HTTPException(
            status_code=status, detail={"error": exc.code, "reason": exc.reason, **exc.detail}
        ) from exc


class ProtocolFloorOut(BaseModel):
    schema_: str = Field(alias="schema")
    status: str
    floor: str | None = None
    floor_rank: int | None = None
    projection_id: str | None = None
    counts: dict[str, Any] | None = None
    below_floor: list[dict[str, Any]] | None = None
    at_floor: list[dict[str, Any]] | None = None
    above_floor: list[dict[str, Any]] | None = None
    unrecognised: list[dict[str, Any]] | None = None
    conflicts: list[dict[str, Any]] | None = None
    without_negotiated_evidence: list[str] | None = None
    declared: dict[str, Any] | None = None
    client_offers: dict[str, Any] | None = None
    unresolved_targets: list[str] | None = None
    live_state_modified: bool | None = None
    note: str | None = None
    blind_spots: list[str] | None = None
    limits: list[str] | None = None
    choices: list[str] | None = None
    detail: str | None = None

    model_config = {"populate_by_name": True}


@router.get("/twin/protocol-floor", response_model=ProtocolFloorOut)
def estate_twin_protocol_floor(
    floor: str = Query(description="the weakest protocol that would be accepted, e.g. TLSv1.2"),
    target: list[str] | None = Query(default=None, description="limit the check to these assets"),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """If the accepted protocol floor were this, what is already below it?

    A GET because it asks a question of the estate and writes nothing: a POST here would
    put a read in the authenticated-write inventory and imply it changes something.
    """
    run = _latest_run(db)
    graph = _graph_from_run(run)
    result = estate_twin.protocol_floor(graph, {"floor": floor, "targets": list(target or [])})
    if result.get("status") == "INVALID_SCENARIO":
        raise HTTPException(
            status_code=422,
            detail={"error": "invalid_floor", "reason": result.get("detail"), **result},
        )
    return {"run_id": run.id, **result}


class GroundTruthDeclaration(BaseModel):
    """What the bank says should be there. The denominator cannot be computed, only declared."""

    declared_by: str = Field(min_length=1, max_length=200, description="who is accountable for this count")
    declared_at: str | None = None
    basis: str = "BANK_INVENTORY_DECLARATION"
    asset_population: dict[str, Any] = Field(default_factory=dict)
    claims: list[dict[str, Any]] = Field(default_factory=list, max_length=5000)


class GroundTruthOut(BaseModel):
    """The measurement. The nested population/claims documents carry their own ``meaning``."""

    schema_: str = Field(alias="schema")
    status: str
    run_id: str | None = None
    estate: str | None = None
    projection_id: str | None = None
    graph_schema: str | None = None
    declared_by: str | None = None
    declared_at: str | None = None
    basis: str | None = None
    population: dict[str, Any] | None = None
    claims: dict[str, Any] | None = None
    counts: dict[str, Any] | None = None
    live_state_modified: bool | None = None
    limits: list[str] | None = None
    detail: str | None = None

    model_config = {"populate_by_name": True}


@router.post("/twin/ground-truth", response_model=GroundTruthOut)
def estate_twin_ground_truth(
    body: GroundTruthDeclaration,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Measure the estate against a bank's own declaration (§4 coverage, §11 accuracy).

    A POST because it carries a declaration and is not cacheable by URL, but it writes
    nothing: the declaration is measured and returned, never stored, and
    ``live_state_modified`` is false. Not storing it is deliberate — a stored declaration
    that later drifts would look like the platform's own baseline, and it is the bank's
    claim about its estate, not ours.
    """
    run = _latest_run(db)
    graph = _graph_from_run(run)
    result = estate_ground_truth.measure(graph, body.model_dump())
    if result.get("status") == "INVALID_DECLARATION":
        raise HTTPException(status_code=422, detail={"error": "invalid_declaration", **result})
    return {"run_id": run.id, **result}


# -- the simulation workspace ---------------------------------------------- #
# A scenario is a question about a copy. These three routes are the only place the
# console asks one: the catalog says what can be asked and with which values, the plan
# says whether a selector matches anything before the work, and the run applies the
# scenario to a deep copy of the twin and projects the six BOMs from the copy.


class SimulationPerformanceInput(BaseModel):
    """Measured context linked only by an exact stored Twin identity."""

    tenant_id: str = Field(..., min_length=1, max_length=120)
    asset_ref: str = Field(..., min_length=1, max_length=120)
    metric_name: str = Field(..., min_length=3, max_length=120)
    source_id: str = Field(..., min_length=1, max_length=120)
    change_event_id: str = Field(..., min_length=1, max_length=80)
    before_start: datetime
    before_end: datetime
    after_start: datetime
    after_end: datetime
    baseline_benchmark_run_id: str | None = None
    candidate_benchmark_run_id: str | None = None

    model_config = {"extra": "forbid"}


class SimulationRunRequest(BaseModel):
    """One scenario for the workspace — same shape the twin endpoint accepts.

    Two families share this shape because they share the two questions the workspace asks
    (does it match, and what does it reach): a *scenario* edits an evidence fact on a copy,
    a *cascade* walks the topology from a failure and edits nothing. ``depth`` is the only
    field the scenario family ignores.
    """

    kind: str = Field(
        description=(
            "REPLACE_ALGORITHM | RETIRE_ALGORITHM | DISABLE_PROTOCOL | UPGRADE_COMPONENT | "
            "REMOVE_COMPONENT | CHANGE_KEY_SIZE | MIGRATE_QUANTUM_VULNERABLE | CUSTOM | COMPOSITE | "
            "CASCADE_ASSET_UNAVAILABLE | CASCADE_CRYPTO_COMPROMISE | CASCADE_ALGORITHM_BREAK | "
            "CASCADE_TRUST_COMPROMISE"
        )
    )
    expression: dict[str, Any] | None = Field(
        default=None,
        description=(
            "the CUSTOM scenario, as data: {'when': <condition tree>, 'then': {'set': {...}, "
            "'unset': [...]}}. Validated and refused rather than executed"
        ),
    )
    steps: list[dict[str, Any]] | None = Field(
        default=None,
        description=(
            "the COMPOSITE sequence: at most five primitive scenarios, applied to one copy in the "
            "order given. Cascades and composites do not nest"
        ),
    )
    from_: str | None = Field(default=None, alias="from", max_length=160)
    to: str | None = Field(default=None, max_length=160)
    key_size: int | None = Field(default=None, ge=1, le=100000)
    targets: list[str] | None = Field(default=None, max_length=200)
    depth: int = Field(default=3, ge=1, le=8, description="cascade hops to walk; ignored by a scenario")
    label: str | None = Field(default=None, max_length=160)
    performance_context: SimulationPerformanceInput | None = None
    persist: bool = Field(
        default=True,
        description=(
            "store the result, quarantined. A workspace you return to needs its history; set false "
            "for a question you are only thinking about"
        ),
    )

    model_config = {"populate_by_name": True}


def _performance_twin_link(graph: Any, asset_ref: str,
                           affected: list[dict[str, Any]]) -> dict[str, Any]:
    """Only exact recorded identity keys link telemetry to a simulated node."""
    kind, _, ident = asset_ref.partition(":")
    accepted = {
        "app": ({"SYSTEM", "APPLICATION"}, {"system_id", "asset_id"}),
        "hw": ({"HOST", "HARDWARE", "HSM"}, {"host_id", "asset_id"}),
        "vendor": ({"VENDOR"}, {"vendor_id", "asset_id"}),
        "net": ({"NETWORK_ENDPOINT"}, {"endpoint", "asset_id"}),
        "crypto": ({"CRYPTO_ASSET"}, {"crypto_asset_id", "asset_id"}),
    }.get(kind)
    if accepted is None or not ident:
        return {"state": "NOT_ESTABLISHED", "twin_asset_id": None,
                "reason": "no exact canonical identity mapping for this performance asset"}
    types, keys = accepted
    matches = [node["asset_id"] for node in graph.assets()
               if node.get("type") in types
               and isinstance(node.get("identity"), dict)
               and any(str(node["identity"].get(key) or "") == ident for key in keys)]
    if len(matches) != 1:
        return {"state": "NOT_ESTABLISHED", "twin_asset_id": None,
                "reason": "none or several Twin nodes match a stored exact identity; names do not establish links"}
    selected = matches[0]
    touched = {row.get("asset_id") for row in affected}
    return {"state": "AFFECTED_EXACT_IDENTITY" if selected in touched else "OUTSIDE_SCENARIO",
            "twin_asset_id": selected,
            "reason": ("stored identity matches an affected Twin node" if selected in touched
                       else "asset is recorded in the Twin but this scenario did not change it")}


def _scenario_payload(body: SimulationRunRequest) -> dict[str, Any]:
    """The scenario as the engine reads it.

    ``depth`` is only carried for a cascade: a scenario that walked no hops would
    otherwise hash a number it ignores into its own ``simulation_id``, so re-asking the
    same question would look like a different question.
    """
    payload: dict[str, Any] = {
        "kind": body.kind,
        "from": body.from_,
        "to": body.to,
        "key_size": body.key_size,
        "targets": body.targets or [],
        "label": body.label,
    }
    # Both of these are the scenario itself for their kind: dropping them here would
    # turn "the console wrote a query" into "the engine was handed an empty one".
    if body.expression is not None:
        payload["expression"] = body.expression
    if body.steps is not None:
        payload["steps"] = body.steps
    if estate_simulation.mode_of(body.kind) == "CASCADE":
        payload["depth"] = body.depth
    return payload


def _resolve_as_of(db: Session, scenario: Mapping[str, Any]) -> dict[str, Any]:
    """Rebuild every snapshot a ``COMPOSITE`` step names with ``as_of``.

    The engine matches such a step against the snapshot's evidence, so it needs the
    graph — and this is the only layer that can read the snapshot table. An id that
    matches no stored snapshot for this tenant is collected, not skipped: a run that
    silently fell back to today's evidence would answer a different question than the
    one the operator asked.
    """
    steps = scenario.get("steps") or []
    wanted = sorted({
        str(step.get("as_of")).strip()
        for step in steps
        if isinstance(step, Mapping) and str(step.get("as_of") or "").strip()
    })
    resolved: dict[str, Any] = {}
    missing: list[str] = []
    for identifier in wanted:
        row = estate_twin_store.get_snapshot(db, identifier, tenant_id=current_tenant())
        if row is None:
            missing.append(identifier)
            continue
        resolved[identifier] = estate_twin_store.graph_from_row(row)
    return {"graphs": resolved, "missing": missing}


def _refuse_unknown_as_of(missing: list[str]) -> None:
    if not missing:
        return
    raise HTTPException(
        status_code=404,
        detail={
            "error": "unknown_snapshot",
            "reason": (
                f"no twin snapshot matches {', '.join(repr(item) for item in missing)} for this "
                "tenant. An 'as_of' step is matched against a captured snapshot, so a run that "
                "cannot find one is not 'the estate looked the same then' — capture it with POST "
                "/estate/evidence/twin/snapshots, or drop 'as_of' to use the estate as it stands"
            ),
            "missing": missing,
        },
    )


@router.get("/simulation/catalog")
def simulation_catalog(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """What this estate can be asked, and with which values.

    The vocabulary comes from the twin, not from a constant: an operator who types an
    algorithm the estate spells differently gets ``NO_MATCH`` and no idea why.
    """
    run = _latest_run(db)
    return {"run_id": run.id, **estate_simulation.catalog(_graph_from_run(run))}


@router.post("/simulation/plan")
def simulation_plan(
    body: SimulationRunRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Would this scenario match anything? Answered before the copy is made."""
    run = _latest_run(db)
    scenario = _scenario_payload(body)
    as_of = _resolve_as_of(db, scenario)
    _refuse_unknown_as_of(as_of["missing"])
    result = estate_simulation.plan(_graph_from_run(run), scenario, as_of_graphs=as_of["graphs"])
    if result.get("status") == "INVALID_SCENARIO":
        raise HTTPException(
            status_code=422,
            detail={"error": "invalid_scenario", "reason": result.get("detail"), **result},
        )
    return {"run_id": run.id, **result}


class EstateMigrationRequest(BaseModel):
    """One crypto change, checked against the live estate graph."""

    from_algo: str = Field(min_length=1, max_length=120)
    to_algo: str = Field(min_length=1, max_length=120)
    #: system ids or exact system names; empty = every system that uses ``from_algo``
    systems: list[str] | None = Field(default=None, max_length=100)


#: (tenant, run id) → the twin translated from that run. A stored run never changes, so the
#: translation is reused until a newer observation arrives; bounded so it cannot grow.
_ESTATE_TWIN_CACHE: dict[tuple[str | None, Any], dict[str, Any]] = {}
_ESTATE_TWIN_CACHE_MAX = 8


def _estate_migration_twin(run: Any) -> dict[str, Any]:
    from datetime import timezone

    from agility.estate_migration_twin import twin_from_estate

    key = (current_tenant(), getattr(run, "id", None))
    cached = _ESTATE_TWIN_CACHE.get(key)
    if cached is not None:
        return cached
    graph = _graph_from_run(run)
    payload = (run.result or {}).get("estate_discovery") or {}
    twin = twin_from_estate(graph.assets(), graph.relationships(), graph.evidence(),
                            estate=payload.get("estate"), projection_id=graph.fingerprint(),
                            now=datetime.now(timezone.utc))
    if len(_ESTATE_TWIN_CACHE) >= _ESTATE_TWIN_CACHE_MAX:
        _ESTATE_TWIN_CACHE.pop(next(iter(_ESTATE_TWIN_CACHE)))
    _ESTATE_TWIN_CACHE[key] = twin
    return twin


@router.get("/simulation/migration/context")
def estate_migration_context(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """What the migration form can offer for this estate: its systems and the algorithms in use.

    Read from the newest stored observation (the agents' estate graph), so a bank estate such
    as the Meridian sandbox shows its own business systems, not a generic list.
    """
    from agility.estate_migration_twin import migration_context

    run = _latest_run(db)
    twin = _estate_migration_twin(run)
    return {"run_id": run.id, "projection_id": twin.get("projection_id"), "estate": twin.get("estate"),
            "observed_at": str(getattr(run, "created_at", "") or "") or None,
            **migration_context(twin)}


@router.post("/simulation/migration")
def estate_migration_simulation(
    body: EstateMigrationRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Simulate one algorithm migration against the live estate graph. Mutates nothing.

    Same engine and answer as the Digital Twin's ``algorithm_migration`` scenario
    (parallel or direct, how, what can go wrong, vendors and connected systems), but the
    estate is the agents' evidence graph: systems from the bank-approved mapping, the hosts,
    libraries, endpoints, certificates, HSMs and vendors observed under them, and the
    connections the CMDB declared or the agents saw.
    """
    from agility.migration_simulation import simulate_migration

    run = _latest_run(db)
    twin = _estate_migration_twin(run)
    try:
        migration = simulate_migration(twin, from_algo=body.from_algo, to_algo=body.to_algo,
                                       systems=body.systems or None)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"error": "invalid_migration", "reason": str(exc)}) from exc
    return {"run_id": run.id, "projection_id": twin.get("projection_id"), "estate": twin.get("estate"),
            "source": "ESTATE_GRAPH", "graph_counts": twin.get("graph_counts"),
            "migration": migration, "mutates_nothing": True}


class TwinBomImpactRequest(BaseModel):
    """An algorithm change laid over every BOM of the twin and over the system connections."""

    from_algo: str = Field(min_length=1, max_length=120)
    to_algo: str = Field(min_length=1, max_length=120)
    #: system ids or exact system names; empty = every system that uses ``from_algo``
    systems: list[str] | None = Field(default=None, max_length=100)


#: (tenant, run id) → the six BOM projections and the relationships of that run, beside the twin
_ESTATE_BOM_CACHE: dict[tuple[str | None, Any], dict[str, Any]] = {}


def _estate_twin_boms(run: Any) -> dict[str, Any]:
    """The twin, its six BOM projections and the relationships — one graph build per stored run."""
    key = (current_tenant(), getattr(run, "id", None))
    cached = _ESTATE_BOM_CACHE.get(key)
    if cached is not None:
        return cached
    graph = _graph_from_run(run)
    bundle = {"twin": _estate_migration_twin(run), "boms": graph.project_all(),
              "relationships": graph.relationships(), "assets": graph.assets(), "evidence": graph.evidence()}
    if len(_ESTATE_BOM_CACHE) >= _ESTATE_TWIN_CACHE_MAX:
        _ESTATE_BOM_CACHE.pop(next(iter(_ESTATE_BOM_CACHE)))
    _ESTATE_BOM_CACHE[key] = bundle
    return bundle


def _twin_bom_answer(run: Any, body: TwinBomImpactRequest | None) -> dict[str, Any]:
    from agility.bom_migration_impact import simulate_bom_impact

    bundle = _estate_twin_boms(run)
    try:
        result = simulate_bom_impact(
            bundle["boms"], bundle["twin"], bundle["relationships"],
            from_algo=body.from_algo if body else None, to_algo=body.to_algo if body else None,
            systems=(body.systems or None) if body else None)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"error": "invalid_migration", "reason": str(exc)}) from exc
    from agility.estate_migration_twin import migration_context

    return {"run_id": run.id, "source": "ESTATE_GRAPH",
            "observed_at": str(getattr(run, "created_at", "") or "") or None,
            "context": migration_context(bundle["twin"]), **result}


@router.get("/simulation/twin-boms")
def estate_twin_boms(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Every BOM of the Digital Twin — CBOM, NBOM, SBOM, HBOM, VBOM and the technology BOM —
    with the business system each component belongs to and the connections between systems.

    Read from the newest stored observation; no change is applied, so no component has a status.
    """
    return _twin_bom_answer(_latest_run(db), None)


@router.post("/simulation/twin-boms")
def estate_twin_bom_impact(
    body: TwinBomImpactRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Lay one algorithm change over every BOM and every system connection. Mutates nothing.

    Each component gets AFFECTED / AT_RISK / UNKNOWN / READY / NOT_AFFECTED with its cause and
    action; the migration engine's problems are filed under the BOM they come from; each
    connection says which side changes, what happens to the other side and which components
    both share; the ripple lists systems reached through the dependency chain.
    """
    return _twin_bom_answer(_latest_run(db), body)


class SystemChangeRequest(BaseModel):
    """One business system, optionally one algorithm change laid over its whole stack."""

    #: system id or exact system name
    system: str = Field(min_length=1, max_length=200)
    #: both or neither: without them the answer is the system's stack only
    from_algo: str | None = Field(default=None, max_length=120)
    to_algo: str | None = Field(default=None, max_length=120)
    #: when the target cannot do a role (ML-KEM cannot sign) move that role to its post-quantum companion
    companions: bool = True


def _system_performance(db: Session, twin: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The agents' latest signed host samples, by host name — the baseline the CPU projection adds to."""
    from datetime import timezone

    from api import operations_monitor as ops
    from api.routers import operations

    hosts = {str(h) for s in twin.get("systems") or [] for h in s.get("hosts") or []}
    if not hosts:
        return {}
    try:
        now = datetime.now(timezone.utc)
        agents = operations._agents(db)
        # samples are filed under the agent's name; the twin names the host — the agent's slice joins them
        host_of = {name: ops.host_identity(slice_).get("name")
                   for name, slice_ in operations._slices(operations._latest_run(db)).items()}
        perf = operations._performance(db, agents, {a["name"] for a in agents}, now)
    except Exception:  # noqa: BLE001 — no samples means "base load unknown", never a failed simulation
        logger.debug("performance read for the system simulation failed", exc_info=True)
        return {}
    out: dict[str, dict[str, Any]] = {}
    for agent, row in perf.items():
        if row.get("state") not in ("SAMPLED", "SAMPLE_STALE"):
            continue
        sample = {**(row.get("latest") or {}), "state": row.get("state"), "sampled_at": row.get("sampled_at"),
                  "agent": agent}
        for key in (host_of.get(agent), agent):
            if key:
                out[str(key)] = sample
    return out


def _system_change_answer(db: Session, body: SystemChangeRequest) -> dict[str, Any]:
    from agility.system_migration_simulation import simulate_system_change

    run = _latest_run(db)
    bundle = _estate_twin_boms(run)
    try:
        result = simulate_system_change(
            assets=bundle["assets"], relationships=bundle["relationships"], evidence=bundle["evidence"],
            twin=bundle["twin"], bom_set=bundle["boms"], system=body.system,
            from_algo=(body.from_algo or "").strip() or None, to_algo=(body.to_algo or "").strip() or None,
            companions=body.companions, performance=_system_performance(db, bundle["twin"]))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail={"error": "unknown_system", "reason": str(exc)}) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"error": "invalid_migration", "reason": str(exc)}) from exc
    return {"run_id": run.id, "source": "ESTATE_GRAPH", "projection_id": bundle["twin"].get("projection_id"),
            "observed_at": str(getattr(run, "created_at", "") or "") or None, **result}


@router.get("/simulation/system-change")
def system_change_overview(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Every business system on the TechBOM with its applications, the algorithms each runs and
    the changes worth simulating for it — the starting point of the system-wise simulation."""
    from agility.system_migration_simulation import simulate_system_change

    run = _latest_run(db)
    bundle = _estate_twin_boms(run)
    assets, evidence = bundle["assets"], bundle["evidence"]
    systems = []
    for meta in bundle["twin"].get("systems") or []:
        stack = simulate_system_change(assets=assets, relationships=bundle["relationships"], evidence=evidence,
                                       twin=bundle["twin"], bom_set=None, system=str(meta["id"]))
        systems.append({
            "id": meta["id"], "name": meta.get("name"), "owner": meta.get("owner"),
            "criticality": meta.get("criticality"), "business_service": meta.get("business_service"),
            "hosts": [h.get("name") for h in stack["system"]["hosts"]],
            "applications": [{"name": a["name"], "algorithms": a["algorithms"], "unmapped": a["unmapped"]}
                             for a in stack["applications"]],
            "algorithms": stack["algorithms"], "suggested_changes": stack["suggested_changes"],
        })
    return {"run_id": run.id, "source": "ESTATE_GRAPH", "projection_id": bundle["twin"].get("projection_id"),
            "observed_at": str(getattr(run, "created_at", "") or "") or None, "estate": bundle["twin"].get("estate"),
            "systems": systems, "mutates_nothing": True}


@router.post("/simulation/system-change")
def system_change_simulation(
    body: SystemChangeRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """One system's full stack from the TechBOM and the twin — applications, software, hardware,
    network, HSM keys, certificates and vendors, with the algorithms each uses — and, given a
    change (e.g. RSA → ML-KEM-768), every required update by dependencies / software / hardware /
    network / vendors plus the migration-time and 24/7 impact on traffic, latency, CPU, storage
    and HSM load. Mutates nothing; every figure carries its basis."""
    return _system_change_answer(db, body)


@router.post("/simulation/run")
def simulation_run(
    body: SimulationRunRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Apply the scenario to a copy of the twin; the live estate is read-only.

    The response carries the engine's own ``live_state_modified`` check. If it ever
    reports true the result is refused rather than returned, because a simulation that
    moved production is not a simulation.
    """
    run = _latest_run(db)
    graph = _graph_from_run(run)
    scenario = _scenario_payload(body)
    as_of = _resolve_as_of(db, scenario)
    _refuse_unknown_as_of(as_of["missing"])
    preview = estate_simulation.plan(graph, scenario, as_of_graphs=as_of["graphs"])
    if preview.get("status") == "INVALID_SCENARIO":
        raise HTTPException(
            status_code=422,
            detail={"error": "invalid_scenario", "reason": preview.get("detail"), **preview},
        )
    result = estate_simulation.run(graph, scenario, as_of_graphs=as_of["graphs"])
    if result.get("live_state_modified"):
        raise HTTPException(
            status_code=500,
            detail={
                "error": "simulation_modified_live_state",
                "reason": (
                    "the engine reported that running this scenario changed the live projection id. "
                    "The result is withheld: a simulation that moves the estate is not a simulation"
                ),
                "live_projection_before": result.get("base_projection_id"),
                "live_projection_after": graph.fingerprint(),
            },
        )
    if body.performance_context is not None:
        from api.routers.performance import performance_simulation_context

        supplied = body.performance_context
        if current_tenant() is not None and supplied.tenant_id != current_tenant():
            raise HTTPException(status_code=403,
                                detail="performance context tenant does not match the selected estate")
        if result.get("status") != "SIMULATED":
            result["performance_context"] = {
                "state": "NOT_APPLICABLE", "purpose": "SIMULATION_INPUT",
                "reason": "no hypothetical change matched, so no performance context was attached"}
        else:
            measured = performance_simulation_context(
                tenant_id=supplied.tenant_id, asset_ref=supplied.asset_ref,
                metric_name=supplied.metric_name, source_id=supplied.source_id,
                change_event_id=supplied.change_event_id,
                before_start=supplied.before_start, before_end=supplied.before_end,
                after_start=supplied.after_start, after_end=supplied.after_end,
                baseline_benchmark_run_id=supplied.baseline_benchmark_run_id,
                candidate_benchmark_run_id=supplied.candidate_benchmark_run_id,
                db=db, user=user)
            link = _performance_twin_link(graph, supplied.asset_ref,
                                          result.get("affected_assets") or [])
            result["performance_context"] = {
                **measured.model_dump(mode="json", by_alias=True),
                "link": link,
                "role": "MEASURED_CONTEXT_ONLY",
                "note": "historical measurements inform the hypothetical change; "
                        "they do not predict post-migration performance or select a wave"}
    response: dict[str, Any] = {
        "run_id": run.id,
        "plan": preview,
        **result,
        "persisted": False,
    }
    if body.persist:
        if result.get("status") != "SIMULATED":
            response["persist_refused_because"] = (
                f"status {result.get('status')!r} is not a simulation result. Storing 'the scenario "
                "matched nothing' as a run would make an empty answer look like a finding"
            )
        else:
            row, created = estate_simulation_store.record_simulation(
                db,
                result,
                tenant_id=current_tenant(),
                created_by=user,
                label=body.label,
            )
            response["persisted"] = True
            response["simulation_record"] = estate_simulation_store.public_simulation(
                row, current_projection_id=graph.fingerprint()
            )
            response["persist_note"] = (
                "stored as a new quarantined run"
                if created
                else "this exact scenario against this exact evidence was already stored; the "
                "observation counter advanced instead of creating a second result"
            )
    return response


@router.get("/simulation/runs")
def simulation_runs(
    limit: int = Query(default=20, ge=1, le=100),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Stored simulations for the workspace, each with the evidence state it was computed from."""
    run = _latest_run(db)
    graph = _graph_from_run(run)
    projection_id = graph.fingerprint()
    rows = estate_simulation_store.list_simulations(db, tenant_id=current_tenant(), limit=limit)
    return {
        "model": estate_simulation.SCHEMA,
        "run_id": run.id,
        "current_projection_id": projection_id,
        "simulations": [
            estate_simulation_store.public_simulation(row, current_projection_id=projection_id)
            for row in rows
        ],
        "count": len(rows),
        **estate_simulation_store.QUARANTINE,
        "note": (
            "a simulation is a question asked of a copy. These rows are the trail of what was "
            "considered, never observations of the estate"
        ),
    }


# -- simulation history (quarantined) --------------------------------------- #


@router.post("/twin/impact-as-of")
def estate_twin_impact_as_of(
    body: TwinImpactAsOfRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Blast radius at a stored evidence state, at now, and the drift between them.

    The stored graph is rebuilt from the snapshot payload, never from the live
    run: a snapshot is a statement about the evidence at that moment, and reading
    it through today's run would silently answer a different question.
    """
    row = estate_twin_store.get_snapshot(db, body.snapshot, tenant_id=current_tenant())
    if row is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "unknown_snapshot",
                "reason": (
                    f"no twin snapshot matches {body.snapshot!r} for this tenant. Captured snapshots "
                    "are listed at /estate/evidence/twin/snapshots"
                ),
            },
        )
    run = _latest_run(db)
    current_graph = _graph_from_run(run)
    historical_graph = estate_twin_store.graph_from_row(row)
    selector = {
        key: value
        for key, value in body.model_dump(exclude={"depth", "snapshot"}).items()
        if value not in (None, "")
    }
    result = estate_twin_history.compare_impact(
        current_graph,
        historical_graph,
        selector,
        depth=body.depth,
        as_of=estate_twin_store.public(row),
    )
    return {"run_id": run.id, "snapshot": estate_twin_store.public(row), **result}


@router.post("/twin/simulate-as-of")
def estate_twin_simulate_as_of(
    body: TwinSimulationAsOfRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Re-run one scenario against a stored evidence state and against now.

    Answers whether a plan reviewed against older evidence still matches the
    estate, still reaches the same assets, and still changes the same BOMs. It
    persists nothing: a drift comparison is not a new scenario result.
    """
    row = estate_twin_store.get_snapshot(db, body.snapshot, tenant_id=current_tenant())
    if row is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "unknown_snapshot",
                "reason": f"no twin snapshot matches {body.snapshot!r} for this tenant",
            },
        )
    run = _latest_run(db)
    current_graph = _graph_from_run(run)
    historical_graph = estate_twin_store.graph_from_row(row)
    scenario = {
        "kind": body.kind,
        "from": body.from_,
        "to": body.to,
        "key_size": body.key_size,
        "targets": body.targets or [],
        "label": body.label,
    }
    if estate_simulation.mode_of(body.kind) == "CASCADE":
        scenario["depth"] = body.depth
    result = estate_twin_history.compare_simulation(
        current_graph,
        historical_graph,
        scenario,
        as_of=estate_twin_store.public(row),
    )
    return {"run_id": run.id, "snapshot": estate_twin_store.public(row), **result}


@router.get("/twin/simulation-scenarios")
def estate_twin_simulation_scenarios(
    user: str = Depends(get_current_user),
):
    """The ten enterprise scenarios, and which of them this build can actually compute.

    ``covered_by`` names the concrete scenario ids; they are resolved against the
    two engines here rather than trusted, so a row that advertises a scenario the
    build does not have comes back with ``unresolved`` set instead of a silent
    EXISTS.
    """
    from agility.twin_scenarios import SCENARIOS as AGILITY_SCENARIOS
    from shared_models import enterprise_scenarios
    from shared_models.estate_twin import SIMULATION_KINDS

    executable = {
        enterprise_scenarios.AGILITY: set(AGILITY_SCENARIOS),
        enterprise_scenarios.TWIN: set(SIMULATION_KINDS),
    }
    document = enterprise_scenarios.catalogue()
    unresolved: list[str] = []
    for row in document["scenarios"]:
        for entry in row["covered_by"]:
            if entry["scenario"] not in executable.get(entry["engine"], set()):
                unresolved.append(f"{row['id']}: {entry['engine']}/{entry['scenario']}")
            entry["present"] = entry["scenario"] in executable.get(entry["engine"], set())
    document["executable"] = {engine: sorted(ids) for engine, ids in executable.items()}
    document["unresolved"] = unresolved
    return document


@router.get("/twin/spec-conformance", response_model=dict[str, Any])
def estate_twin_spec_conformance(
    user: str = Depends(get_current_user),
):
    """The Digital Twin specification, the build's answer, and every gap between them.

    Read from ``shared_models/twin_spec.py`` — the same object a test asserts against —
    so the specification, this API and the console cannot disagree about what is
    built. Deterministic: no clock, no database, no request context.
    """
    from shared_models import twin_spec

    return twin_spec.conformance()


@router.get("/twin/simulations")
def estate_twin_simulations(
    limit: int = Query(default=20, ge=1, le=100),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Stored simulations — quarantined by construction.

    Nothing on this route is estate state. Each row records the evidence state it
    was computed against, so a stored answer about a different estate is marked
    ``superseded`` instead of being presented as a current impact assessment.
    """
    run = _latest_run(db)
    graph = _graph_from_run(run)
    projection_id = graph.fingerprint()
    rows = estate_simulation_store.list_simulations(db, tenant_id=current_tenant(), limit=limit)
    return {
        "model": "cryptoscan.estate-simulations/1",
        "simulations": [
            estate_simulation_store.public_simulation(row, current_projection_id=projection_id)
            for row in rows
        ],
        "count": len(rows),
        **estate_simulation_store.QUARANTINE,
        "note": (
            "a simulation is a question asked of a copy. These rows are stored for the audit trail of "
            "'what we considered', never as observations of the estate"
        ),
    }


@router.get("/twin/simulations/{identifier}")
def estate_twin_simulation(
    identifier: str,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """One stored simulation, with its quarantine and freshness stated."""
    run = _latest_run(db)
    graph = _graph_from_run(run)
    row = estate_simulation_store.get_simulation(db, identifier, tenant_id=current_tenant())
    if row is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "unknown_simulation",
                "reason": "no stored simulation with that id for this tenant",
            },
        )
    return estate_simulation_store.public_simulation(row, current_projection_id=graph.fingerprint())


# -- graph store load (spec 94 §20) ---------------------------------------- #


class TwinGraphLoadRequest(BaseModel):
    """Load the current twin graph export into a graph store."""

    dry_run: bool = Field(default=True, description="plan the statements without writing anything")
    database: str | None = Field(default=None, max_length=64)
    batch_size: int = Field(default=500, ge=1, le=5000)
    prune_missing: bool = Field(
        default=False,
        description=(
            "after a successful load, delete nodes of this estate that the export no longer contains. "
            "Destructive, so it is opt-in and only runs once the load verified"
        ),
    )


@router.post("/twin/graph/load")
def estate_twin_graph_load(
    body: TwinGraphLoadRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Write the twin graph export into the configured graph store.

    Defaults to ``dry_run``: the response is the plan — every statement, every row
    count — so a bank can read what would be written before anything is. The loader
    validates identifiers, refuses an unknown export schema, merges by deterministic
    id (so a re-load converges), and then reads its own counts back; a mismatch is
    reported as a failure rather than as "loaded".

    The store is a projection. If it and ``GET /twin/graph`` disagree, the evidence
    wins and the store is rebuilt.
    """
    run = _latest_run(db)
    export = estate_twin.graph_export(_graph_from_run(run))

    driver = None
    if not body.dry_run:
        try:
            from graph_engine.connection.neo4j_driver import get_driver

            driver = get_driver()
        except Exception:  # pragma: no cover - optional dependency / misconfiguration
            driver = None

    result = estate_graph_loader.load(
        export,
        driver=driver,
        database=body.database,
        batch_size=body.batch_size,
        dry_run=body.dry_run,
        prune_missing=body.prune_missing,
    )
    return {"run_id": run.id, **result}


def collector_depth_helper(db: Session):
    """The latest stored graph, or ``(None, None, reason)`` — the same read the matrices use."""
    from api.routers.collector_depth import _graph

    return _graph(db)


# -- the generic simulation engine: a subject, a change, a recompute --------- #


class EngineSimulationRequest(BaseModel):
    """A scenario document. Data only: no callables, no server-side code paths."""

    scenario: dict = Field(
        description=(
            "a `cryptoscan.simulation-scenario/1` document — id, modifications "
            "(REMOVE | REPLACE | ADD | DISABLE), and the models to evaluate. See "
            "`GET /estate/evidence/simulation/models` for the models this build registers"
        )
    )


class SimulationModelOut(BaseModel):
    id: str
    label: str
    metric: str
    reads: list[str]
    higher_is_worse: bool


class SimulationModelsOut(BaseModel):
    schema: str
    models: list[SimulationModelOut]
    ops: list[str]
    examples: list[dict]
    note: str


class SimulationDeltaOut(BaseModel):
    model: str
    metric: str
    before: float
    after: float
    change: float
    unit: str
    direction: str
    evidence_ids: list[str]


class SimulationRunOut(BaseModel):
    schema: str
    scenario: dict
    models: list[SimulationModelOut]
    baseline: dict
    projected: dict
    delta: list[SimulationDeltaOut]
    modifications: dict
    complete: bool
    note: str


@router.get("/simulation/engine/models", response_model=SimulationModelsOut)
def simulation_models(
    user: str = Depends(get_current_user),
) -> SimulationModelsOut:
    """The questions this engine can answer, and the operations a scenario may use."""
    from shared_models import simulation_engine

    return SimulationModelsOut(**simulation_engine.catalogue())


@router.post("/simulation/engine/run", response_model=SimulationRunOut)
def engine_simulation_run(
    body: EngineSimulationRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
) -> SimulationRunOut:
    """Run one scenario against the stored estate: baseline, projection, delta.

    A scenario is data, so what it can ask is bounded by the registered models — the
    request cannot introduce a computation. A modification naming something this estate
    does not hold is refused and returned as refused: the projection never quietly
    describes a smaller change than the one that was asked for.
    """
    from shared_models import simulation_engine

    _run_row, graph, reason = collector_depth_helper(db)
    if graph is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "no_estate_discovery",
                "reason": reason or "no stored discovery run — a simulation needs a baseline",
            },
        )
    view = simulation_engine.View.from_graph(graph)
    try:
        result = simulation_engine.run(body.scenario, view)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": "invalid_scenario", "reason": str(exc)},
        ) from exc
    return SimulationRunOut(**result)


# -- attack planes: the eleven evidence planes a correlation may draw on ----- #


class AttackPlaneProducerOut(BaseModel):
    ref: str
    present: bool
    reason: str | None = None


class AttackPlaneMeasurementOut(BaseModel):
    status: str
    facts_accepted: int
    corroborates: bool
    patterns_citing_plane: list[str]
    reason: str
    probe_statement: str


class AttackPlaneOut(BaseModel):
    id: str
    label: str
    reading: str
    supply: str
    consumed: bool
    independent: bool
    corroborates: bool
    correlated: bool
    asserts: str
    blind_spot: str
    producers: list[AttackPlaneProducerOut]
    producers_present: int
    producers_declared: int
    measurement: AttackPlaneMeasurementOut
    missing: list[str]


class AttackPlaneBlindOut(BaseModel):
    id: str
    why: str


class AttackPlaneCountsOut(BaseModel):
    planes: int
    consumed: int
    supplied: int
    correlated: int
    corroborating: int
    blind: int


class AttackPlaneResolutionOut(BaseModel):
    state: str
    spellings: list[str]
    assets: list[str]
    schemes: list[str]
    merges_all_spellings: bool
    refuses_ambiguity: bool
    refusal_candidates: list[str]
    note: str


class AttackPlaneRegister(BaseModel):
    schema: str
    planes: list[AttackPlaneOut]
    vocabulary: list[str]
    vocabulary_matches: bool
    counts: AttackPlaneCountsOut
    consumed: list[str]
    supplied: list[str]
    correlated: list[str]
    corroborating: list[str]
    blind: list[AttackPlaneBlindOut]
    derived_planes: list[str]
    resolution: AttackPlaneResolutionOut
    claim: str
    note: str


@router.get("/threat/planes", response_model=AttackPlaneRegister)
def estate_threat_planes(
    user: str = Depends(get_current_user),
) -> AttackPlaneRegister:
    """Which of the eleven evidence planes a correlation can actually draw on.

    Two axes, measured and reported separately because they fail differently: whether the
    shipped correlator **cites** a fact from the plane (measured by running it), and whether
    a collector here can **supply** one (measured by importing the producer). A plane that
    is one without the other is named as blind rather than counted as coverage.
    """
    from shared_models import attack_planes

    return AttackPlaneRegister(**attack_planes.register())


# -- attack patterns over the change feed (spec 100, live mode) --------------- #


@router.get("/threat/patterns")
def estate_threat_patterns(
    window_seconds: int = Query(default=3600, ge=60, le=604800),
    include_acknowledged: bool = Query(default=True),
    limit: int = Query(default=200, ge=1, le=200),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
) -> dict:
    """Correlate stored changes into patterns, with the level and the gaps stated.

    This reads the change feed the platform already holds — it does not scan. The strongest
    level it can return is ``CORRELATED_PATTERN``; ``SECURITY_INCIDENT`` is never assigned
    here, because a change feed is not an incident declaration.
    """
    rows = estate_change_feed.list_events(
        db,
        tenant_id=current_tenant(),
        include_acknowledged=include_acknowledged,
        limit=limit,
    )
    events = [estate_change_feed.public_event(row) for row in rows]

    # Corroboration comes from the evidence store, not from the change record: only the
    # store knows which collector produced each fact. A fact whose evidence was never
    # stored maps to no collector and is reported as unmapped rather than assumed.
    records = estate_observations.evidence_for(db, limit=1000, tenant_id=current_tenant()).get("records") or []
    collectors_by_evidence = {
        str(record["evidence_id"]): str(record["collector"])
        for record in records
        if record.get("evidence_id") and record.get("collector")
    }
    collectors_by_subject: dict[str, list[str]] = {}
    for record in records:
        target = str(record.get("target") or "").strip()
        collector = str(record.get("collector") or "").strip()
        if target and collector:
            known = collectors_by_subject.setdefault(target, [])
            if collector not in known:
                known.append(collector)

    # The other planes, joined on the subjects the change feed names. A collector's facts
    # are a witness only for the plane that collector belongs to; two collectors from one
    # plane still count as one source, and a projected plane (CBOM) never counts at all.
    from shared_models import attack_planes

    subjects = {
        str(change.get("subject") or "").strip()
        for event in events
        for change in event.get("changes") or []
        if change.get("subject")
    }
    plane_facts = attack_planes.facts_from_records(records, subjects=subjects) if subjects else []

    # Join the names onto assets before joining the planes, or four spellings of one host
    # are four subjects and the correlation sees no agreement. The identities come from the
    # stored estate graph; with no discovery run there is no index, and the result says so
    # rather than merging by name.
    from shared_models import subject_resolution

    try:
        _run, graph, _reason = collector_depth_helper(db)
    except Exception:  # noqa: BLE001 - a missing snapshot is not a correlation failure
        graph = None
    identity_assets = [
        {"asset_id": asset.get("asset_id"), "name": asset.get("name"),
         "identity": asset.get("identity") or {}, "attributes": asset.get("attributes") or {}}
        for asset in (graph.assets() if graph is not None else [])
    ]
    subject_index = subject_resolution.SubjectIndex.from_assets(identity_assets) if identity_assets else None

    result = attack_patterns.correlate(
        events,
        window_seconds=window_seconds,
        collectors_by_evidence=collectors_by_evidence,
        collectors_by_subject=collectors_by_subject,
        plane_facts=plane_facts,
        subject_index=subject_index,
    )
    result["estate"] = events[0].get("estate") if events else None
    result["source"] = "/api/v1/estate/evidence/changes"
    result["plane_source"] = "/api/v1/estate/evidence/correlation/planes"
    result["summary"] = attack_patterns.summarise(result["patterns"])
    return result


# -- live change detection (spec 94 §17–§18) -------------------------------- #


@router.get("/changes")
def estate_changes(
    severity: str | None = Query(default=None, description="CRITICAL | WARNING | INFO | BASELINE"),
    kind: str | None = Query(default=None, description="e.g. CRYPTO_DEMOTED, COVERAGE_DEGRADED"),
    unacknowledged_only: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """What changed between observations, newest first.

    Every entry is a set of named claims (subject, before → after, what it means)
    derived from two stored observations. An empty feed means nothing moved while
    the collectors ran — not that the estate is safe, and not that anything was
    recently looked at.
    """
    return estate_change_feed.feed(
        db,
        tenant_id=current_tenant(),
        severity=severity,
        kind=kind,
        include_acknowledged=not unacknowledged_only,
        limit=limit,
    )


@router.post("/changes/detect")
def estate_changes_detect(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Detect change now, between the two newest observations.

    The scheduled path already does this on every run; this exists for the case an
    operator needs the answer without waiting for the next scan, and for re-deriving
    the feed after a restore. It compares stored observations — it never re-collects
    to confirm a change, because a re-collection would be a different observation.
    """
    runs = ScanRunRepository(db).list_runs(limit=2, target_kind=RUN_KIND, owner=current_tenant())
    if not runs:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "no_estate_discovery",
                "reason": "nothing has been observed yet, so there is nothing to compare",
            },
        )
    current = _graph_from_run(runs[0])
    previous = _graph_from_run(runs[1]) if len(runs) > 1 else None
    # the same entry point the collector path uses: one answer, one announcement,
    # whether the detection came from a run or from an operator pressing "detect"
    detection = estate_change_feed.observe(
        db,
        previous,
        current,
        tenant_id=current_tenant(),
        run_id=runs[0].id,
        trigger="manual",
        detected_by=user,
    )
    return {
        **detection,
        "stored": detection.get("recorded"),
        "announced": detection.get("announced"),
    }


@router.get("/changes/{identifier}")
def estate_change(
    identifier: str,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    row = estate_change_feed.get_event(db, identifier, tenant_id=current_tenant())
    if row is None:
        raise HTTPException(
            status_code=404,
            detail={"error": "unknown_change", "reason": "no change event with that id for this tenant"},
        )
    return estate_change_feed.public_event(row)


class ChangeAcknowledgement(BaseModel):
    note: str | None = Field(default=None, max_length=2000)


@router.post("/changes/{identifier}/acknowledge")
def estate_change_acknowledge(
    identifier: str,
    body: ChangeAcknowledgement,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Record that a human saw this change.

    Only the acknowledgement moves. The findings are immutable: a feed whose
    contents can be edited is not an audit trail.
    """
    row = estate_change_feed.acknowledge(
        db, identifier, tenant_id=current_tenant(), user=user, note=body.note
    )
    if row is None:
        raise HTTPException(
            status_code=404,
            detail={"error": "unknown_change", "reason": "no change event with that id for this tenant"},
        )
    return estate_change_feed.public_event(row)


# -- the durable catalogue (spec 94 §19, §25, §26) -------------------------- #


@router.get("/catalog")
def estate_catalog_summary(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """What the twin remembers: how many assets, of which types, and how much is stale."""
    return estate_catalog.summary(db, tenant_id=current_tenant())


@router.get("/catalog/assets")
def estate_catalog_assets(
    asset_type: str | None = Query(default=None, description="e.g. HSM, APPLICATION, CERTIFICATE"),
    environment: str | None = Query(default=None),
    owner: str | None = Query(default=None),
    lifecycle: str | None = Query(default=None, description="ACTIVE | STALE"),
    q: str | None = Query(default=None, description="substring match on name, id, owner, environment"),
    limit: int = Query(default=100, ge=1, le=200),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Browse the asset catalogue across observations.

    ``STALE`` is shown, never hidden: an asset absent from the latest observation is
    history worth keeping, and the response says how current each row is rather than
    silently dropping what stopped answering.
    """
    from api.cache import get_read_cache
    from api.cache_policy import policy_read

    cache = get_read_cache()
    cache_key = cache.key("catalog-assets", current_tenant() or "platform",
                          asset_type, environment, owner, lifecycle, q, limit)

    def _compute() -> dict:
        rows = estate_catalog.list_assets(
            db,
            tenant_id=current_tenant(),
            asset_type=asset_type,
            environment=environment,
            owner=owner,
            lifecycle=lifecycle,
            q=q,
            limit=limit,
        )
        return {
            "schema": estate_catalog.SCHEMA,
            "count": len(rows),
            "assets": [estate_catalog.public_asset(row) for row in rows],
            "filters": {
                "asset_type": asset_type,
                "environment": environment,
                "owner": owner,
                "lifecycle": lifecycle,
                "q": q,
            },
            "note": (
                "the catalogue is derived from evidence and kept across observations; an empty result "
                "means nothing matching has been observed, not that nothing exists"
            ),
        }

    # Cacheable per the cache policy (frequently requested read-only asset
    # summaries): cached per (tenant, filters), invalidated at the catalog
    # write; the TTL is the safety net for writers that bypass the ORM.
    return policy_read(
        "asset_summaries", cache_key, _compute,
        tags=(estate_catalog.catalog_tag(current_tenant()),), cache=cache)


@router.get("/catalog/assets/{identifier}")
def estate_catalog_asset(
    identifier: str,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """One asset as the catalogue knows it: crypto, relationships, evidence, lifecycle."""
    detail = estate_catalog.asset_detail(db, identifier, tenant_id=current_tenant())
    if detail is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "unknown_asset",
                "reason": (
                    "no catalogue record for that asset id or name in this tenant. That is not "
                    "'the asset does not exist' — it may simply never have been observed"
                ),
            },
        )
    return detail


@router.get("/catalog/relationships")
def estate_catalog_relationships(
    subject: str | None = Query(default=None, description="asset id or exact name"),
    predicate: str | None = Query(default=None),
    status: str | None = Query(default="ESTABLISHED", description="ESTABLISHED | UNRESOLVED | ALL"),
    limit: int = Query(default=100, ge=1, le=200),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Established edges with their basis and evidence — and the refused candidates.

    ``status=UNRESOLVED`` returns the edges the graph refused to establish, with the
    reason. They are kept because they are what a bank most wants to chase, and they
    are returned separately because none of them is a relationship.
    """
    rows = estate_catalog.list_relationships(
        db,
        tenant_id=current_tenant(),
        subject=subject,
        predicate=predicate,
        status=status,
        limit=limit,
    )
    return {
        "schema": estate_catalog.SCHEMA,
        "count": len(rows),
        "relationships": [estate_catalog.public_relationship(row) for row in rows],
        "status_filter": status,
        "note": (
            "an UNRESOLVED row is a candidate, not an edge: the graph required a basis and evidence "
            "before it would establish anything, and this is the list of what failed that test"
        ),
    }


@router.get("/catalog/crypto")
def estate_catalog_crypto(
    q: str | None = Query(default=None, description="algorithm, protocol, curve or asset name"),
    asset_type: str | None = Query(default=None),
    include_stale: bool = Query(default=True),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """The algorithm registry: who uses what, per usage state (spec §26).

    Answers "RSA-2048 → which assets, of which types" without merging capability into
    use: each algorithm is reported per ``usage_state`` with the assets behind it.
    """
    return estate_catalog.registry(
        db,
        tenant_id=current_tenant(),
        query=q,
        asset_type=asset_type,
        include_stale=include_stale,
    )


# -- evidence records and per-fact history (spec 94 §11, §19, §28) ---------- #


@router.get("/evidence/records")
def estate_evidence_records(
    target: str | None = Query(default=None, description="asset id or collector target"),
    evidence_type: str | None = Query(default=None, description="OBSERVED | CONFIGURED | INFERRED | ..."),
    limit: int = Query(default=200, ge=1, le=1000),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Every stored evidence record, with its collector, source, confidence and age (§11).

    Evidence is content-addressed, so a record observed in forty runs is one row whose
    ``observation_count`` is forty — not forty rows that make a quiet estate look busy.
    """
    return estate_observations.evidence_for(
        db,
        target=target,
        evidence_type=evidence_type,
        limit=limit,
        tenant_id=current_tenant(),
    )


@router.get("/evidence/records/{evidence_id}")
def estate_evidence_record(
    evidence_id: str,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """One stored evidence record by id.

    A 404 here means *this estate does not hold that record* — not that it never existed
    anywhere: the read is tenant-scoped, and a platform-estate record is invisible to a
    bank-estate caller.
    """
    found = estate_observations.evidence_record(db, evidence_id, tenant_id=current_tenant())
    if found is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "evidence_not_in_this_estate",
                "reason": "no stored evidence record with that id belongs to the selected estate",
                "list": "/api/v1/estate/evidence/evidence/records",
            },
        )
    return found


@router.get("/evidence/records/{evidence_id}/verify")
def estate_evidence_record_verify(
    evidence_id: str,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Recompute the record's content address from its stored fields.

    This checks that the stored row still hashes to the id it is filed under. It does not
    attest the observation: nothing signs a collector's output yet, and the payload says so
    in ``not_checked`` rather than leaving the caller to assume otherwise.
    """
    verdict = estate_observations.verify_record(db, evidence_id, tenant_id=current_tenant())
    if verdict is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "evidence_not_in_this_estate",
                "reason": "no stored evidence record with that id belongs to the selected estate",
            },
        )
    return verdict


@router.get("/history/summary")
def estate_observation_summary(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """How much history the twin holds: current and historical facts, and the disputes."""
    return estate_observations.summary(db, tenant_id=current_tenant())


@router.get("/history/assets/{identifier}")
def estate_asset_history(
    identifier: str,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Every fact this asset ever asserted, current value first, with windows (§19).

    A fact's state is ``CURRENT``, ``HISTORICAL`` or ``CONFLICT``. ``CONFLICT`` means two
    values are still asserted and the twin will not pick one: that is a question for a
    human, and it is reported as such.
    """
    detail = estate_observations.history(db, identifier, tenant_id=current_tenant())
    if detail["fact_count"] == 0:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "no_history",
                "reason": (
                    "the catalogue holds no fact for that asset id. Either the asset has never been "
                    "observed, or it was catalogued before per-fact history existed — this is not an "
                    "assertion that it has no properties"
                ),
            },
        )
    return detail


@router.get("/why/{identifier}")
def estate_why(
    identifier: str,
    fact_type: str = Query(..., description="e.g. environment, attribute:region, crypto:algorithm"),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """§28: why does the twin believe this fact about this asset?

    Returns the windows in which each value held and the evidence behind the asset, and
    states the limit plainly: collectors attribute evidence to an asset, not to an
    individual attribute, so this is the evidence for the asset rather than per-value
    provenance dressed up as more than it is.
    """
    answer = estate_observations.why(db, identifier, fact_type, tenant_id=current_tenant())
    if answer is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "nothing_to_explain",
                "reason": (
                    "no catalogue record or no observation of that fact for this asset in this "
                    "tenant. Absence of an explanation is not evidence that the fact is false"
                ),
            },
        )
    return answer


# -- one search over the recorded estate (spec 94 §26) ---------------------- #


@router.get("/search")
def estate_search_query(
    q: str = Query(..., min_length=1, max_length=200, description="asset, algorithm, collector, region, change…"),
    kinds: str | None = Query(
        default=None,
        description="comma-separated subset of ASSETS, CRYPTO, RELATIONSHIPS, EVIDENCE, FACTS, CHANGES",
    ),
    limit: int = Query(default=25, ge=1, le=25, description="per kind; results are a shortlist, not an export"),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Search everything the twin has recorded, in one call (§26).

    Four questions arrive together — which assets, which artefacts, which edges, and
    which evidence says so — so they are answered together and grouped, never merged
    into one list where a capability row and a runtime observation look alike.

    An empty result means *nothing matching has been recorded*, which is not the same
    as the bank having none of it; the response states that rather than leaving an
    operator to read zero rows as a finding.
    """
    wanted = [item.strip() for item in (kinds or "").split(",") if item.strip()] or None
    try:
        return estate_search.search(db, q, tenant_id=current_tenant(), kinds=wanted, limit=limit)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"error": "bad_search", "reason": str(exc)}) from exc


# -- store parity (spec 94 §20–§21) ----------------------------------------- #


class TwinGraphVerifyRequest(BaseModel):
    """Ask the graph store whether it still equals this projection."""

    database: str | None = Field(default=None, max_length=64)


@router.post("/twin/graph/verify")
def estate_twin_graph_verify(
    body: TwinGraphVerifyRequest | None = None,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Compare the graph store with the canonical records, id by id (§20–§21).

    The loader already reads counts back after writing. Counts are a weak test — a store
    that kept yesterday's nodes and gained today's has *more* than expected and passes a
    ">=" check while holding a superseded estate. This compares the exact id set per
    node kind and the relationship count per type, and names what differs.

    ``STALE_ONLY`` is the honest middle state: the store holds everything the projection
    has plus nodes it no longer contains. ``NOT_CONNECTED`` is not parity, and the
    response says so rather than returning an empty difference list.
    """
    run = _latest_run(db)
    export = estate_twin.graph_export(_graph_from_run(run))

    driver = None
    try:
        from graph_engine.connection.neo4j_driver import get_driver

        driver = get_driver()
    except Exception:  # pragma: no cover - optional dependency / misconfiguration
        driver = None

    result = estate_graph_loader.parity(
        export,
        driver=driver,
        database=(body.database if body else None),
    )
    return {"run_id": run.id, **result}


# -- conflicts, kept as conflicts (spec 94 §23) ----------------------------- #


@router.get("/twin/conflicts")
def estate_twin_conflicts(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Every disagreement the twin is holding, classified and never resolved (§23).

    ``REAL`` conflicts are two sources on one plane disagreeing — one of them is wrong and
    a human has to find out which. ``EXPLAINED`` ones come from different planes and can
    both be true (capability vs use). Reporting the second kind as the first is how an
    operator learns to ignore conflicts, so the two are counted separately and every
    entry carries the evidence behind each value.
    """
    graph = _latest_twin_graph_or_none(db)
    return estate_conflicts.survey(db, graph, tenant_id=current_tenant())


@router.get("/twin/lifecycle")
def estate_twin_lifecycle(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Which phases of the twin's loop are actually running, and where it breaks (§2).

    Every phase reports CONNECTED / PARTIAL / NOT_CONNECTED / NOT_STARTED from the table it
    writes, so "nothing has observed the estate yet" cannot look like "the loop is wired",
    and ``REMEDIATE`` says plainly that the twin opens no work item. ``loop_closed`` is
    computed from the phases, and ``first_break`` names the phase worth building next.
    """
    graph = _latest_twin_graph_or_none(db)
    return estate_lifecycle.survey(db, graph, tenant_id=current_tenant())


class TwinRemediationRequest(BaseModel):
    """``persist`` is the whole difference between a proposal and a queue entry."""

    persist: bool = False


class RemediationMigrationRequest(BaseModel):
    from_algo: str = Field(..., min_length=1, max_length=80)
    to_algo: str = Field(..., min_length=1, max_length=80)


class RemediationTasksRequest(BaseModel):
    """Open tracked tasks for findings the estate shows. Ids are re-checked on the server."""

    source: str = Field("estate", pattern="^(estate|migration)$")
    ids: list[str] = Field(default_factory=list, max_length=200)
    owner: str | None = Field(None, max_length=200)
    from_algo: str | None = Field(None, max_length=80)
    to_algo: str | None = Field(None, max_length=80)


def _remediation_meta(run: Any) -> dict[str, Any]:
    return {"run_id": run.id, "source": "ESTATE_GRAPH",
            "observed_at": str(getattr(run, "created_at", "") or "") or None}


@router.get("/remediation/findings")
def estate_remediation_findings(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Every crypto weakness the agents observed, ranked by severity × system criticality.

    Each finding says what is wrong, why, what to do, who acts and which observation closes
    it, and whether a remediation task is already open for it. Nothing is changed.
    """
    from api import estate_remediation_work as work

    run = _latest_run(db)
    out = work.findings_for_run(run)
    out["findings"] = work.with_tasks(db, out["findings"])
    return {**_remediation_meta(run), **out}


@router.get("/remediation/waves")
def estate_remediation_waves(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """The systems to migrate in dependency order (providers first) and the estate workstreams."""
    from api import estate_remediation_work as work

    run = _latest_run(db)
    return {**_remediation_meta(run), **work.waves_for_run(run)}


@router.post("/remediation/migration")
def estate_remediation_from_migration(
    body: RemediationMigrationRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """The work one algorithm change needs: each simulated issue as a task candidate. Mutates nothing."""
    from api import estate_remediation_work as work

    run = _latest_run(db)
    out = work.candidates_for_run(run, body.from_algo.strip(), body.to_algo.strip())
    out["candidates"] = work.with_tasks(db, out["candidates"])
    return {**_remediation_meta(run), **out}


@router.post("/remediation/tasks")
def estate_remediation_open_tasks(
    body: RemediationTasksRequest,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Open PROPOSED remediation tasks for estate findings or migration issues.

    A finding that already has an open task is skipped, and an id the newest observation no
    longer shows is refused. Tasks are verified later against the next agent report.
    """
    from api import estate_remediation_work as work

    run = _latest_run(db)
    return work.create_tasks(db, run, source=body.source, ids=body.ids, owner=(body.owner or "").strip() or None,
                             from_algo=(body.from_algo or "").strip() or None,
                             to_algo=(body.to_algo or "").strip() or None, user=user)


@router.get("/twin/remediation")
def estate_twin_remediation(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Every work item the twin has opened, with the proof each one needs (§23).

    A ``PROVEN`` item names the observation that closed it; an ``ABANDONED`` one is kept so
    the estate remembers work that was started and dropped. Nothing here executes a fix.
    """
    return estate_remediation.listing(db, tenant_id=current_tenant())


@router.post("/twin/remediate")
def estate_twin_remediate(
    body: TwinRemediationRequest | None = None,
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Ask the twin what work it would open. Writes only when ``persist`` is true.

    Work comes from three places: a REAL or UNKNOWN conflict, a collector plane that did not
    run to completion, and a simulation blocker. Each candidate carries the observation that
    would close it. A dry run is the default because a queue nobody asked for is how a
    remediation surface gets muted.
    """
    request = body or TwinRemediationRequest()
    graph = _latest_twin_graph_or_none(db)
    stored = estate_simulation_store.list_simulations(db, tenant_id=current_tenant(), limit=1)
    simulation = (
        estate_simulation_store.public_simulation(stored[0]) if stored else None
    )
    return estate_remediation.propose(
        db,
        graph=graph,
        simulation=simulation,
        tenant_id=current_tenant(),
        persist=request.persist,
        opened_by=user,
        opened_from="api",
    )


@router.post("/twin/remediation/reconcile")
def estate_twin_reconcile(
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Close what was actually proven, and say why the rest was not (§23).

    ``PROVEN`` cites the observation row and the evidence id. ``PROOF_UNAVAILABLE`` means
    the fact is no longer asserted at all, which is not a fix, and a ``HUMAN`` item is never
    auto-closed.
    """
    graph = _latest_twin_graph_or_none(db)
    return estate_remediation.reconcile(db, graph=graph, tenant_id=current_tenant())


@router.get("/twin/intel")
def estate_twin_intel(
    limit: int = Query(200, ge=1, le=2000),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Weak, unidentified and post-quantum cryptography across the estate (§12, §24).

    Capability is counted apart from use — a library that supports DES has not used DES —
    and a verdict is labelled as coming from this product's algorithm registry rather than
    from the bank's own policy. An unrecognised value is reported as unknown, never as
    compliant.
    """
    graph = _latest_twin_graph_or_none(db)
    if graph is None:
        return {
            "schema": estate_crypto_intel.SCHEMA,
            "status": "NOT_OBSERVED",
            "detail": (
                "there is no stored estate observation, so there is no cryptography to read. "
                "This is not an empty answer and not a clean one"
            ),
            "artifacts_examined": 0,
        }
    return estate_crypto_intel.survey(graph, limit=limit)


@router.get("/twin/algorithm/{name}")
def estate_twin_algorithm(
    name: str,
    limit: int = Query(200, ge=1, le=2000),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Everything the estate holds about one algorithm — who uses it, who merely supports it."""
    graph = _latest_twin_graph_or_none(db)
    if graph is None:
        return {
            "schema": estate_crypto_intel.ALGORITHM_SCHEMA,
            "query": name,
            "status": "NOT_OBSERVED",
            "detail": (
                "there is no stored estate observation, so no answer about this algorithm can "
                "be given. That is different from 'nothing uses it'"
            ),
            "found": False,
        }
    return estate_crypto_intel.algorithm(graph, name, limit=limit)


@router.get("/twin/trust-paths")
def estate_twin_trust_paths(
    limit: int = Query(200, ge=1, le=2000),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Certificate chains as the evidence describes them, and where each one stops (§24).

    ``ROOTED``, ``SELF_SIGNED``, ``BROKEN``, ``CYCLE`` and ``UNKNOWN_ISSUER`` are five
    different answers: an issuer outside the collected scope and an invalid chain look
    identical from here, and neither is chosen for the reader. No signature is verified and
    no expiry is checked.
    """
    graph = _latest_twin_graph_or_none(db)
    if graph is None:
        return {
            "schema": estate_trust.SCHEMA,
            "status": "NOT_OBSERVED",
            "detail": (
                "there is no stored estate observation, so no chain can be walked. That is not "
                "the same as an estate with no certificates"
            ),
            "count": 0,
        }
    return estate_trust.survey(graph, limit=limit)


@router.get("/twin/graph/traversal")
def estate_twin_graph_traversal(
    asset: str = Query(..., min_length=1, max_length=200),
    depth: int = Query(3, ge=1, le=10),
    database: str | None = Query(None, max_length=64),
    user: str = Depends(get_current_user),
    db: Session = Depends(get_db_session),
):
    """Ask the graph store the twin's own blast-radius question (§20–§21).

    ``/twin/graph/verify`` proves the store holds this projection; this proves whether a
    *question* asked of the store gets the twin's answer. Both sets are compared as sets, so
    an asset only the store reaches is named as loudly as one only the twin reaches.

    ``TRAVERSAL_PARITY`` is a statement about one asset at one depth, not a general claim;
    ``TRAVERSAL_MISMATCH`` is not "the store is wrong" — it means one side is answering a
    different question, and the note says which three things to check.
    """
    run = _latest_run(db)
    graph = _graph_from_run(run)
    impact = estate_twin.impact(graph, {"asset": asset}, depth=depth)
    export = estate_twin.graph_export(graph)

    driver = None
    try:
        from graph_engine.connection.neo4j_driver import get_driver

        driver = get_driver()
    except Exception:  # pragma: no cover - optional dependency / misconfiguration
        driver = None

    result = estate_graph_loader.traversal_parity(
        export, impact, driver=driver, database=database
    )
    return {"run_id": run.id, **result}
