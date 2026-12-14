from __future__ import annotations

import asyncio
import logging
import socket
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable
from urllib.parse import urlparse

from flaw.config import get_settings

logger = logging.getLogger("flaw.worker")


@dataclass
class WorkerJob:
    job_id: str
    workspace_id: str
    job_type: str
    label: str
    status: str = "queued"  # queued | running | completed | failed | cancelled
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    started_at: datetime | None = None
    finished_at: datetime | None = None
    error: str | None = None
    result_summary: dict[str, Any] = field(default_factory=dict)
    cancel_event: asyncio.Event = field(default_factory=asyncio.Event)


class WorkerManager:
    """In-process async worker pool with concurrency limits, cancellation, and Redis status probe."""

    def __init__(self) -> None:
        self._jobs: dict[str, WorkerJob] = {}
        self._tasks: dict[str, asyncio.Task[Any]] = {}
        self._semaphore: asyncio.Semaphore | None = None

    def _get_semaphore(self) -> asyncio.Semaphore:
        if self._semaphore is None:
            limit = max(1, get_settings().worker_concurrency)
            self._semaphore = asyncio.Semaphore(limit)
        return self._semaphore

    def submit(
        self,
        *,
        workspace_id: str,
        job_type: str,
        label: str,
        coro_factory: Callable[[WorkerJob], Awaitable[dict[str, Any]]],
        job_id: str | None = None,
    ) -> WorkerJob:
        jid = job_id or str(uuid.uuid4())
        job = WorkerJob(
            job_id=jid,
            workspace_id=workspace_id,
            job_type=job_type,
            label=label,
        )
        self._jobs[jid] = job

        async def _runner() -> None:
            sem = self._get_semaphore()
            async with sem:
                if job.cancel_event.is_set():
                    job.status = "cancelled"
                    job.finished_at = datetime.now(timezone.utc)
                    return
                job.status = "running"
                job.started_at = datetime.now(timezone.utc)
                try:
                    job.result_summary = await coro_factory(job)
                    if job.cancel_event.is_set():
                        job.status = "cancelled"
                    else:
                        job.status = "completed"
                except asyncio.CancelledError:
                    job.status = "cancelled"
                    job.error = "Cancelled by operator"
                except Exception as exc:
                    logger.exception("Worker job %s failed", jid)
                    job.status = "failed"
                    job.error = str(exc)
                finally:
                    job.finished_at = datetime.now(timezone.utc)

        try:
            loop = asyncio.get_running_loop()
            self._tasks[jid] = loop.create_task(_runner())
        except RuntimeError:
            # No running loop (e.g. unit test); execute synchronously via asyncio.run
            asyncio.run(_runner())
        return job

    def cancel(self, job_id: str) -> bool:
        job = self._jobs.get(job_id)
        if not job:
            return False
        job.cancel_event.set()
        task = self._tasks.get(job_id)
        if task and not task.done():
            task.cancel()
        job.status = "cancelled"
        job.finished_at = datetime.now(timezone.utc)
        return True

    def list_jobs(self, workspace_id: str) -> list[dict[str, Any]]:
        out = []
        for job in sorted(self._jobs.values(), key=lambda j: j.created_at, reverse=True):
            if job.workspace_id != workspace_id:
                continue
            out.append(
                {
                    "job_id": job.job_id,
                    "job_type": job.job_type,
                    "label": job.label,
                    "status": job.status,
                    "created_at": job.created_at.isoformat(),
                    "started_at": job.started_at.isoformat() if job.started_at else None,
                    "finished_at": job.finished_at.isoformat() if job.finished_at else None,
                    "error": job.error,
                    "result_summary": job.result_summary,
                }
            )
        return out

    def backend_status(self) -> dict[str, Any]:
        settings = get_settings()
        redis_status = "unconfigured"
        if settings.redis_url:
            parsed = urlparse(settings.redis_url)
            host = parsed.hostname or "127.0.0.1"
            port = parsed.port or 6379
            try:
                with socket.create_connection((host, port), timeout=1.0):
                    redis_status = "reachable"
            except OSError:
                redis_status = "unreachable"

        running = sum(1 for j in self._jobs.values() if j.status == "running")
        queued = sum(1 for j in self._jobs.values() if j.status == "queued")
        return {
            "mode": "local_async_worker_pool" if redis_status != "reachable" else "redis_hybrid",
            "max_concurrency": settings.worker_concurrency,
            "default_timeout_seconds": settings.tool_timeout_seconds,
            "running_jobs": running,
            "queued_jobs": queued,
            "total_tracked_jobs": len(self._jobs),
            "redis_url_configured": bool(settings.redis_url),
            "redis_status": redis_status,
        }


worker_manager = WorkerManager()
