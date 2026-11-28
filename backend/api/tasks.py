"""Cross-page view of running jobs, for the topbar "scan running" indicator.

Scans and discoveries run in daemon threads that outlive the page that started
them, but nothing outside that page knew they existed. This endpoint is the
handle: any page can ask what is still running and offer a way back to it.
"""
from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from backend.scan_tasks import active_tasks as active_scan_tasks, get_task
from backend.network_discovery_tasks import (
    active_tasks as active_network_discovery_tasks, get_network_discovery_task,
)

router = APIRouter(prefix="/api/tasks")


@router.get("/active")
async def list_active_tasks():
    """Every scan and discovery still running, newest last."""
    tasks = [t.status() for t in active_scan_tasks()]
    tasks += [t.status() for t in active_network_discovery_tasks()]
    return JSONResponse({"tasks": tasks, "count": len(tasks)})


@router.get("/{task_id}")
async def task_status(task_id: str):
    """Status of one task by id, whether running or already finished.

    Used by a reattaching page to decide what to do before opening a stream: a
    live task gets followed, a finished one gets its result replayed, and an
    unknown id (server restarted, or pruned past its TTL) is reported as
    `expired` so the client can drop its stored handle.
    """
    task = get_task(task_id) or get_network_discovery_task(task_id)
    if task is None:
        return JSONResponse({"error": "Task not found", "expired": True}, status_code=404)
    return JSONResponse(task.status())
