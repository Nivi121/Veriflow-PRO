"""Async-safe Server-Sent Events (SSE) broadcaster with DB persistence, replay, and heartbeats."""

from __future__ import annotations

import asyncio
import json
import logging
from collections import defaultdict
from typing import Any, AsyncIterator, Dict, Optional, Set

from models.schemas import AuditEvent
from services.audit_repository import AuditRepository

logger = logging.getLogger(__name__)

_TERMINAL_EVENTS = {"audit_completed", "audit_failed", "audit_cancelled"}


class SSEManager:
    """Publishes persisted audit events and streams live + replayed SSE frames to clients."""

    def __init__(self, repository: AuditRepository, heartbeat_seconds: float = 10.0) -> None:
        self._repo = repository
        self._heartbeat_seconds = heartbeat_seconds
        self._subscribers: Dict[str, Set[asyncio.Queue[AuditEvent]]] = defaultdict(set)
        self._lock = asyncio.Lock()

    async def emit(
        self,
        audit_id: str,
        *,
        event_type: str,
        stage: str,
        message: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> AuditEvent:
        """Persist event to the database and fan out to active SSE subscribers."""
        event = await self._repo.append_event(
            audit_id,
            event_type=event_type,
            stage=stage,
            message=message,
            payload=payload,
        )
        async with self._lock:
            queues = list(self._subscribers.get(audit_id, ()))
        for queue in queues:
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                logger.warning("SSE subscriber queue full for audit %s; dropping live frame.", audit_id)
        return event

    async def subscribe(
        self,
        audit_id: str,
        *,
        last_event_id: int = 0,
        is_disconnected=None,
    ) -> AsyncIterator[str]:
        """Yield SSE-formatted frames starting with replay of persisted events > last_event_id."""
        queue: asyncio.Queue[AuditEvent] = asyncio.Queue(maxsize=256)
        async with self._lock:
            self._subscribers[audit_id].add(queue)

        seen_id = last_event_id
        try:
            # 1. Replay persisted events missed prior to subscription/reconnection
            missed = await self._repo.get_events_since(audit_id, last_event_id=last_event_id)
            for ev in missed:
                seen_id = max(seen_id, ev.id)
                yield self._format_sse(ev)
                if ev.event_type in _TERMINAL_EVENTS:
                    return

            # 2. Check if audit already finished before any events arrived
            detail = await self._repo.get_audit_detail(audit_id)
            if detail and detail.status.value in {"completed", "failed", "cancelled"} and not missed:
                return

            # 3. Stream live events with periodic heartbeats
            while True:
                if is_disconnected is not None and await is_disconnected():
                    break
                try:
                    ev = await asyncio.wait_for(queue.get(), timeout=self._heartbeat_seconds)
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
                    continue

                if ev.id <= seen_id:
                    continue
                seen_id = ev.id
                yield self._format_sse(ev)
                if ev.event_type in _TERMINAL_EVENTS:
                    break
        except asyncio.CancelledError:
            raise
        finally:
            async with self._lock:
                subs = self._subscribers.get(audit_id)
                if subs is not None:
                    subs.discard(queue)
                    if not subs:
                        self._subscribers.pop(audit_id, None)

    @staticmethod
    def _format_sse(event: AuditEvent) -> str:
        data = json.dumps(event.model_dump(mode="json"), default=str)
        return f"id: {event.id}\nevent: {event.event_type}\ndata: {data}\n\n"
