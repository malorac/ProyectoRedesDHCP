"""Bus interno de mensajes en formato JSON, basado en colas de asyncio.

Cada mensaje se serializa a texto JSON al publicarse y se decodifica al consumirse, de modo que
el contrato entre agentes es el mismo que tendría un canal externo (socket, MQTT, etc.).
Temas usados: dhcp.event, window.features, alert, decision, mitigation.result.
"""
from __future__ import annotations

import asyncio
import itertools
import json
import time
from collections import defaultdict
from typing import Optional


class MessageBus:
    def __init__(self) -> None:
        self._subs: dict[str, list[asyncio.Queue]] = defaultdict(list)
        self._seq = itertools.count(1)

    def subscribe(self, *topics: str) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue()
        for topic in topics:
            self._subs[topic].append(queue)
        return queue

    def publish(self, topic: str, source: str, payload: dict) -> dict:
        message = {"topic": topic, "source": source, "seq": next(self._seq),
                   "ts": time.time(), "payload": payload}
        raw = json.dumps(message, separators=(",", ":"), ensure_ascii=False, default=str)
        for queue in list(self._subs.get(topic, [])):
            queue.put_nowait(raw)
        return message

    def close(self) -> None:
        """Envía un centinela (None) a todas las colas para que los consumidores terminen."""
        seen = set()
        for queues in self._subs.values():
            for queue in queues:
                if id(queue) not in seen:
                    seen.add(id(queue))
                    queue.put_nowait(None)

    @staticmethod
    def decode(raw: Optional[str]) -> Optional[dict]:
        return None if raw is None else json.loads(raw)
