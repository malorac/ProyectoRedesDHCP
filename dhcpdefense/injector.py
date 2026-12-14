"""Inyector de trazas de prueba para la VM3: envía eventos sintéticos etiquetados a la VM2.

No genera tráfico en la red: transmite registros de eventos por TCP al receptor de trazas del
orquestador, respetando los intervalos entre eventos, para validar la respuesta de los detectores.
"""
from __future__ import annotations

import argparse
import json
import socket
import time

from .generator import build, read_jsonl


def main() -> None:
    p = argparse.ArgumentParser(description="Inyector de trazas de prueba (VM3 -> VM2)")
    p.add_argument("--host", required=True, help="IP de la VM2 en la red interna")
    p.add_argument("--port", type=int, default=5599)
    p.add_argument("--token", default="")
    p.add_argument("--events", help="archivo JSONL generado con generator.py")
    p.add_argument("--scenario", choices=["E1", "E2", "E3", "E4", "E5", "E6"])
    p.add_argument("--duration", type=float, default=60.0)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--speed", type=float, default=1.0, help="1 = tiempo real")
    a = p.parse_args()
    if a.events:
        events = read_jsonl(a.events)
    elif a.scenario:
        events = build(a.scenario, a.duration, a.seed)
    else:
        p.error("indique --events o --scenario")
    events.sort(key=lambda e: e["ts"])
    with socket.create_connection((a.host, a.port), timeout=10) as sock:
        if a.token:
            sock.sendall((json.dumps({"hello": a.token}) + "\n").encode())
        t0_event, t0_wall = events[0]["ts"], time.time()
        for ev in events:
            wait = t0_wall + (ev["ts"] - t0_event) / a.speed - time.time()
            if wait > 0:
                time.sleep(wait)
            sock.sendall((json.dumps(ev) + "\n").encode())
    print(f"{len(events)} eventos enviados a {a.host}:{a.port}")


if __name__ == "__main__":
    main()
