"""Agregación de eventos DHCP en ventanas de tiempo y cálculo de características.

Solo se emiten ventanas con al menos un evento. Las características son conteos y proporciones
(nunca valores concretos de MAC o IP) para que los modelos no memoricen los equipos del laboratorio.
"""
from __future__ import annotations

import ipaddress
import math
import time
from collections import Counter
from typing import Optional

from .config import LabCfg
from .dhcp_parser import SERVER_MSGS

FEATURE_NAMES = [
    "n_discover", "n_offer", "n_request", "n_ack", "n_total",
    "n_unique_clients", "n_unique_servers",
    "n_opt121_msgs", "n_opt121_suspect", "frac_opt121_suspect",
    "n_malformed", "n_unauth_server_msgs", "mean_gap_discover",
]
CLIENT_MSGS = {"DISCOVER", "REQUEST", "DECLINE", "RELEASE", "INFORM"}


def route_is_suspect(dst: str, prefix: int, allowed_nets: list, router: Optional[str] = None,
                     trusted_routers: tuple = ()) -> bool:
    """Una ruta de la Opción 121 es sospechosa si cubre espacio fuera de las redes permitidas
    y su siguiente salto no es una puerta de enlace autorizada (la ruta por defecto legítima
    del servidor autorizado no se considera sospechosa)."""
    if router is not None and router in trusted_routers:
        return False
    if prefix == 0:
        return True
    try:
        net = ipaddress.ip_network(f"{dst}/{prefix}", strict=False)
    except ValueError:
        return True
    return not any(net.subnet_of(a) for a in allowed_nets if a.version == net.version)


class _Acc:
    def __init__(self) -> None:
        self.n = 0
        self.types: Counter = Counter()
        self.clients: set = set()
        self.servers: set = set()
        self.opt121_msgs = 0
        self.opt121_routes = 0
        self.opt121_suspect_routes = 0
        self.opt121_suspect_msgs = 0
        self.malformed = 0
        self.unauth = 0
        self.discover_ts: list = []
        self.unauth_src: Counter = Counter()
        self.malformed_src: Counter = Counter()
        self.discover_src: Counter = Counter()
        self.suspect_routes: list = []
        self.malformed_samples: list = []
        self.attack_types: set = set()
        self.scenarios: set = set()
        self.first_attack_ts: Optional[float] = None
        self.has_attack = False
        self.labeled = False


class WindowAggregator:
    def __init__(self, lab: LabCfg, seconds: float = 1.0) -> None:
        self.W = float(seconds)
        self.auth = {(s["mac"].lower(), s["ip"]) for s in lab.authorized_servers}
        self.allowed_nets = [ipaddress.ip_network(n) for n in lab.allowed_route_networks]
        self.trusted_routers = tuple(lab.authorized_routers) + tuple(s["ip"] for s in lab.authorized_servers)
        self._acc: dict = {}
        self._closed_upto = -math.inf

    def add(self, ev: dict) -> list:
        idx = int(math.floor(ev["ts"] / self.W))
        idx = max(idx, self._closed_upto + 1) if self._closed_upto != -math.inf else idx
        acc = self._acc.setdefault(idx, _Acc())
        self._update(acc, ev)
        return self._close(lambda k: k < idx)

    def flush_wall(self, now: float, grace: float) -> list:
        return self._close(lambda k: (k + 1) * self.W + grace <= now)

    def flush_all(self) -> list:
        return self._close(lambda k: True)

    def _close(self, predicate) -> list:
        out = []
        for key in sorted(k for k in self._acc if predicate(k)):
            out.append(self._finalize(key, self._acc.pop(key)))
            self._closed_upto = max(self._closed_upto, key)
        return out

    def _update(self, acc: _Acc, ev: dict) -> None:
        acc.n += 1
        mtype = ev.get("msg_type")
        if mtype:
            acc.types[mtype] += 1
        src = (ev.get("src_mac", "").lower(), ev.get("src_ip"))
        if mtype in CLIENT_MSGS and ev.get("chaddr"):
            acc.clients.add(ev["chaddr"].lower())
        if mtype == "DISCOVER":
            acc.discover_ts.append(ev["ts"])
            acc.discover_src[src[0]] += 1
        if mtype in SERVER_MSGS:
            acc.servers.add(src)
            if src not in self.auth:
                acc.unauth += 1
                acc.unauth_src[src] += 1
        routes = ev.get("opt121") or []
        if routes:
            acc.opt121_msgs += 1
            suspects = [r for r in routes if route_is_suspect(r["dst"], r["prefix"], self.allowed_nets,
                                                              r.get("router"), self.trusted_routers)]
            acc.opt121_routes += len(routes)
            acc.opt121_suspect_routes += len(suspects)
            if suspects:
                acc.opt121_suspect_msgs += 1
                for r in suspects:
                    if len(acc.suspect_routes) < 10:
                        acc.suspect_routes.append({"mac": src[0], "ip": src[1], **r})
        if ev.get("malformed"):
            acc.malformed += 1
            acc.malformed_src[src] += 1
            for m in ev["malformed"]:
                if len(acc.malformed_samples) < 5 and m not in acc.malformed_samples:
                    acc.malformed_samples.append(m)
        label = ev.get("label")
        if label:
            acc.labeled = True
            acc.scenarios.add(label.get("scenario"))
            if label.get("attack"):
                acc.has_attack = True
                acc.attack_types.add(label.get("attack_type"))
                if acc.first_attack_ts is None or ev["ts"] < acc.first_attack_ts:
                    acc.first_attack_ts = ev["ts"]

    def _finalize(self, idx: int, a: _Acc) -> dict:
        gaps = [b - x for x, b in zip(sorted(a.discover_ts), sorted(a.discover_ts)[1:])]
        mean_gap = sum(gaps) / len(gaps) if gaps else self.W
        n_routes = a.opt121_routes
        feats = {
            "n_discover": a.types["DISCOVER"], "n_offer": a.types["OFFER"],
            "n_request": a.types["REQUEST"], "n_ack": a.types["ACK"], "n_total": a.n,
            "n_unique_clients": len(a.clients), "n_unique_servers": len(a.servers),
            "n_opt121_msgs": a.opt121_msgs, "n_opt121_suspect": a.opt121_suspect_msgs,
            "frac_opt121_suspect": (a.opt121_suspect_routes / n_routes) if n_routes else 0.0,
            "n_malformed": a.malformed, "n_unauth_server_msgs": a.unauth,
            "mean_gap_discover": mean_gap,
        }
        top = lambda c: [{"mac": k[0], "ip": k[1], "count": v} for k, v in c.most_common(5)]
        evidence = {
            "unauth_sources": top(a.unauth_src),
            "malformed_sources": top(a.malformed_src),
            "malformed_samples": a.malformed_samples,
            "suspect_routes": a.suspect_routes,
            "discover_sources": [{"mac": k, "count": v} for k, v in a.discover_src.most_common(5)],
        }
        window = {"window_id": idx, "start": idx * self.W, "end": (idx + 1) * self.W,
                  "wall_emit": time.time(), "n_events": a.n, "features": feats,
                  "evidence": evidence}
        if a.labeled:
            window["label"] = {"attack": a.has_attack, "types": sorted(t for t in a.attack_types if t),
                               "scenarios": sorted(s for s in a.scenarios if s),
                               "first_attack_ts": a.first_attack_ts}
        return window


def vector(features: dict) -> list:
    return [float(features[name]) for name in FEATURE_NAMES]
