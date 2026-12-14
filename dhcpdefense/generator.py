"""Generador de trazas sintéticas y etiquetadas (escenarios E1 a E6).

Produce registros de eventos DHCP ya analizados (el mismo formato que entrega el sensor), no
paquetes de red. Sirve para entrenar, calibrar y validar los agentes en local sin tocar ninguna red.
Cada evento lleva una etiqueta de verdad de terreno: {"scenario", "attack", "attack_type"}.
"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

SERVER = {"mac": "08:00:27:aa:00:01", "ip": "10.10.0.1"}
ATTACKER = {"mac": "08:00:27:cc:00:03", "ip": "10.10.0.30"}
CLIENTS = [f"08:00:27:dd:00:{i:02x}" for i in range(1, 7)]
LEGIT_ROUTE = {"dst": "10.20.0.0", "prefix": 24, "router": "10.10.0.1"}
LEGIT_DEFAULT = {"dst": "0.0.0.0", "prefix": 0, "router": "10.10.0.1"}   # RFC 3442: con la opción 121 el cliente ignora la opción 3
HIJACK_ROUTES = [{"dst": "0.0.0.0", "prefix": 1, "router": ATTACKER["ip"]},
                 {"dst": "128.0.0.0", "prefix": 1, "router": ATTACKER["ip"]}]
MALFORMED_KINDS = ["opcion_121_estructura_invalida", "opcion_6_longitud_invalida",
                   "opcion_54_longitud_fuera_de_limites", "opcion_53_tipo_de_mensaje_invalido",
                   "sin_opcion_fin", "opcion_3_longitud_invalida"]
NORMAL = {"scenario": "E1", "attack": False, "attack_type": None}


def _label(scenario: str, attack: bool, attack_type=None) -> dict:
    return {"scenario": scenario, "attack": attack, "attack_type": attack_type}


def _ev(ts, src, mtype, chaddr, xid, label, dst_ip="255.255.255.255", server_id=None, routes=None, malformed=None):
    return {"ts": round(ts, 4), "src_mac": src["mac"], "src_ip": src["ip"], "dst_ip": dst_ip,
            "msg_type": mtype, "chaddr": chaddr, "xid": xid, "server_id": server_id,
            "opt121": routes or [], "malformed": malformed or [], "label": label}


def _xid(rng) -> str:
    return f"{rng.getrandbits(32):08x}"


def _client(mac) -> dict:
    return {"mac": mac, "ip": "0.0.0.0"}


def dora(rng, t, mac, label, legit_opt121=True, server=SERVER, routes=None, server_label=None):
    """Intercambio DISCOVER-OFFER-REQUEST-ACK de un cliente con un servidor."""
    xid, out = _xid(rng), []
    srv_label = server_label or label
    out.append(_ev(t, _client(mac), "DISCOVER", mac, xid, label))
    out.append(_ev(t + rng.uniform(0.004, 0.03), server, "OFFER", mac, xid, srv_label,
                   server_id=server["ip"], routes=routes))
    out.append(_ev(t + rng.uniform(0.04, 0.08), _client(mac), "REQUEST", mac, xid, label, server_id=server["ip"]))
    ack_routes = routes if routes is not None else ([LEGIT_ROUTE, LEGIT_DEFAULT] if legit_opt121 and rng.random() < 0.5 else [])
    out.append(_ev(t + rng.uniform(0.09, 0.14), server, "ACK", mac, xid, srv_label,
                   server_id=server["ip"], routes=ack_routes))
    return out


def renewal(rng, t, mac, label):
    xid = _xid(rng)
    return [_ev(t, {"mac": mac, "ip": "10.10.0.100"}, "REQUEST", mac, xid, label, dst_ip=SERVER["ip"]),
            _ev(t + rng.uniform(0.003, 0.02), SERVER, "ACK", mac, xid, label, dst_ip="10.10.0.100",
                server_id=SERVER["ip"])]


def normal_traffic(rng, start, end, lease=120.0, n_clients=4, scenario="E1"):
    """Tráfico legítimo: arranques (a veces simultáneos) y renovaciones a la mitad del lease."""
    label, events = _label(scenario, False), []
    macs = CLIENTS[:n_clients]
    for mac in macs:
        t = start + rng.uniform(0, min(8.0, end - start))
        events += dora(rng, t, mac, label)
        t += lease / 2 * rng.uniform(0.9, 1.1)
        while t < end:
            events += renewal(rng, t, mac, label)
            t += lease / 2 * rng.uniform(0.9, 1.1)
    t = start + rng.uniform(15, 40)                       # reinicios ocasionales
    while t < end:
        group = rng.sample(macs, k=rng.choice([1, 1, 2, 3, 4]) if len(macs) >= 4 else 1)
        for mac in group:
            events += dora(rng, t + rng.uniform(0, 1.0), mac, label)
        t += rng.uniform(20, 60)
    return [e for e in events if start <= e["ts"] < end]


def starvation(rng, start, end, rate=60.0, scenario="E2"):
    label, events, t = _label(scenario, True, "starvation"), [], start
    srv_label = _label(scenario, False)
    while t < end:
        fake = "02:" + ":".join(f"{rng.getrandbits(8):02x}" for _ in range(5))
        xid = _xid(rng)
        events.append(_ev(t, {"mac": ATTACKER["mac"], "ip": "0.0.0.0"}, "DISCOVER", fake, xid, label))
        if rng.random() < 0.6:
            events.append(_ev(t + rng.uniform(0.003, 0.02), SERVER, "OFFER", fake, xid, srv_label,
                              server_id=SERVER["ip"]))
        t += rng.expovariate(rate)
    return events


def rogue_server(rng, start, end, with_opt121=False, scenario="E3", period=(1.5, 3.0)):
    atype = "opt121_hijack" if with_opt121 else "rogue_server"
    label, events, t = _label(scenario, True, atype), [], start
    routes = HIJACK_ROUTES if with_opt121 else None
    while t < end:
        mac = rng.choice(CLIENTS[:4])
        xid = _xid(rng)
        events.append(_ev(t, _client(mac), "DISCOVER", mac, xid, _label(scenario, False)))
        events.append(_ev(t + 0.012, SERVER, "OFFER", mac, xid, _label(scenario, False), server_id=SERVER["ip"]))
        events.append(_ev(t + 0.006, ATTACKER, "OFFER", mac, xid, label, server_id=ATTACKER["ip"], routes=routes))
        events.append(_ev(t + 0.05, _client(mac), "REQUEST", mac, xid, _label(scenario, False), server_id=ATTACKER["ip"]))
        events.append(_ev(t + 0.09, ATTACKER, "ACK", mac, xid, label, server_id=ATTACKER["ip"], routes=routes))
        t += rng.uniform(*period)
    return events


def malformed_packets(rng, start, end, rate=8.0, scenario="E5"):
    label, events, t = _label(scenario, True, "malformed"), [], start
    while t < end:
        kinds = rng.sample(MALFORMED_KINDS, k=rng.choice([1, 1, 2]))
        events.append(_ev(t, ATTACKER, rng.choice(["DISCOVER", "REQUEST"]),
                          rng.choice(CLIENTS), _xid(rng), label, malformed=kinds))
        t += rng.expovariate(rate)
    return events


def build(scenario: str, duration: float, seed: int, attack_start: float = 20.0, attack_end=None):
    rng = random.Random(seed)
    attack_end = duration - 10.0 if attack_end is None else attack_end
    events = normal_traffic(rng, 0.0, duration, scenario=scenario)
    if scenario == "E1":
        pass
    elif scenario == "E2":
        events += starvation(rng, attack_start, attack_end)
    elif scenario == "E3":
        events += rogue_server(rng, attack_start, attack_end, False, "E3")
    elif scenario == "E4":
        events += rogue_server(rng, attack_start, attack_end, True, "E4")
    elif scenario == "E5":
        events += malformed_packets(rng, attack_start, attack_end)
    elif scenario == "E6":
        events = normal_traffic(rng, 0.0, duration, scenario="E6")
        plan = [(20, 35, lambda a, b: starvation(rng, a, b, scenario="E6")),
                (50, 65, lambda a, b: rogue_server(rng, a, b, False, "E6")),
                (80, 95, lambda a, b: rogue_server(rng, a, b, True, "E6")),
                (105, 115, lambda a, b: malformed_packets(rng, a, b, scenario="E6"))]
        for a, b, fn in plan:
            if b <= duration:
                events += fn(a, b)
    else:
        raise ValueError(f"Escenario desconocido: {scenario}")
    events = [e for e in events if e["ts"] < duration]
    events.sort(key=lambda e: e["ts"])
    return events


def write_jsonl(path, events) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        for e in events:
            fh.write(json.dumps(e, ensure_ascii=False) + "\n")


def read_jsonl(path) -> list:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def build_dataset(out_dir: str, seed: int = 1) -> None:
    """Conjuntos separados: entrenamiento y validación (solo tráfico normal), prueba y ataques."""
    out = Path(out_dir)
    write_jsonl(out / "train_E1.jsonl", build("E1", 900, seed))
    write_jsonl(out / "val_E1.jsonl", build("E1", 300, seed + 1))
    write_jsonl(out / "test_E1.jsonl", build("E1", 300, seed + 2))
    for i, sc in enumerate(["E2", "E3", "E4", "E5"]):
        write_jsonl(out / f"test_{sc}.jsonl", build(sc, 60, seed + 10 + i, attack_start=20, attack_end=50))
    write_jsonl(out / "test_E6.jsonl", build("E6", 125, seed + 20))


def main() -> None:
    p = argparse.ArgumentParser(description="Generador de trazas sintéticas etiquetadas (E1 a E6)")
    p.add_argument("--scenario", choices=["E1", "E2", "E3", "E4", "E5", "E6"])
    p.add_argument("--duration", type=float, default=60.0)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--attack-start", type=float, default=20.0)
    p.add_argument("--attack-end", type=float, default=None)
    p.add_argument("--out")
    p.add_argument("--build-dataset", metavar="DIR", help="genera el conjunto completo de archivos")
    a = p.parse_args()
    if a.build_dataset:
        build_dataset(a.build_dataset, a.seed)
        print(f"Conjunto de datos escrito en {a.build_dataset}")
    elif a.scenario and a.out:
        ev = build(a.scenario, a.duration, a.seed, a.attack_start, a.attack_end)
        write_jsonl(a.out, ev)
        print(f"{len(ev)} eventos escritos en {a.out}")
    else:
        p.error("use --build-dataset DIR o --scenario ESC --out ARCHIVO")


if __name__ == "__main__":
    main()
