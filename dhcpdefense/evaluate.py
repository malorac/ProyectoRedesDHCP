"""Cálculo de las métricas de la evaluación a partir de las salidas de una o varias ejecuciones.

Uso:  python -m dhcpdefense.evaluate runs/E4_r01 runs/E4_r02 ... [--out resultados]
Entradas por ejecución: events, windows, alerts, decisions y mitigation (JSONL) y summary.json.
Las etiquetas de verdad de terreno solo existen en las trazas sintéticas o inyectadas.
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics
from collections import defaultdict
from pathlib import Path


def _read(path: Path) -> list:
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


def episodes(events: list, gap: float = 5.0) -> list:
    """Agrupa los eventos de ataque en episodios (mismo tipo, sin huecos mayores a `gap` s)."""
    attack = sorted((e for e in events if (e.get("label") or {}).get("attack")), key=lambda e: e["ts"])
    out = []
    for e in attack:
        lab = e["label"]
        if out and out[-1]["attack_type"] == lab["attack_type"] and e["ts"] - out[-1]["end"] <= gap:
            out[-1]["end"] = e["ts"]
        else:
            out.append({"scenario": lab["scenario"], "attack_type": lab["attack_type"],
                        "start": e["ts"], "end": e["ts"]})
    return out


def baseline_flag(f: dict) -> bool:
    """Línea base de reglas fijas sobre conteos (sin aprendizaje ni puntuación): se compara con el sistema."""
    return bool(f["n_unauth_server_msgs"] > 0 or f["n_malformed"] > 0 or f["n_opt121_suspect"] > 0
                or f["n_discover"] >= 15)


def _prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f1 = 2 * p * r / (p + r) if p and r else None
    return {"precision": p, "recall": r, "f1": f1}


def evaluate_run(run_dir: str, window_s: float = 1.0) -> dict:
    d = Path(run_dir)
    events, windows = _read(d / "events.jsonl"), _read(d / "windows.jsonl")
    alerts, decisions = _read(d / "alerts.jsonl"), _read(d / "decisions.jsonl")
    mitig = {m["window_id"]: m for m in _read(d / "mitigation.jsonl") if "restore_time_s" in m}
    summary = json.loads((d / "summary.json").read_text()) if (d / "summary.json").exists() else {}
    is_wall = summary.get("event_time_is_wall", False)
    eps = episodes(events)
    confirmed = [x for x in decisions if x["action"] == "mitigate"]
    for ep in eps:
        hits = [x for x in confirmed if x["window_end"] >= ep["start"] and x["window_start"] <= ep["end"] + window_s]
        ep["detected"] = bool(hits)
        ep["baseline_detected"] = any(baseline_flag(w["features"]) for w in windows
                                      if w["end"] >= ep["start"] and w["start"] <= ep["end"] + window_s)
        if hits:
            first = min(hits, key=lambda x: x["window_end"])
            ep["detection_time_s"] = round(first["wall_confirm"] - ep["start"], 3) if is_wall else round(
                first["window_end"] - ep["start"] + first["proc_latency_s"], 3)
            ep["restore_time_s"] = (mitig.get(first["window_id"]) or {}).get("restore_time_s")
            ep["correct_type"] = first["attack_type"] == ep["attack_type"]
    labeled = [w for w in windows if "label" in w]
    atk = {w["window_id"] for w in labeled if w["label"]["attack"]}
    norm = {w["window_id"] for w in labeled if not w["label"]["attack"]}
    per_agent = {}
    sets = {"monitor": {a["window_id"] for a in alerts if a["agent"] == "monitor"},
            "anomaly": {a["window_id"] for a in alerts if a["agent"] == "anomaly"},
            "sistema": {x["window_id"] for x in confirmed},
            "linea_base": {w["window_id"] for w in windows if baseline_flag(w["features"])}}
    for name, s in sets.items():
        tp, fp, fn = len(s & atk), len(s & norm), len(atk - s)
        per_agent[name] = {"tp": tp, "fp": fp, "fn": fn, "tn": len(norm - s), **_prf(tp, fp, fn)}
    return {"run": str(d), "episodes": eps, "windows_normal": len(norm), "windows_attack": len(atk),
            "per_agent": per_agent, "false_positive_windows": len(sets["sistema"] & norm)}


def aggregate(runs: list) -> dict:
    by = defaultdict(list)
    for r in runs:
        for ep in r["episodes"]:
            by[(ep["scenario"], ep["attack_type"])].append(ep)
    table = []
    for (sc, at), eps in sorted(by.items()):
        times = [e["detection_time_s"] for e in eps if "detection_time_s" in e]
        rest = [e["restore_time_s"] for e in eps if e.get("restore_time_s") is not None]
        table.append({"scenario": sc, "attack_type": at, "episodes": len(eps),
                      "detected": sum(e["detected"] for e in eps),
                      "detection_rate": round(sum(e["detected"] for e in eps) / len(eps), 3),
                      "baseline_detection_rate": round(sum(e["baseline_detected"] for e in eps) / len(eps), 3),
                      "detection_time_mean_s": round(statistics.mean(times), 3) if times else None,
                      "detection_time_max_s": max(times) if times else None,
                      "detection_within_3s": sum(1 for t in times if t <= 3.0),
                      "restore_time_mean_s": round(statistics.mean(rest), 4) if rest else None,
                      "restore_time_max_s": max(rest) if rest else None})
    n_norm = sum(r["windows_normal"] for r in runs)
    fp = sum(r["false_positive_windows"] for r in runs)
    agents = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
    for r in runs:
        for name, m in r["per_agent"].items():
            for k in ("tp", "fp", "fn", "tn"):
                agents[name][k] += m[k]
    for name, m in agents.items():
        m.update(_prf(m["tp"], m["fp"], m["fn"]))
    return {"runs": len(runs), "scenarios": table, "normal_windows": n_norm, "false_positive_windows": fp,
            "false_positive_rate": round(fp / n_norm, 4) if n_norm else None, "per_agent": dict(agents)}


def main() -> None:
    p = argparse.ArgumentParser(description="Métricas de evaluación de las ejecuciones")
    p.add_argument("runs", nargs="+", help="directorios de ejecución (runs/...)")
    p.add_argument("--out", default=None, help="directorio donde guardar metrics.json y metrics.csv")
    a = p.parse_args()
    results = [evaluate_run(r) for r in a.runs]
    agg = aggregate(results)
    print(json.dumps(agg, indent=2, ensure_ascii=False))
    if a.out:
        out = Path(a.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "metrics.json").write_text(json.dumps({"aggregate": agg, "runs": results}, indent=2, ensure_ascii=False))
        with open(out / "metrics.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(agg["scenarios"][0]) if agg["scenarios"] else ["vacio"])
            w.writeheader()
            w.writerows(agg["scenarios"])


if __name__ == "__main__":
    main()
