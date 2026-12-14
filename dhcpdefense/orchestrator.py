"""Orquestador: arranca los tres agentes de forma concurrente (asyncio) y los conecta con el bus JSON.

Subcomandos:
  train      entrena la línea base del monitoreo y el Isolation Forest con tráfico normal
  run        ejecuta el sistema (captura en vivo, reproducción de archivo y/o inyección de trazas)
  reset      limpia el kill switch y los conjuntos de bloqueo de nftables
  snapshot   guarda las rutas actuales como última configuración válida
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import signal
import time
from pathlib import Path
from typing import Optional

from .anomaly_agent import AnomalyAgent
from .bus import MessageBus
from .config import Config, load_config
from .decision_agent import DecisionAgent
from .features import WindowAggregator
from .generator import read_jsonl
from .mitigation import Mitigator
from .monitor_agent import MonitorAgent
from .sensor import LiveSensor, TraceServer, replay

log = logging.getLogger("orquestador")
_FILES = {"dhcp.event": "events.jsonl", "window.features": "windows.jsonl", "alert": "alerts.jsonl",
          "decision": "decisions.jsonl", "mitigation.result": "mitigation.jsonl"}


def windows_from_events(cfg: Config, events: list) -> list:
    agg = WindowAggregator(cfg.lab, cfg.window.seconds)
    windows = []
    for ev in sorted(events, key=lambda e: e["ts"]):
        windows += agg.add(ev)
    return windows + agg.flush_all()


def train(cfg: Config, train_path: str, models_dir: str, val_path: Optional[str] = None) -> dict:
    windows = windows_from_events(cfg, read_jsonl(train_path))
    normal = [w for w in windows if not w.get("label", {}).get("attack")]
    if len(normal) < len(windows):
        log.warning("Se descartaron %d ventanas con ataque del conjunto de entrenamiento", len(windows) - len(normal))
    if len(normal) < 50:
        log.warning("Solo hay %d ventanas normales: capture más tráfico para un entrenamiento fiable", len(normal))
    bus = MessageBus()
    monitor, anomaly = MonitorAgent(cfg, bus), AnomalyAgent(cfg, bus)
    monitor.fit(normal)
    anomaly.fit(normal)
    Path(models_dir).mkdir(parents=True, exist_ok=True)
    monitor.save(str(Path(models_dir) / "baseline.json"))
    anomaly.save(str(Path(models_dir) / "iforest.joblib"))
    report = {"train_windows": len(normal)}
    if val_path:
        val = windows_from_events(cfg, read_jsonl(val_path))
        report["val_windows"] = len(val)
        report["val_monitor_alert_rate"] = round(sum(1 for w in val if monitor.evaluate(w)) / max(1, len(val)), 4)
        report["val_anomaly_alert_rate"] = round(sum(1 for w in val if anomaly.evaluate(w)) / max(1, len(val)), 4)
    (Path(models_dir) / "train_report.json").write_text(json.dumps(report, indent=2))
    return report


async def _logger_task(bus: MessageBus, out_dir: Path) -> None:
    queue = bus.subscribe(*_FILES)
    handles = {t: open(out_dir / f, "w", encoding="utf-8") for t, f in _FILES.items()}
    try:
        while True:
            msg = MessageBus.decode(await queue.get())
            if msg is None:
                break
            fh = handles[msg["topic"]]
            fh.write(json.dumps(msg["payload"], ensure_ascii=False) + "\n")
            fh.flush()
    finally:
        for fh in handles.values():
            fh.close()


async def run_system(cfg: Config, models_dir: str, out_dir: str, replay_file: Optional[str] = None,
                     speed: float = 1.0, live: bool = False, inject: bool = False,
                     duration: Optional[float] = None, trace_host: str = "0.0.0.0") -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    loop = asyncio.get_running_loop()
    bus = MessageBus()
    mitigator = Mitigator(cfg)
    cmd_fh = open(out / "commands.jsonl", "w", encoding="utf-8")
    mitigator.cmd_hook = lambda rec: (cmd_fh.write(json.dumps(rec, ensure_ascii=False) + "\n"), cmd_fh.flush())
    if cfg.mitigation.enforce:
        await mitigator.init_identity()
        await mitigator.snapshot_network()
    monitor = MonitorAgent(cfg, bus, out_dir=str(out))
    monitor.load(str(Path(models_dir) / "baseline.json"))
    anomaly = AnomalyAgent(cfg, bus)
    anomaly.load(str(Path(models_dir) / "iforest.joblib"))
    decision = DecisionAgent(cfg, bus, mitigator)
    aggregator = WindowAggregator(cfg.lab, cfg.window.seconds)

    def publish_windows(windows: list) -> None:
        for w in windows:
            bus.publish("window.features", "aggregator", w)

    def emit(event: dict) -> None:
        bus.publish("dhcp.event", "sensor", event)
        publish_windows(aggregator.add(event))

    tasks = [asyncio.create_task(c) for c in (_logger_task(bus, out), monitor.run(), anomaly.run(), decision.run())]
    wall_clock = live or inject
    sensor = server = None
    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    if live:
        sensor = LiveSensor(cfg, loop, emit)
        sensor.start()
    if inject:
        server = TraceServer(cfg, emit)
        await server.start(trace_host)
    started = time.time()
    if replay_file:
        wall_clock = await replay(read_jsonl(replay_file), emit, speed) or wall_clock

    async def ticker() -> None:
        while True:
            await asyncio.sleep(0.2)
            if wall_clock:
                publish_windows(aggregator.flush_wall(time.time(), cfg.window.grace_s))

    tick = asyncio.create_task(ticker())
    if live or inject:
        log.info("Sistema en ejecución. Ctrl+C para terminar.")
        try:
            await asyncio.wait_for(stop.wait(), timeout=duration)
        except asyncio.TimeoutError:
            pass
    else:
        await asyncio.sleep(cfg.window.grace_s + 0.3)
    tick.cancel()
    if sensor:
        sensor.stop()
    if server:
        await server.stop()
    publish_windows(aggregator.flush_all())
    await asyncio.sleep(cfg.decision.correlation_grace_s + 0.8)    # deja terminar las evaluaciones
    bus.close()
    await asyncio.gather(*tasks)
    cmd_fh.close()
    summary = {"duration_s": round(time.time() - started, 2), "decisions": decision.counts,
               "monitor": dict(monitor.stats), "anomaly_alerts": anomaly.alerts,
               "enforce": cfg.mitigation.enforce, "event_time_is_wall": bool(wall_clock)}
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    return summary


def main() -> None:
    p = argparse.ArgumentParser(prog="dhcpdefense.orchestrator", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", default=None, help="archivo JSON de configuración")
    common.add_argument("-v", "--verbose", action="store_true")
    t = sub.add_parser("train", parents=[common])
    t.add_argument("--events", required=True, help="JSONL con tráfico normal (E1)")
    t.add_argument("--val", help="JSONL de validación con tráfico normal")
    t.add_argument("--models", default="models")
    r = sub.add_parser("run", parents=[common])
    r.add_argument("--models", default="models")
    r.add_argument("--out", default="runs/prueba")
    r.add_argument("--replay", help="JSONL a reproducir")
    r.add_argument("--speed", type=float, default=1.0, help="0 = máxima velocidad; 1 = tiempo real")
    r.add_argument("--live", action="store_true", help="capturar en la interfaz de la red interna")
    r.add_argument("--inject", action="store_true", help="escuchar trazas enviadas desde la VM3")
    r.add_argument("--duration", type=float, default=None, help="segundos (modos live/inject)")
    r.add_argument("--enforce", action="store_true", help="ejecutar de verdad nft e ip (requiere root)")
    for name in ("reset", "snapshot"):
        s = sub.add_parser(name, parents=[common])
        s.add_argument("--enforce", action="store_true")
    a = p.parse_args()
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = load_config(a.config)
    if getattr(a, "enforce", False):
        cfg.mitigation.enforce = True
    if a.cmd == "train":
        print(json.dumps(train(cfg, a.events, a.models, a.val), indent=2))
    elif a.cmd == "run":
        if not (a.replay or a.live or a.inject):
            p.error("indique al menos una fuente: --replay, --live o --inject")
        print(json.dumps(asyncio.run(run_system(cfg, a.models, a.out, a.replay, a.speed, a.live,
                                                a.inject, a.duration)), indent=2))
    elif a.cmd == "reset":
        asyncio.run(Mitigator(cfg).reset())
    elif a.cmd == "snapshot":
        asyncio.run(Mitigator(cfg).snapshot_network())


if __name__ == "__main__":
    main()
