"""Fuentes de eventos: captura en vivo (Scapy), reproducción de archivo e inyección de trazas."""
from __future__ import annotations

import asyncio
import errno
import json
import logging
import socket
import struct
import threading
import time
from typing import Callable, Iterable

from .config import Config
from .dhcp_parser import parse_frame

log = logging.getLogger("sensor")


class LiveSensor:
    """Captura tramas DHCP en la interfaz de la red interna (modo promiscuo).

    Usa un socket AF_PACKET propio en lugar de AsyncSniffer de Scapy: cuando el cliente DHCP
    (dhcpcd en Debian 13) baja y sube el enlace al renovar, el núcleo devuelve ENETDOWN una vez y
    Scapy cierra el socket para siempre. Aquí ese error se ignora y el socket sigue enlazado; el
    núcleo lo reengancha solo cuando la interfaz vuelve a subir.
    """

    ETH_P_ALL = 0x0003
    SOL_PACKET, PACKET_ADD_MEMBERSHIP, PACKET_MR_PROMISC = 263, 1, 1

    def __init__(self, cfg: Config, loop: asyncio.AbstractEventLoop, emit: Callable[[dict], None]) -> None:
        self.cfg, self.loop, self.emit = cfg, loop, emit
        self._stop = threading.Event()
        self._thread = None
        self.link_drops = 0

    def _open(self) -> socket.socket:
        iface = self.cfg.lab.interface
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(self.ETH_P_ALL))
        s.bind((iface, 0))
        mreq = struct.pack("iHH8s", socket.if_nametoindex(iface), self.PACKET_MR_PROMISC, 0, b"")
        s.setsockopt(self.SOL_PACKET, self.PACKET_ADD_MEMBERSHIP, mreq)
        s.settimeout(0.5)
        return s

    def _loop(self) -> None:
        sock = None
        while not self._stop.is_set():
            try:
                if sock is None:
                    sock = self._open()
                raw = sock.recv(65535)
            except socket.timeout:
                continue
            except OSError as exc:
                if exc.errno == errno.ENETDOWN:      # enlace caído: el socket sigue sirviendo
                    self.link_drops += 1
                    log.info("Enlace caído en %s; la captura continúa", self.cfg.lab.interface)
                    continue
                log.warning("Error de captura (%s); se reabre el socket", exc)
                try:
                    if sock is not None:
                        sock.close()
                except OSError:
                    pass
                sock, _ = None, self._stop.wait(0.5)
                continue
            event = parse_frame(raw, time.time())
            if event:
                self.loop.call_soon_threadsafe(self.emit, event)
        if sock is not None:
            sock.close()

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="captura", daemon=True)
        self._thread.start()
        log.info("Captura iniciada en %s (modo promiscuo)", self.cfg.lab.interface)

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)


async def replay(events: Iterable[dict], emit: Callable[[dict], None], speed: float) -> bool:
    """Reproduce eventos. speed=0: lo más rápido posible conservando las marcas de tiempo originales
    (devuelve False). speed>0: respeta los intervalos y reescribe ts con el reloj real (devuelve True)."""
    events = list(events)
    if not events:
        return speed > 0
    if speed <= 0:
        for ev in events:
            emit(ev)
            await asyncio.sleep(0)
        return False
    t0_event, t0_wall = events[0]["ts"], time.time() + 0.2
    for ev in events:
        delay = t0_wall + (ev["ts"] - t0_event) / speed - time.time()
        if delay > 0:
            await asyncio.sleep(delay)
        ev = dict(ev, ts_orig=ev["ts"], ts=time.time())
        emit(ev)
    return True


class TraceServer:
    """Recibe trazas de prueba (JSON por línea, TCP) enviadas desde la VM3 con injector.py."""

    def __init__(self, cfg: Config, emit: Callable[[dict], None]) -> None:
        self.cfg, self.emit = cfg, emit
        self.server = None
        self.received = 0

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        token = self.cfg.lab.trace_token
        try:
            if token:
                hello = json.loads((await asyncio.wait_for(reader.readline(), 5)).decode() or "{}")
                if hello.get("hello") != token:
                    log.warning("Inyector rechazado: token incorrecto")
                    return
            while line := await reader.readline():
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(ev, dict) or "msg_type" not in ev:
                    continue
                ev["ts_orig"], ev["ts"] = ev.get("ts"), time.time()
                self.received += 1
                self.emit(ev)
        finally:
            writer.close()

    async def start(self, host: str = "0.0.0.0") -> None:
        self.server = await asyncio.start_server(self._handle, host, self.cfg.lab.trace_port)
        log.info("Receptor de trazas escuchando en %s:%d", host, self.cfg.lab.trace_port)

    async def stop(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()
