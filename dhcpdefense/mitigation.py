"""Mitigación local con nftables y restauración de rutas en el equipo protegido (VM2).

Por defecto trabaja en modo simulacro (enforce = False): solo registra los comandos que ejecutaría.
Nunca actúa contra otros equipos: bloquea el tráfico entrante de los orígenes señalados y protege
la salida del propio equipo con un kill switch. Los datos que vienen de la red (MAC, IP) se validan
antes de armar cualquier comando.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import time
from pathlib import Path
from typing import Callable, Optional

from .config import Config
from .features import route_is_suspect

log = logging.getLogger("mitigation")
_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
_TTL_RE = re.compile(r"^\d+[smhd]$")


def valid_mac(value: str) -> bool:
    return bool(value) and bool(_MAC_RE.match(value.lower())) and value.lower() not in (
        "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")


def valid_ip(value: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(value)
    except (ValueError, TypeError):
        return False
    return not (ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip == ipaddress.IPv4Address("255.255.255.255"))


class Mitigator:
    def __init__(self, cfg: Config) -> None:
        self.cfg, self.m, self.lab = cfg, cfg.mitigation, cfg.lab
        for name in (self.lab.vpn_iface, self.lab.interface):
            if not _IFACE_RE.match(name):
                raise ValueError(f"Nombre de interfaz inválido: {name}")
        if not _TTL_RE.match(self.m.block_ttl):
            raise ValueError("block_ttl debe tener la forma 10m, 30s, 1h")
        self.enforce = self.m.enforce
        self.cmd_hook: Optional[Callable[[dict], None]] = None
        self.killswitch_active = False
        self._recent: dict = {}
        self._own_macs: set = set()
        self._own_ips: set = set()
        self.protected_macs = {m.lower() for m in self.lab.protected_macs} | {
            s["mac"].lower() for s in self.lab.authorized_servers}
        self.protected_ips = set(self.lab.protected_ips) | {s["ip"] for s in self.lab.authorized_servers} | {
            self.lab.vpn_endpoint_ip}
        self.allowed_nets = [ipaddress.ip_network(n) for n in self.lab.allowed_route_networks]

    # ---------- utilidades ----------
    async def _run(self, argv: list, stdin_text: Optional[str] = None) -> tuple:
        rec = {"t": time.time(), "argv": argv, "stdin": stdin_text, "dry_run": not self.enforce}
        rc, out = 0, ""
        if self.enforce:
            try:
                proc = await asyncio.create_subprocess_exec(
                    *argv, stdin=asyncio.subprocess.PIPE if stdin_text else None,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(stdin_text.encode() if stdin_text else None),
                    timeout=self.m.cmd_timeout_s)
                rc, out = proc.returncode, stdout.decode(errors="replace")
                rec["stderr"] = stderr.decode(errors="replace")[:300]
            except (asyncio.TimeoutError, OSError) as exc:
                rc, rec["stderr"] = -1, repr(exc)
        rec["rc"] = rc
        if self.cmd_hook:
            self.cmd_hook(rec)
        return rc, out

    async def init_identity(self) -> None:
        """Averigua las MAC e IP propias para no bloquearse a sí mismo (solo con enforce)."""
        try:
            self._own_macs.add(Path(f"/sys/class/net/{self.lab.interface}/address").read_text().strip().lower())
        except OSError:
            pass
        if self.enforce:
            rc, out = await self._run([self.m.ip_binary, "-j", "-4", "addr", "show", "dev", self.lab.interface])
            try:
                for item in json.loads(out or "[]"):
                    for a in item.get("addr_info", []):
                        self._own_ips.add(a["local"])
            except (ValueError, KeyError):
                pass

    def guard(self, macs: list, ips: list) -> tuple:
        """Descarta direcciones inválidas o protegidas (servidor autorizado, equipo propio, extremo VPN)."""
        good_macs = [m.lower() for m in macs if valid_mac(m)
                     and m.lower() not in self.protected_macs and m.lower() not in self._own_macs]
        good_ips = [i for i in ips if valid_ip(i)
                    and i not in self.protected_ips and i not in self._own_ips]
        return sorted(set(good_macs)), sorted(set(good_ips))

    # ---------- acciones ----------
    def _ks_script(self) -> str:
        lab = self.lab
        return "\n".join([
            "flush chain inet dhcpdef ks_out",
            'add rule inet dhcpdef ks_out oifname "lo" accept',
            f'add rule inet dhcpdef ks_out oifname "{lab.vpn_iface}" accept',
            f"add rule inet dhcpdef ks_out ip daddr {lab.vpn_endpoint_ip} udp dport {int(lab.vpn_endpoint_port)} accept",
            "add rule inet dhcpdef ks_out udp sport 68 udp dport 67 accept",
            f"add rule inet dhcpdef ks_out tcp sport {int(lab.trace_port)} accept",
            "add rule inet dhcpdef ks_out counter drop", ""])

    async def killswitch_on(self) -> bool:
        rc, _ = await self._run([self.m.nft_binary, "-f", "-"], self._ks_script())
        self.killswitch_active = rc == 0
        return rc == 0

    async def killswitch_off(self) -> bool:
        rc, _ = await self._run([self.m.nft_binary, "flush", "chain", "inet", "dhcpdef", "ks_out"])
        if rc == 0:
            self.killswitch_active = False
        return rc == 0

    async def block(self, macs: list, ips: list) -> bool:
        lines = []
        ttl = self.m.block_ttl
        if macs:
            lines.append("add element netdev dhcpdef_in blocked_macs { "
                         + ", ".join(f"{m} timeout {ttl}" for m in macs) + " }")
        if ips:
            lines.append("add element netdev dhcpdef_in blocked_ips { "
                         + ", ".join(f"{i} timeout {ttl}" for i in ips) + " }")
        if not lines:
            return True
        rc, _ = await self._run([self.m.nft_binary, "-f", "-"], "\n".join(lines) + "\n")
        return rc == 0

    @staticmethod
    def _route_key(r: dict) -> tuple:
        return (r.get("dst"), r.get("gateway"), r.get("dev"))

    async def snapshot_network(self) -> bool:
        """Guarda las rutas actuales como 'última configuración válida' (se ejecuta con la red sana)."""
        rc, out = await self._run([self.m.ip_binary, "-j", "-4", "route", "show", "table", "main"])
        if not self.enforce or rc != 0:
            return rc == 0
        Path(self.m.net_cache_path).parent.mkdir(parents=True, exist_ok=True)
        Path(self.m.net_cache_path).write_text(json.dumps(
            {"saved": time.time(), "routes": json.loads(out or "[]")}, indent=2))
        return True

    async def restore_routes(self, suspect_routes: list) -> bool:
        ok = True
        candidates = set()
        for r in suspect_routes:
            dst, prefix = r.get("dst"), r.get("prefix")
            if valid_ip(dst) or dst == "0.0.0.0":
                if isinstance(prefix, int) and 0 <= prefix <= 32:
                    candidates.add("default" if prefix == 0 else f"{dst}/{prefix}")
        cached = []
        if self.enforce:
            rc, out = await self._run([self.m.ip_binary, "-j", "-4", "route", "show", "table", "main"])
            try:
                for r in json.loads(out or "[]"):
                    dst = r.get("dst", "")
                    net = "0.0.0.0/0" if dst == "default" else dst
                    try:
                        prefix = ipaddress.ip_network(net, strict=False).prefixlen
                        dst_ip = net.split("/")[0]
                    except ValueError:
                        continue
                    trusted = tuple(self.lab.authorized_routers) + tuple(x["ip"] for x in self.lab.authorized_servers)
                    if r.get("protocol") == "dhcp" and route_is_suspect(
                            dst_ip, prefix, self.allowed_nets, r.get("gateway"), trusted):
                        candidates.add(dst)
            except ValueError:
                pass
            try:
                cached = json.loads(Path(self.m.net_cache_path).read_text()).get("routes", [])
            except (OSError, ValueError):
                cached = []
        for dst in sorted(candidates):
            rc, _ = await self._run([self.m.ip_binary, "route", "del", dst])
            ok = ok and rc in (0, 2)           # rc 2: la ruta ya no existía
        for r in cached:                       # restituye rutas válidas que hayan desaparecido
            if r.get("dst") and r.get("dev") and valid_ip((r.get("gateway") or "")) or r.get("dst") == "default":
                argv = [self.m.ip_binary, "route", "replace", r["dst"]]
                if r.get("gateway") and valid_ip(r["gateway"]):
                    argv += ["via", r["gateway"]]
                if _IFACE_RE.match(r.get("dev", "")):
                    argv += ["dev", r["dev"]]
                    await self._run(argv)
        return ok

    async def verify_tunnel(self) -> bool:
        if not self.enforce:
            await self._run([self.m.ip_binary, "route", "get", self.lab.vpn_probe_ip])
            return True
        for _ in range(3):
            rc, out = await self._run([self.m.ip_binary, "route", "get", self.lab.vpn_probe_ip])
            if rc == 0 and f"dev {self.lab.vpn_iface}" in out:
                return True
            await asyncio.sleep(0.2)
        return False

    async def reset(self) -> None:
        """Limpia kill switch y conjuntos de bloqueo (uso manual entre pruebas)."""
        await self._run([self.m.nft_binary, "flush", "chain", "inet", "dhcpdef", "ks_out"])
        await self._run([self.m.nft_binary, "flush", "set", "netdev", "dhcpdef_in", "blocked_macs"])
        await self._run([self.m.nft_binary, "flush", "set", "netdev", "dhcpdef_in", "blocked_ips"])
        self.killswitch_active = False

    # ---------- flujo completo ----------
    async def mitigate(self, decision: dict) -> dict:
        t0 = time.time()
        attack = decision["attack_type"]
        macs, ips = self.guard(decision["targets"]["macs"], decision["targets"]["ips"])
        key = (attack, tuple(macs), tuple(ips))
        if key in self._recent and t0 - self._recent[key] < self.m.cooldown_s:
            return {"skipped": "cooldown", "wall_start": t0, "wall_done": time.time()}
        self._recent[key] = t0
        steps, use_ks = [], attack in self.m.killswitch_types
        if use_ks:
            steps.append({"step": "kill_switch_on", "ok": await self.killswitch_on(), "t": time.time()})
        steps.append({"step": "bloqueo_de_origenes", "ok": await self.block(macs, ips),
                      "t": time.time(), "macs": macs, "ips": ips})
        if attack == "opt121_hijack":
            steps.append({"step": "restauracion_de_rutas",
                          "ok": await self.restore_routes(decision.get("suspect_routes", [])), "t": time.time()})
        tunnel_ok = None
        if use_ks:
            tunnel_ok = await self.verify_tunnel()
            steps.append({"step": "verificacion_del_tunel", "ok": tunnel_ok, "t": time.time()})
            if tunnel_ok:
                steps.append({"step": "kill_switch_off", "ok": await self.killswitch_off(), "t": time.time()})
            else:
                log.warning("El túnel no se verificó: el kill switch se mantiene activo (revisar manualmente).")
        done = time.time()
        return {"wall_start": t0, "wall_done": done, "restore_time_s": round(done - decision["wall_confirm"], 4),
                "killswitch_used": use_ks, "tunnel_verified": tunnel_ok,
                "ok": all(s["ok"] for s in steps), "steps": steps, "dry_run": not self.enforce}
