"""Configuración del sistema. Se carga desde un JSON y se combina con valores por defecto."""
from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class LabCfg:
    interface: str = "enp0s3"                      # interfaz de la red interna (VM2)
    authorized_servers: list = field(default_factory=lambda: [
        {"mac": "08:00:27:aa:00:01", "ip": "10.10.0.1"}])
    allowed_route_networks: list = field(default_factory=lambda: [
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
    authorized_routers: list = field(default_factory=lambda: ["10.10.0.1"])  # puertas de enlace legítimas
    protected_ips: list = field(default_factory=lambda: ["10.10.0.1"])   # nunca se bloquean
    protected_macs: list = field(default_factory=lambda: ["08:00:27:aa:00:01"])
    vpn_iface: str = "wg0"
    vpn_endpoint_ip: str = "10.10.0.1"
    vpn_endpoint_port: int = 51820
    vpn_probe_ip: str = "198.51.100.10"            # destino de prueba que debe salir por el túnel
    trace_port: int = 5599                         # puerto TCP de inyección de trazas (VM3 -> VM2)
    trace_token: str = ""                          # si no está vacío, el inyector debe enviarlo


@dataclass
class WindowCfg:
    seconds: float = 1.0
    grace_s: float = 0.25                          # espera antes de cerrar una ventana (reloj real)


@dataclass
class MonitorCfg:
    z_threshold: float = 4.0
    default_min_std: float = 1.0
    min_std: dict = field(default_factory=lambda: {
        "frac_opt121_suspect": 0.2, "mean_gap_discover": 0.3,
        # En tráfico normal estas cuentas son siempre cero (o uno): cualquier desvío es relevante.
        "n_unauth_server_msgs": 0.2, "n_malformed": 0.2, "n_opt121_suspect": 0.2,
        "n_unique_servers": 0.2})
    stats_every_s: float = 10.0


@dataclass
class AnomalyCfg:
    n_estimators: int = 200
    contamination: float = 0.01
    random_state: int = 42
    score_scale: float = 0.10                      # puntuación a la que la evidencia vale el máximo


@dataclass
class DecisionCfg:
    weights: dict = field(default_factory=lambda: {
        "servidor_no_autorizado": 3.0,
        "varios_servidores": 1.5,
        "ruta_opcion121_sospechosa": 3.0,
        "paquetes_fuera_de_limites": 3.0,
        "rafaga_de_discover": 2.5,
        "ambos_agentes": 1.0,
        "puntuacion_de_anomalia": 1.0,
        "persistencia": 1.0})
    observe_threshold: float = 2.0
    confirm_threshold: float = 4.0
    correlation_grace_s: float = 0.15
    persistence_s: float = 3.0
    discover_burst_min: int = 15                   # DISCOVER por ventana
    discover_unique_min: int = 8                   # direcciones cliente distintas por ventana
    window_cache: int = 120
    max_block_targets: int = 5


@dataclass
class MitigationCfg:
    enforce: bool = False                          # False = simulacro (solo registra los comandos)
    block_ttl: str = "10m"
    nft_binary: str = "nft"
    ip_binary: str = "ip"
    killswitch_types: list = field(default_factory=lambda: ["opt121_hijack", "rogue_server"])
    net_cache_path: str = "models/net_cache.json"
    cmd_timeout_s: float = 3.0
    cooldown_s: float = 20.0


@dataclass
class Config:
    lab: LabCfg = field(default_factory=LabCfg)
    window: WindowCfg = field(default_factory=WindowCfg)
    monitor: MonitorCfg = field(default_factory=MonitorCfg)
    anomaly: AnomalyCfg = field(default_factory=AnomalyCfg)
    decision: DecisionCfg = field(default_factory=DecisionCfg)
    mitigation: MitigationCfg = field(default_factory=MitigationCfg)


def _merge(obj, data: dict) -> None:
    for key, value in data.items():
        if not hasattr(obj, key):
            raise KeyError(f"Parámetro de configuración desconocido: {key}")
        current = getattr(obj, key)
        if dataclasses.is_dataclass(current) and isinstance(value, dict):
            _merge(current, value)
        elif isinstance(current, dict) and isinstance(value, dict):
            current.update(value)
        else:
            setattr(obj, key, value)


def load_config(path: Optional[str] = None) -> Config:
    cfg = Config()
    if path:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        data.pop("_comentario", None)
        _merge(cfg, data)
    return cfg
