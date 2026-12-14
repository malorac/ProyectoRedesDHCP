"""Análisis defensivo de mensajes DHCP IPv4 (RFC 2131, RFC 2132 y RFC 3442).

El analizador no depende de Scapy: recibe los bytes de la trama Ethernet y devuelve un diccionario
con los campos relevantes y una lista de anomalías estructurales (longitudes u opciones fuera de
los límites definidos por los RFC). Esas anomalías alimentan la característica n_malformed.
"""
from __future__ import annotations

import struct
from typing import Optional

MSG_TYPES = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE",
             5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}
SERVER_MSGS = {"OFFER", "ACK", "NAK"}
MAGIC_COOKIE = b"\x63\x82\x53\x63"
BOOTP_FIXED_LEN = 236
OPTIONS_OFFSET = BOOTP_FIXED_LEN + 4

# Reglas de longitud de la RFC 2132 para las opciones más comunes.
_EQ = {1: 4, 28: 4, 50: 4, 51: 4, 53: 1, 54: 4, 58: 4, 59: 4}
_MULT4 = {3, 6, 42}
_MIN = {12: 1, 15: 1, 55: 1, 60: 1, 61: 2}


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _ip(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


def parse_classless_routes(value: bytes):
    """Decodifica la Opción 121 (RFC 3442). Devuelve (rutas, estructura_valida)."""
    routes, i = [], 0
    if len(value) < 5:
        return routes, False
    while i < len(value):
        width = value[i]
        i += 1
        if width > 32:
            return routes, False
        significant = (width + 7) // 8
        if i + significant + 4 > len(value):
            return routes, False
        dest = value[i:i + significant] + b"\x00" * (4 - significant)
        i += significant
        router = value[i:i + 4]
        i += 4
        routes.append({"dst": _ip(dest), "prefix": width, "router": _ip(router)})
    return routes, True


def _check_option(code: int, value: bytes, anomalies: list) -> None:
    n = len(value)
    bad = False
    if code in _EQ and n != _EQ[code]:
        bad = True
    elif code in _MULT4 and (n < 4 or n % 4):
        bad = True
    elif code in _MIN and n < _MIN[code]:
        bad = True
    if bad:
        anomalies.append(f"opcion_{code}_longitud_invalida")
    if code == 53 and n == 1 and value[0] not in MSG_TYPES:
        anomalies.append("opcion_53_tipo_de_mensaje_invalido")


def parse_bootp(payload: bytes) -> Optional[dict]:
    """Analiza la carga útil UDP de un mensaje BOOTP/DHCP."""
    anomalies: list = []
    if len(payload) < OPTIONS_OFFSET:
        return {"op": None, "msg_type": None, "chaddr": None, "xid": None, "server_id": None,
                "opt121": [], "malformed": ["paquete_menor_al_minimo"]}
    op, htype, hlen = payload[0], payload[1], payload[2]
    xid = payload[4:8].hex()
    if hlen > 16:
        anomalies.append("hlen_invalida")
        hlen = 6
    chaddr = _mac(payload[28:28 + hlen]) if hlen else None
    if payload[BOOTP_FIXED_LEN:OPTIONS_OFFSET] != MAGIC_COOKIE:
        return None  # BOOTP clásico o tráfico no DHCP: no se analiza
    options, routes, i, seen_end = {}, [], OPTIONS_OFFSET, False
    while i < len(payload):
        code = payload[i]
        if code == 0:
            i += 1
            continue
        if code == 255:
            seen_end = True
            break
        if i + 1 >= len(payload):
            anomalies.append("opcion_truncada_sin_longitud")
            break
        length = payload[i + 1]
        if i + 2 + length > len(payload):
            anomalies.append(f"opcion_{code}_longitud_fuera_de_limites")
            break
        value = payload[i + 2:i + 2 + length]
        _check_option(code, value, anomalies)
        options[code] = value
        i += 2 + length
    if not seen_end:
        anomalies.append("sin_opcion_fin")
    if 121 in options:
        routes, ok = parse_classless_routes(options[121])
        if not ok:
            anomalies.append("opcion_121_estructura_invalida")
    msg_type = None
    if 53 in options and len(options[53]) == 1:
        msg_type = MSG_TYPES.get(options[53][0])
    server_id = _ip(options[54]) if 54 in options and len(options[54]) == 4 else None
    return {"op": op, "htype": htype, "xid": xid, "chaddr": chaddr, "msg_type": msg_type,
            "server_id": server_id, "opt121": routes, "malformed": sorted(set(anomalies))}


def parse_frame(raw: bytes, ts: float) -> Optional[dict]:
    """Analiza una trama Ethernet II con IPv4/UDP en los puertos 67/68."""
    if len(raw) < 14 + 20 + 8:
        return None
    offset, ethertype = 14, raw[12:14]
    if ethertype == b"\x81\x00" and len(raw) >= 18:     # etiqueta 802.1Q
        offset, ethertype = 18, raw[16:18]
    if ethertype != b"\x08\x00":
        return None
    if raw[offset] >> 4 != 4 or raw[offset + 9] != 17:
        return None
    ihl = (raw[offset] & 0x0F) * 4
    udp = offset + ihl
    if len(raw) < udp + 8:
        return None
    sport, dport, udp_len = struct.unpack("!HHH", raw[udp:udp + 6])
    if sport not in (67, 68) and dport not in (67, 68):
        return None
    payload = raw[udp + 8:udp + udp_len] if udp_len >= 8 else raw[udp + 8:]
    event = parse_bootp(payload)
    if event is None:
        return None
    event.update({"ts": ts, "src_mac": _mac(raw[6:12]), "dst_mac": _mac(raw[0:6]),
                  "src_ip": _ip(raw[offset + 12:offset + 16]),
                  "dst_ip": _ip(raw[offset + 16:offset + 20]),
                  "sport": sport, "dport": dport})
    return event
