"""Pruebas automáticas (unittest). Ejecutar desde la raíz del proyecto:  python -m unittest -v"""
import asyncio
import json
import struct
import tempfile
import unittest
from pathlib import Path

from dhcpdefense import generator
from dhcpdefense.bus import MessageBus
from dhcpdefense.config import load_config
from dhcpdefense.dhcp_parser import parse_frame
from dhcpdefense.evaluate import aggregate, evaluate_run
from dhcpdefense.features import WindowAggregator, route_is_suspect
from dhcpdefense.mitigation import Mitigator, valid_ip, valid_mac
from dhcpdefense.orchestrator import run_system, train


def _ip4(s):
    return bytes(int(x) for x in s.split("."))


def build_frame(src_mac, src_ip, dst_ip, sport, dport, options, op=2, chaddr="08:00:27:dd:00:01"):
    bootp = (bytes([op, 1, 6, 0]) + b"\x01\x02\x03\x04" + b"\x00" * 4 + b"\x00" * 16
             + bytes.fromhex(chaddr.replace(":", "")) + b"\x00" * 10 + b"\x00" * 64 + b"\x00" * 128
             + b"\x63\x82\x53\x63" + options)
    udp = struct.pack("!HHHH", sport, dport, 8 + len(bootp), 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(bootp), 0, 0, 64, 17, 0, _ip4(src_ip), _ip4(dst_ip))
    eth = bytes.fromhex("ffffffffffff") + bytes.fromhex(src_mac.replace(":", "")) + b"\x08\x00"
    return eth + ip + udp + bootp


class ParserTests(unittest.TestCase):
    def test_option121_valida(self):
        routes = bytes([1, 0, 10, 10, 0, 30, 1, 128, 10, 10, 0, 30])      # 0.0.0.0/1 y 128.0.0.0/1
        opts = bytes([53, 1, 2]) + bytes([54, 4, 10, 10, 0, 30]) + bytes([121, len(routes)]) + routes + b"\xff"
        ev = parse_frame(build_frame("08:00:27:cc:00:03", "10.10.0.30", "255.255.255.255", 67, 68, opts), 1.0)
        self.assertEqual(ev["msg_type"], "OFFER")
        self.assertEqual(ev["server_id"], "10.10.0.30")
        self.assertEqual([r["prefix"] for r in ev["opt121"]], [1, 1])
        self.assertEqual(ev["malformed"], [])

    def test_longitudes_invalidas(self):
        opts = bytes([53, 1, 2]) + bytes([6, 5, 1, 2, 3, 4, 5]) + bytes([54, 10, 1, 2])   # DNS no múltiplo de 4; opción truncada
        ev = parse_frame(build_frame("08:00:27:cc:00:03", "10.10.0.30", "255.255.255.255", 67, 68, opts), 1.0)
        self.assertIn("opcion_6_longitud_invalida", ev["malformed"])
        self.assertIn("opcion_54_longitud_fuera_de_limites", ev["malformed"])

    def test_trafico_no_dhcp_se_ignora(self):
        self.assertIsNone(parse_frame(build_frame("08:00:27:cc:00:03", "10.10.0.30", "10.10.0.1", 5000, 5001, b"\xff"), 1.0))

    def test_rutas_sospechosas(self):
        import ipaddress
        nets = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
        self.assertTrue(route_is_suspect("0.0.0.0", 0, nets))
        self.assertTrue(route_is_suspect("128.0.0.0", 1, nets))
        self.assertFalse(route_is_suspect("10.20.0.0", 24, nets))


class FeatureTests(unittest.TestCase):
    def test_ventana_con_servidor_no_autorizado(self):
        cfg = load_config()
        agg = WindowAggregator(cfg.lab, 1.0)
        events = generator.build("E4", 40, seed=3, attack_start=10, attack_end=30)
        windows = []
        for ev in events:
            windows += agg.add(ev)
        windows += agg.flush_all()
        attack = [w for w in windows if w.get("label", {}).get("attack")]
        self.assertTrue(attack)
        self.assertTrue(any(w["features"]["n_unauth_server_msgs"] > 0 and w["features"]["n_opt121_suspect"] > 0 for w in attack))


class MitigationTests(unittest.TestCase):
    def test_validacion_y_proteccion(self):
        self.assertTrue(valid_mac("08:00:27:aa:bb:cc"))
        self.assertFalse(valid_mac("08:00:27:aa:bb:cc; rm -rf /"))
        self.assertFalse(valid_ip("10.10.0.1; reboot"))
        m = Mitigator(load_config())
        macs, ips = m.guard(["08:00:27:aa:00:01", "08:00:27:cc:00:03", "no-es-mac"], ["10.10.0.1", "10.10.0.30", "x"])
        self.assertEqual(macs, ["08:00:27:cc:00:03"])      # el servidor autorizado nunca se bloquea
        self.assertEqual(ips, ["10.10.0.30"])

    def test_simulacro_registra_comandos(self):
        cfg, cmds = load_config(), []
        m = Mitigator(cfg)
        m.cmd_hook = cmds.append
        decision = {"attack_type": "opt121_hijack", "wall_confirm": 0.0,
                    "targets": {"macs": ["08:00:27:cc:00:03"], "ips": ["10.10.0.30"]},
                    "suspect_routes": [{"dst": "0.0.0.0", "prefix": 1, "router": "10.10.0.30"}]}
        result = asyncio.run(m.mitigate(decision))
        text = json.dumps(cmds)
        self.assertTrue(result["ok"] and result["dry_run"])
        self.assertIn("ks_out", text)
        self.assertIn("blocked_macs", text)
        self.assertTrue(all(c["dry_run"] for c in cmds))


class BusTests(unittest.TestCase):
    def test_mensajes_json(self):
        async def go():
            bus = MessageBus()
            q = bus.subscribe("alert")
            bus.publish("alert", "monitor", {"window_id": 1})
            raw = await q.get()
            self.assertIsInstance(raw, str)
            self.assertEqual(MessageBus.decode(raw)["payload"]["window_id"], 1)
        asyncio.run(go())


class PipelineTests(unittest.TestCase):
    def test_extremo_a_extremo(self):
        cfg = load_config()
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            generator.build_dataset(str(tmp / "data"), seed=1)
            train(cfg, str(tmp / "data/train_E1.jsonl"), str(tmp / "models"), str(tmp / "data/val_E1.jsonl"))
            runs = []
            for sc in ["E1", "E2", "E3", "E4", "E5", "E6"]:
                out = tmp / f"run_{sc}"
                asyncio.run(run_system(cfg, str(tmp / "models"), str(out), replay_file=str(tmp / f"data/test_{sc}.jsonl"), speed=0))
                runs.append(evaluate_run(str(out)))
            agg = aggregate(runs)
            self.assertLessEqual(agg["false_positive_rate"], 0.05)
            for row in agg["scenarios"]:
                self.assertEqual(row["detection_rate"], 1.0, row)
                self.assertLessEqual(row["detection_time_max_s"], 3.0, row)


if __name__ == "__main__":
    unittest.main()
