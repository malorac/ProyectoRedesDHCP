# Agentes de IA contra ataques a DHCP

Proyecto final de Redes de Computadores: un sistema de **tres agentes de inteligencia artificial** que vigilan el tráfico DHCP de un equipo y, si detectan un ataque, reaccionan solos para protegerlo. Todo se probó en un laboratorio de tres máquinas virtuales aisladas.

> **Úsalo solo en un laboratorio aislado.** Incluye un servidor DHCP falso de prueba que, en una red real, puede dejar sin conexión a otros equipos.

## La idea en corto

DHCP es el protocolo que le da a cada equipo su IP apenas se conecta a una red, y confía en cualquiera que le responda. Eso permite ataques como agotar todas las direcciones, hacerse pasar por el servidor, mandar paquetes inválidos o, como en **TunnelVision (CVE-2024-3661)**, mandar rutas que sacan el tráfico por fuera de la VPN sin que esta se dé cuenta. La idea es defender al equipo desde adentro, sin depender del switch ni de la red.

## Cómo funciona

El tráfico DHCP se agrupa en ventanas de 1 segundo, y de cada una se sacan 13 números (cuántos mensajes de cada tipo llegaron, de cuántos clientes, si vinieron de un servidor no autorizado, si traían rutas raras...). Esas ventanas pasan por tres agentes:

```
tráfico DHCP ─► ventanas de 1 s ─┬─► 1. Monitoreo ──┐
                                 └─► 2. Anomalías ──┤ alertas
                                                    ▼
                                    3. Decisión y mitigación ─► kill switch, bloqueo, restaurar rutas
```

**1. Agente de monitoreo.** Aprende cuál es el valor normal de cada número y cuánto suele variar, y alerta cuando alguno se aleja demasiado (una puntuación z de 4 o más). Es sencillo, pero cada alerta dice exactamente qué cambió.

**2. Agente de anomalías.** Usa **Isolation Forest**, un modelo que se entrena solo con tráfico normal. En lugar de describir lo normal, mide qué tan fácil es separar una ventana del resto: como en un juego de adivinar con preguntas al azar, lo raro se encuentra con pocas preguntas. Mira todos los números a la vez, así que puede notar combinaciones extrañas.

**3. Agente de decisión y mitigación.** No aprende, razona. Junta las alertas de los otros dos con unas reglas (servidor no autorizado, rutas sospechosas, paquetes inválidos, ráfaga de solicitudes...) y suma sus pesos. Con 4 puntos o más confirma el ataque; con 2, lo deja en observación. Ninguna regla sola alcanza los 4, así que siempre hacen falta dos evidencias antes de cortar la red. Cuando confirma, activa un kill switch, bloquea al atacante y restaura las rutas buenas.

Por defecto todo corre en **simulacro**: solo anota los comandos que ejecutaría. Para que los ejecute de verdad hay que usar `--enforce` como root.

Los agentes se probaron en seis escenarios: tráfico normal (**E1**), agotamiento de direcciones (**E2**), servidor falso (**E3**), servidor falso con las rutas de TunnelVision (**E4**), paquetes inválidos (**E5**) y todos mezclados (**E6**).

## Cómo correrlo

### Opción 1: prueba rápida, sin máquinas virtuales

Necesitas Linux, macOS o Windows con WSL, y Python 3.10 o más reciente. No toca tu red.

```bash
git clone https://github.com/malorac/ProyectoRedesDHCP.git
cd ProyectoRedesDHCP
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

python -m dhcpdefense.generator --build-dataset data/sintetico
python -m dhcpdefense.orchestrator train --events data/sintetico/train_E1.jsonl \
       --val data/sintetico/val_E1.jsonl --models models
python -m dhcpdefense.orchestrator run --models models --out runs/E4 \
       --replay data/sintetico/test_E4.jsonl --speed 0
python -m dhcpdefense.evaluate runs/E4
```

Eso genera tráfico de prueba, entrena los agentes, les pasa un ataque E4 y muestra si lo detectaron y en cuánto tiempo. Las decisiones del tercer agente, con sus reglas y su puntuación, quedan en `runs/E4/decisions.jsonl`.

### Opción 2: el laboratorio completo con las .ova

Para ver el ataque TunnelVision de verdad. Necesitas VirtualBox 7, unos 4 GB de RAM libres y 15 GB de disco.

1. Descarga las tres `.ova` de [Releases](https://github.com/malorac/ProyectoRedesDHCP/releases/latest).
2. Impórtalas conservando las MAC (en Windows, desde Git Bash):
   ```bash
   VBoxManage import dhcp-vm1.ova --vsys 0 --vmname dhcp-vm1 --options keepallmacs
   VBoxManage import dhcp-vm2.ova --vsys 0 --vmname dhcp-vm2 --options keepallmacs
   VBoxManage import dhcp-vm3.ova --vsys 0 --vmname dhcp-vm3 --options keepallmacs
   VBoxManage modifyvm dhcp-vm2 --nicpromisc1 allow-all
   ```
   Si después las máquinas no se ven entre sí, revisa en VirtualBox que el adaptador 1 de las tres esté en la red interna `dhcpnet`.
3. Enciéndelas en orden y entra con usuario `lab` y contraseña `lab`. En la VM1 ejecuta `~/vm1-up.sh` y en la VM2 `~/demo/subir.sh`, que debe terminar diciendo `dev wg0`.
4. **Ver el ataque:**
   - En la VM1, `sudo systemctl stop dnsmasq`.
   - En la VM3, `sudo dnsmasq -C ~/dnsmasq-e4.conf --no-daemon`.
   - En la VM2, `~/demo/renovar.sh`.

   El tráfico se va hacia la VM3 aunque la VPN aparezca conectada.
5. **Ver a los agentes:**
   - Detén el dnsmasq de la VM3 con Ctrl+C.
   - En la VM2, limpia las rutas: `sudo ip route del 0.0.0.0/1; sudo ip route del 128.0.0.0/1`.
   - Arranca el agente en la VM2:
     ```bash
     cd ~/dhcp-defense-lab
     sudo .venv/bin/python -m dhcpdefense.orchestrator run --config configs/defense.json \
          --models models --out runs/demo --live --enforce --duration 180
     ```
   - En otra terminal de la VM2, abre `~/demo/ver.sh runs/demo`.
   - Vuelve a encender el dnsmasq falso en la VM3 y renueva en la VM2.
6. **Para dejar todo como estaba:**
   - En la VM2, `sudo .venv/bin/python -m dhcpdefense.orchestrator reset --enforce`.
   - En la VM1, `sudo systemctl start dnsmasq`.
   - En la VM2, `~/demo/renovar.sh`.

> El agente detecta el ataque, pero a veces las rutas falsas vuelven a aparecer: el cliente DHCP las instala unos segundos después de que el agente actúa. Es una limitación conocida del proyecto, y lo que la contiene es el kill switch.

### Opción 3: armarlo desde cero

Crea las tres máquinas con `scripts/vbox_crear_laboratorio.sh`, instala Debian 13 en cada una y configura dnsmasq, WireGuard y nftables con los archivos de `configs/`; cada uno dice al principio en qué máquina va y cómo se aplica. Toma un par de horas, así que, si solo quieres verlo funcionar, es más fácil usar las `.ova`.

## Las máquinas virtuales

| Archivo | Papel |
|---|---|
| `dhcp-vm1.ova` | Servidor DHCP legítimo y extremo de la VPN |
| `dhcp-vm2.ova` | Equipo protegido, donde corren los agentes |
| `dhcp-vm3.ova` | Atacante de prueba |

Todas tienen Debian 13 y van en una red interna sin salida a internet. Las claves de WireGuard que traen son públicas y solo sirven para este laboratorio.

## Qué hay en el repositorio

- `dhcpdefense/`: el código. Los tres agentes están en `monitor_agent.py`, `anomaly_agent.py` y `decision_agent.py`, la mitigación en `mitigation.py` y todo se une en `orchestrator.py`.
- `configs/`: configuración del sistema, dnsmasq, WireGuard y nftables.
- `scripts/`: creación de las máquinas y ejecución de los escenarios.
- `tests/`: pruebas automáticas (`python -m unittest`).

## Límites

Solo cubre DHCP para IPv4, los modelos se entrenaron casi solo con tráfico sintético, y se probó con Debian 13 y su cliente DHCP (dhcpcd).

---

Proyecto de Redes de Computadores, 2026. Para el código y la redacción se usó Claude como asistente.
