#!/usr/bin/env bash
# Ejecuta N repeticiones de cada escenario sobre la VM2 en tiempo real (velocidad 1) y guarda cada
# ejecución en runs/<escenario>_rNN. Las semillas cambian en cada repetición.
# Uso: ./scripts/ejecutar_escenarios.sh [repeticiones] [archivo_config] [--enforce]
set -euo pipefail
N="${1:-20}"; CFG="${2:-configs/defense.json}"; EXTRA="${3:-}"
mkdir -p data/rep runs
for sc in E1 E2 E3 E4 E5 E6; do
  dur=60; [ "$sc" = "E6" ] && dur=125; [ "$sc" = "E1" ] && dur=300
  for i in $(seq 1 "$N"); do
    tag=$(printf "%s_r%02d" "$sc" "$i")
    python3 -m dhcpdefense.generator --scenario "$sc" --duration "$dur" --seed $((100 + i)) \
        --attack-start 20 --attack-end $((dur - 10)) --out "data/rep/$tag.jsonl" >/dev/null
    python3 -m dhcpdefense.orchestrator run --config "$CFG" --models models --out "runs/$tag" \
        --replay "data/rep/$tag.jsonl" --speed 1 $EXTRA >/dev/null
    echo "terminada $tag"
  done
done
python3 -m dhcpdefense.evaluate runs/E*_r* --out resultados
