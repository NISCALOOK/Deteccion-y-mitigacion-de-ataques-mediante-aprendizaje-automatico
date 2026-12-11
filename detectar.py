#!/usr/bin/env python3
"""
detectar.py — Fase 6 de CRISP-DM: Despliegue / detección en tiempo real (una máquina).

Simula el demonio IDS/IPS operando en vivo: genera una secuencia de ventanas (una
por segundo), cada una con tráfico normal o de ataque, y para cada ventana:
  1. calcula las 18 características,
  2. las escala con el RobustScaler entrenado,
  3. evalúa predict_proba() del modelo,
  4. si una clase maliciosa supera θ = 0.88, decide bloquear el origen e inserta la
     regla en nftables (comando real con --apply; en seco por defecto).

Cada decisión se registra en artifacts/ids_events.jsonl.

Uso:
    python3 detectar.py                  # demo en seco (imprime los comandos nft)
    sudo python3 detectar.py --apply     # aplica de verdad las reglas en nftables (Linux)
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone

import joblib
import numpy as np

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import config
from feature_engine import compute_features, attacker_identity
import generar_dataset as gen

# Guion de la "transmisión en vivo": qué ocurre en cada segundo
TIMELINE = [
    (0, "media"), (0, "media"),            # tráfico normal
    (1, "alta"),                           # ARP spoofing
    (0, "media"),
    (2, "alta"), (2, "alta"),              # ICMP flood
    (0, "media"),
    (3, "alta"), (3, "alta"), (3, "alta"), # TCP SYN flood
    (0, "media"), (0, "media"),            # vuelve a la normalidad
]
INTENSITY = {"baja": 0, "media": 1, "alta": 2}


class Mitigator:
    def __init__(self, apply_rules):
        self.apply = apply_rules
        self.active = set()

    def _run(self, set_name, value):
        cmd = ["nft", "add", "element", "inet", config.NFT_TABLE,
               set_name, "{", value, "}"]
        self.active.add(value)
        if not self.apply:
            return f"[SECO] {' '.join(cmd)}"
        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
            return f"[APLICADO] {value} -> {set_name}"
        except FileNotFoundError:
            return "[ERROR] 'nft' no está instalado (solo Linux)."
        except subprocess.CalledProcessError as e:
            return f"[ERROR] nft: {e.stderr.strip()} (¿cargaste ids_guard.nft?)"

    def block_ip(self, ip):
        return self._run(config.NFT_SET, ip)

    def block_mac(self, mac):
        return self._run(config.NFT_SET_MAC, mac)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true",
                    help="Aplica las reglas nftables de verdad (requiere Linux + sudo).")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()

    for path in (config.MODEL_PATH, config.SCALER_PATH):
        if not os.path.exists(path):
            sys.exit(f"[ERROR] Falta {path}. Corre primero: python3 entrenar.py")

    import random
    random.seed(args.seed)
    model = joblib.load(config.MODEL_PATH)
    scaler = joblib.load(config.SCALER_PATH)
    mit = Mitigator(args.apply)
    os.makedirs(os.path.dirname(config.LOG_PATH), exist_ok=True)
    logf = open(config.LOG_PATH, "w")

    generators = {0: gen.window_normal, 1: gen.window_arp,
                  2: gen.window_icmp, 3: gen.window_syn}

    print(f"=== IDS/IPS en vivo (θ={config.DECISION_THRESHOLD}, "
          f"{'APLICANDO nftables' if args.apply else 'modo seco'}) ===\n")
    print(f"{'t':>4}  {'Predicción':<15}{'conf':>7}  Acción")
    print("-" * 62)

    for sec, (label, inten) in enumerate(TIMELINE, start=1):
        base = gen.BASE_RATES[label][INTENSITY[inten]]
        rate = max(5, int(base * random.uniform(0.8, 1.2)))
        pkts = generators[label](1000.0 + sec, config.WINDOW, rate)

        feats = compute_features(pkts, config.WINDOW)
        x = scaler.transform(np.array([[feats[f] for f in config.FEATURES]], float))
        proba = model.predict_proba(x)[0]
        pred = int(np.argmax(proba)); conf = float(proba[pred])

        action = "—"
        blocked = None
        if pred in config.MALICIOUS_LABELS and conf >= config.DECISION_THRESHOLD:
            mac, ip = attacker_identity(pkts)
            # ICMP Flood -> IP real del atacante ; ARP / SYN -> MAC (capa 2)
            if pred == 2 and ip:
                msg = mit.block_ip(ip)
                action = f"BLOQUEAR IP {ip}  {msg}"
                blocked = ip
            elif mac:
                msg = mit.block_mac(mac)
                action = f"BLOQUEAR MAC {mac}  {msg}"
                blocked = mac
        name = config.CLASSES[pred]
        marker = "⚠ " if pred != 0 else "  "
        print(f"{sec:>4}  {marker}{name:<13}{conf:>7.3f}  {action}")

        logf.write(json.dumps({
            "ts": datetime.now(timezone.utc).isoformat(), "second": sec,
            "pred": name, "confidence": round(conf, 4),
            "proba": {config.CLASSES[k]: round(float(p), 4) for k, p in enumerate(proba)},
            "blocked_ip": blocked,
        }) + "\n")
        time.sleep(0.15)  # ritmo visual; no afecta el resultado

    logf.close()
    print("-" * 62)
    print(f"Direcciones en cuarentena: {sorted(mit.active) or 'ninguna'}")
    print(f"Log detallado -> {config.LOG_PATH}")
    if args.apply:
        print("\nVerifica con:  sudo nft list set inet ids_guard blacklist_ipv4")


if __name__ == "__main__":
    main()
