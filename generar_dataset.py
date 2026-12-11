#!/usr/bin/env python3
"""
generar_dataset.py — Síntesis del tráfico y construcción del dataset (una máquina).

Sustituye al laboratorio de 3 VMs: en lugar de inyectar paquetes por una red real,
CONSTRUYE en memoria los paquetes de cada escenario (E0–E3) a nivel de bit, ventana
por ventana, y los pasa por el mismo motor de 18 características. El resultado es el
mismo CSV etiquetado que alimenta a CRISP-DM.

Para que las métricas sean realistas (y no un 100 % sospechoso en la defensa), se
añade jitter en las tasas, algo de tráfico de fondo benigno dentro de las ventanas
de ataque y unos pocos "casos borde" de baja tasa (como discute la Sección V-C del
documento). También guarda un PCAP de ejemplo por cada clase para abrir en Wireshark.

Uso:
    python3 generar_dataset.py                 # dataset rápido (~240 ventanas)
    python3 generar_dataset.py --escala 2.0    # más paquetes por ventana
    python3 generar_dataset.py --replicas 8    # más sesiones
"""
from __future__ import annotations

import argparse
import csv
import os
import random
import sys

from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet import IP, ICMP, TCP
from scapy.utils import wrpcap

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import config
from feature_engine import compute_features

V_IP, V_MAC = config.NODES["VM1"]["ip"], config.NODES["VM1"]["mac"]
C_IP, C_MAC = config.NODES["VM2"]["ip"], config.NODES["VM2"]["mac"]
A_IP, A_MAC = config.NODES["VM3"]["ip"], config.NODES["VM3"]["mac"]


def _spread(pkts, t0, dur):
    """Reparte marcas de tiempo a lo largo de la ventana (con jitter)."""
    random.shuffle(pkts)
    n = max(len(pkts), 1)
    for i, p in enumerate(pkts):
        p.time = t0 + (i + random.random()) * (dur / n)
    return pkts


def _benign_core(n_http):
    """n_http handshakes HTTP completos + algo de ICMP eco/respuesta + ARP normal."""
    pk = []
    for _ in range(n_http):
        sp = random.randint(20000, 60000)
        pk.append(Ether(src=C_MAC, dst=V_MAC) / IP(src=C_IP, dst=V_IP) / TCP(sport=sp, dport=80, flags="S"))
        pk.append(Ether(src=V_MAC, dst=C_MAC) / IP(src=V_IP, dst=C_IP) / TCP(sport=80, dport=sp, flags="SA"))
        pk.append(Ether(src=C_MAC, dst=V_MAC) / IP(src=C_IP, dst=V_IP) / TCP(sport=sp, dport=80, flags="A"))
    for _ in range(max(1, n_http // 8)):
        pk.append(Ether(src=C_MAC, dst=V_MAC) / IP(src=C_IP, dst=V_IP) / ICMP(type=8) / b"ping")
        pk.append(Ether(src=V_MAC, dst=C_MAC) / IP(src=V_IP, dst=C_IP) / ICMP(type=0) / b"ping")
    for _ in range(random.randint(0, 3)):  # ARP request legítimo (op=1, una sola MAC)
        pk.append(Ether(src=C_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=C_IP, hwsrc=C_MAC, pdst=V_IP))
    return pk


# ---------------------------------------------------------------------------
# Ventanas por clase
# ---------------------------------------------------------------------------
def window_normal(t0, dur, rate):
    return _spread(_benign_core(rate), t0, dur)


def window_arp(t0, dur, rate):
    pk = []
    # El atacante inunda respuestas ARP gratuitas (op=2) reclamando la IP del cliente
    for _ in range(rate):
        pk.append(Ether(src=A_MAC, dst="ff:ff:ff:ff:ff:ff")
                  / ARP(op=2, psrc=C_IP, hwsrc=A_MAC, pdst=V_IP))
    # El cliente real también anuncia su IP con su MAC legítima -> 1 IP con 2 MAC
    for _ in range(max(2, rate // 15)):
        pk.append(Ether(src=C_MAC, dst="ff:ff:ff:ff:ff:ff")
                  / ARP(op=2, psrc=C_IP, hwsrc=C_MAC, pdst=V_IP))
    pk += _benign_core(max(3, rate // 10))   # tráfico de fondo
    return _spread(pk, t0, dur)


def window_icmp(t0, dur, rate):
    pk = [Ether(src=A_MAC, dst=V_MAC) / IP(src=A_IP, dst=V_IP) / ICMP(type=8) / (b"X" * 64)
          for _ in range(rate)]
    pk += _benign_core(max(3, rate // 12))
    return _spread(pk, t0, dur)


def window_syn(t0, dur, rate):
    pk = []
    for _ in range(rate):
        src = f"{random.randint(11,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
        pk.append(Ether(src=A_MAC, dst=V_MAC) / IP(src=src, dst=V_IP)
                  / TCP(sport=random.randint(1024, 65535), dport=80, flags="S"))
    pk += _benign_core(max(3, rate // 12))
    return _spread(pk, t0, dur)


GENERATORS = {0: window_normal, 1: window_arp, 2: window_icmp, 3: window_syn}

# Tasas base por clase e intensidad (baja / media / alta). Escaladas por --escala.
BASE_RATES = {
    0: [40, 60, 90],       # handshakes HTTP benignos
    1: [60, 220, 520],     # respuestas ARP gratuitas
    2: [90, 420, 900],     # Echo Request ICMP
    3: [90, 420, 900],     # SYN
}


def build(replicas, escala, windows_per_session):
    rows = []
    examples = {}
    session = 0
    for label, gen in GENERATORS.items():
        for intensity in range(3):            # baja / media / alta
            base = int(BASE_RATES[label][intensity] * escala)
            for r in range(replicas):
                session += 1
                sid = f"{config.CLASSES[label]}_i{intensity}_r{r}"
                for w in range(windows_per_session):
                    rate = max(5, int(base * random.uniform(0.75, 1.25)))
                    # Caso borde (~10 %): ataque de muy baja tasa, se diluye en el fondo
                    if label != 0 and random.random() < 0.10:
                        rate = max(5, int(base * 0.15))
                    pkts = gen(1000.0 + w, config.WINDOW, rate)
                    feats = compute_features(pkts, config.WINDOW)
                    rows.append([feats[f] for f in config.FEATURES] + [label, sid, config.WINDOW])
                    # Guardar un PCAP de ejemplo (ventana media de cada clase)
                    if label not in examples and intensity == 1 and w == 0:
                        examples[label] = pkts
    return rows, examples


def main():
    p = argparse.ArgumentParser(description="Genera el dataset sintético de 18 features.")
    p.add_argument("--replicas", type=int, default=5)
    p.add_argument("--escala", type=float, default=1.0,
                   help="Multiplica los paquetes por ventana (más realismo, más lento).")
    p.add_argument("--ventanas", type=int, default=4,
                   help="Ventanas por sesión (bloque).")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--out", default=config.DATASET_PATH)
    args = p.parse_args()

    random.seed(args.seed)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    os.makedirs(config.PCAP_DIR, exist_ok=True)

    print(f"[gen] Sintetizando tráfico (replicas={args.replicas}, "
          f"escala={args.escala}, ventanas/sesión={args.ventanas})...")
    rows, examples = build(args.replicas, args.escala, args.ventanas)

    with open(args.out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(config.FEATURES + ["label", "session_id", "window_s"])
        w.writerows(rows)

    for label, pkts in examples.items():
        path = os.path.join(config.PCAP_DIR, f"{config.CLASSES[label]}.pcap")
        wrpcap(path, pkts)

    dist = {config.CLASSES[k]: sum(1 for r in rows if r[-3] == k) for k in config.CLASSES}
    print(f"[gen] {len(rows)} ventanas escritas -> {args.out}")
    print(f"[gen] Distribución de clases: {dist}")
    print(f"[gen] PCAPs de ejemplo (para Wireshark) -> {config.PCAP_DIR}/")


if __name__ == "__main__":
    main()
