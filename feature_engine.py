"""
feature_engine.py — Cálculo del vector de 18 características (Tabla III).

Recibe una lista de paquetes Scapy de UNA ventana temporal y devuelve el
diccionario de las 18 features en el orden de config.FEATURES. Es el mismo motor
que usan el generador del dataset y el detector en vivo, de modo que el modelo ve
en producción exactamente las mismas características con que fue entrenado.
"""
from __future__ import annotations

import math
import os
import sys
from collections import defaultdict

from scapy.layers.l2 import ARP, Ether
from scapy.layers.inet import IP, ICMP, TCP

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import config

TCP_SYN = 0x02
TCP_RST = 0x04
TCP_ACK = 0x10


def shannon_entropy(counts) -> float:
    """H(X) = -Σ p(x_i)·log2 p(x_i). Alta entropía en IP/puerto origen = spoofing."""
    total = sum(counts)
    if total <= 0:
        return 0.0
    h = 0.0
    for c in counts:
        if c > 0:
            p = c / total
            h -= p * math.log2(p)
    return h


def compute_features(packets: list, window_duration: float = config.WINDOW) -> dict:
    pkt_count = len(packets)
    byte_count = 0
    timestamps = []

    arp_pkt_count = arp_reply_count = 0
    ip_to_macs = defaultdict(set)

    icmp_req_count = icmp_reply_count = 0
    src_ip_counter = defaultdict(int)

    tcp_syn_count = tcp_ack_count = tcp_synack_count = tcp_rst_count = 0
    src_port_counter = defaultdict(int)

    for pkt in packets:
        byte_count += len(pkt)
        try:
            timestamps.append(float(pkt.time))
        except Exception:
            pass

        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            arp_pkt_count += 1
            if arp.op == 2:
                arp_reply_count += 1
            if arp.psrc and arp.hwsrc:
                ip_to_macs[arp.psrc].add(arp.hwsrc)

        if pkt.haslayer(IP):
            src_ip_counter[pkt[IP].src] += 1
            if pkt.haslayer(ICMP):
                t = pkt[ICMP].type
                if t == 8:
                    icmp_req_count += 1
                elif t == 0:
                    icmp_reply_count += 1

        if pkt.haslayer(TCP):
            flags = int(pkt[TCP].flags)
            is_syn = bool(flags & TCP_SYN)
            is_ack = bool(flags & TCP_ACK)
            if is_syn and not is_ack:
                tcp_syn_count += 1
            if is_ack:
                tcp_ack_count += 1
            if is_syn and is_ack:
                tcp_synack_count += 1
            if flags & TCP_RST:
                tcp_rst_count += 1
            src_port_counter[pkt[TCP].sport] += 1

    timestamps.sort()
    iats = [timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps))]
    if iats:
        iat_mean = sum(iats) / len(iats)
        iat_min = min(iats)
        iat_std = math.sqrt(sum((x - iat_mean) ** 2 for x in iats) / len(iats))
    else:
        iat_mean = iat_std = iat_min = 0.0

    dur = window_duration if window_duration > 0 else 1.0
    feats = {
        "pkt_count": pkt_count,
        "byte_count": byte_count,
        "pps_rate": pkt_count / dur,
        "bps_rate": (byte_count * 8) / dur,
        "iat_mean": iat_mean,
        "iat_std": iat_std,
        "iat_min": iat_min,
        "arp_pkt_count": arp_pkt_count,
        "arp_reply_ratio": arp_reply_count / arp_pkt_count if arp_pkt_count else 0.0,
        "mac_per_ip_max": max((len(m) for m in ip_to_macs.values()), default=0),
        "icmp_req_count": icmp_req_count,
        "icmp_req_reply_ratio": icmp_req_count / max(icmp_reply_count, 1),
        "src_ip_entropy": shannon_entropy(src_ip_counter.values()),
        "tcp_syn_count": tcp_syn_count,
        "tcp_ack_count": tcp_ack_count,
        "syn_ack_ratio": tcp_syn_count / max(tcp_synack_count, 1),
        "tcp_rst_count": tcp_rst_count,
        "src_port_entropy": shannon_entropy(src_port_counter.values()),
    }
    return {name: feats[name] for name in config.FEATURES}


def attacker_identity(packets: list):
    """
    Identifica al atacante de forma robusta.

    Devuelve (mac, ip):
      · `mac` = la MAC de origen que MÁS paquetes envía en la ventana. En un
        ataque, el atacante domina el tráfico, así que esta es su MAC. Es el
        identificador fiable para ARP Spoofing (capa 2) y para TCP SYN Flood con
        IP de origen falsificada (caso borde de la Sección V-C).
      · `ip`  = la IP de origen dominante ENTRE los paquetes de esa MAC, pero solo
        si una sola IP concentra la mayoría (> 50 %). Así, en un ICMP Flood con IP
        real se devuelve la IP del atacante; en un SYN Flood con IP aleatorizada se
        devuelve None (no tiene sentido bloquear IPs falsas).

    Nunca devuelve la IP de la víctima suplantada: así no se bloquea al cliente
    legítimo por error.
    """
    mac_counter = defaultdict(int)
    for pkt in packets:
        if pkt.haslayer(Ether):
            mac_counter[pkt[Ether].src] += 1
    if not mac_counter:
        return None, None
    mac = max(mac_counter, key=mac_counter.get)

    ip_counter = defaultdict(int)
    for pkt in packets:
        if pkt.haslayer(Ether) and pkt[Ether].src == mac and pkt.haslayer(IP):
            ip_counter[pkt[IP].src] += 1
    if ip_counter:
        top_ip = max(ip_counter, key=ip_counter.get)
        frac = ip_counter[top_ip] / sum(ip_counter.values())
        ip = top_ip if frac > 0.5 else None   # None si las IPs están dispersas (spoofing)
    else:
        ip = None
    return mac, ip
