"""
config.py — Parámetros del sistema (versión de UNA sola máquina).

Misma esencia del proyecto original (18 características, 4 clases, umbral θ, etc.),
pero pensado para correr completo en un solo equipo o VM, sin montar la red de
3 nodos. Las IPs/MACs del laboratorio se conservan solo como ETIQUETAS dentro del
tráfico sintético, para mantener coherencia con el documento IEEE.
"""

# --- Identidades del laboratorio (solo etiquetas en el tráfico sintético) ---
NODES = {
    "VM1": {"ip": "192.168.56.10", "mac": "08:00:27:00:00:10"},  # Víctima / IDS
    "VM2": {"ip": "192.168.56.20", "mac": "08:00:27:00:00:20"},  # Cliente legítimo
    "VM3": {"ip": "192.168.56.30", "mac": "08:00:27:00:00:30"},  # Atacante
}
VICTIM_IP = NODES["VM1"]["ip"]
HTTP_PORT = 80

# --- Clases del problema multiclase (Fase 1 CRISP-DM) ---
CLASSES = {0: "Normal", 1: "ARP_Spoof", 2: "ICMP_Flood", 3: "TCP_SYN_Flood"}
MALICIOUS_LABELS = {1, 2, 3}

# --- Ventana temporal de análisis ---
WINDOW = 1.0  # Δt en segundos

# --- Vector de 18 características (Tabla III). El ORDEN es contractual. ---
FEATURES = [
    "pkt_count", "byte_count", "pps_rate", "bps_rate",
    "iat_mean", "iat_std", "iat_min",
    "arp_pkt_count", "arp_reply_ratio", "mac_per_ip_max",
    "icmp_req_count", "icmp_req_reply_ratio", "src_ip_entropy",
    "tcp_syn_count", "tcp_ack_count", "syn_ack_ratio", "tcp_rst_count",
    "src_port_entropy",
]
assert len(FEATURES) == 18

# --- Umbrales y metas (OE3) ---
DECISION_THRESHOLD = 0.88   # θ calibrado
TARGET_F1_MACRO = 0.96
MAX_FPR = 0.015
MAX_INFERENCE_MS = 15.0

# --- Mitigación nftables (opcional, solo Linux con --apply) ---
NFT_TABLE = "ids_guard"
NFT_SET = "blacklist_ipv4"      # bloqueo por IP (ICMP Flood con IP real)
NFT_SET_MAC = "blacklist_mac"   # bloqueo por MAC (ARP Spoofing y SYN Flood con IP falsa)
NFT_TIMEOUT = "60s"

# --- Rutas de artefactos ---
DATASET_PATH = "artifacts/dataset_features.csv"
MODEL_PATH = "artifacts/model_xgboost.joblib"
SCALER_PATH = "artifacts/scaler_robust.joblib"
LOG_PATH = "artifacts/ids_events.jsonl"
PCAP_DIR = "artifacts/ejemplos_pcap"
