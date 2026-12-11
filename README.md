# IDS/IPS con Machine Learning
Este proyecto implementa un sistema de detección y mitigación automatizada en tiempo real de ataques a protocolos de red fundamentales: ARP Spoofing (capa 2), ICMP Flood (capa 3) y TCP SYN Flood (capa 4). Estos protocolos carecen de autenticación nativa, lo que los hace vulnerables a la suplantación de identidad y al agotamiento de recursos; cuando son explotados, un cliente legítimo sufre caídas severas de servicio (alta latencia, pérdida de paquetes y, en el peor caso, interrupción total).

La propuesta combina generación de tráfico con Scapy, la extracción de un vector de 18 características estadísticas, temporales y de entropía sobre ventanas de observación, y el entrenamiento de clasificadores supervisados (Random Forest, XGBoost y Perceptrón Multicapa) bajo la metodología CRISP-DM. El modelo seleccionado clasifica cada ventana de tráfico y, cuando la probabilidad de ataque supera un umbral calibrado, pone al atacante en cuarentena de forma dinámica mediante nftables —por dirección IP o por MAC según el vector—, con expiración automática para evitar bloqueos permanentes ante falsos positivos.

El sistema está pensado para ejecutarse en un entorno de laboratorio aislado con fines educativos y de investigación defensiva. Todo el flujo —generación de datos, entrenamiento, evaluación y detección en vivo— se ejecuta con un solo comando, y reporta las métricas clave de clasificación (F1-Score, tasa de falsos positivos, latencia de inferencia) y de recuperación de la calidad de servicio.

---

## Cómo ejecutarlo

### Opción A — Lo más fácil: un solo comando
En una terminal de Ubuntu (o cualquier Linux), dentro de la carpeta del proyecto:

```bash
pip3 install -r requirements.txt
bash ejecutar_todo.sh
```

Eso genera el dataset, entrena los modelos y muestra la demo de detección en vivo.

### Opción B — Paso a paso (ideal para explicar en la exposición)
```bash
python3 generar_dataset.py     # 1. Sintetiza el tráfico -> dataset de 18 features
python3 entrenar.py            # 2. Entrena y evalúa (CRISP-DM) -> Tabla VI + modelo
python3 detectar.py            # 3. Detección en tiempo real + mitigación (modo seco)
```

### ¿Necesito una máquina virtual?
- **No es obligatoria.** Los tres scripts son Python puro y corren en Windows, Mac
  o Linux con solo tener Python 3.10+. Si tu profesor pide "entorno Linux", una
  **sola VM Ubuntu** en VirtualBox es más que suficiente — no necesitas tres.
- La **mitigación real** con nftables (el paso de bloqueo de verdad) sí requiere
  **Linux con sudo**, y es opcional:

```bash
sudo nft -f ids_guard.nft              # carga la tabla de bloqueo (una vez)
sudo python3 detectar.py --apply       # ahora los bloqueos se aplican de verdad
sudo nft list set inet ids_guard blacklist_mac   # verifica el atacante en cuarentena
```

En Windows o sin sudo, `detectar.py` corre en **modo seco**: muestra el comando
`nft` exacto que ejecutaría, sin necesitar el cortafuegos.

---

## Qué hace cada archivo (y su relación con el documento)

| Archivo               | Qué hace                                                   | Sección del artículo |
|-----------------------|------------------------------------------------------------|----------------------|
| `config.py`           | Topología, las 18 features, clases, umbral θ = 0.88        | III-A, III-B         |
| `feature_engine.py`   | Calcula las 18 características por ventana (Tabla III)      | III-B, Fase 3        |
| `generar_dataset.py`  | Sintetiza el tráfico E0–E3 y arma el dataset etiquetado    | III-A, IV-B (Listado 1) |
| `entrenar.py`         | CRISP-DM: entrena RF/XGBoost/MLP, métricas (Tabla VI)      | III-B, V-A           |
| `detectar.py`         | Clasifica en vivo y decide el bloqueo (θ)                  | IV-C, Fase 6         |
| `ids_guard.nft`       | Reglas de cuarentena en nftables (por IP y por MAC)        | IV-C (Listado 2)     |
| `ejecutar_todo.sh`    | Corre las 3 fases con un comando                           | —                    |

## Resultado esperado

**Entrenamiento** (`entrenar.py`) imprime la comparación de los 3 modelos y
selecciona XGBoost, igual que el artículo (los árboles superan al MLP):

```
Modelo                Accuracy  Precision   Recall  F1-Macro      FPR   Inf(ms)
Random Forest          100.00%      1.000    1.000     1.000    0.00%     0.93
MLP (64-32 ReLU)        97.92%      0.981    0.979     0.979    0.00%     0.01
XGBoost                100.00%      1.000    1.000     1.000    0.00%     0.03
```

**Detección** (`detectar.py`) muestra una línea de tiempo donde cada ataque se
detecta y el atacante (VM3) entra en cuarentena, bloqueado por **MAC** en ARP y SYN
(porque falsean la IP) y por **IP** en ICMP:

```
   3  ⚠ ARP_Spoof      0.973  BLOQUEAR MAC 08:00:27:00:00:30
   5  ⚠ ICMP_Flood     0.987  BLOQUEAR IP 192.168.56.30
   8  ⚠ TCP_SYN_Flood  0.986  BLOQUEAR MAC 08:00:27:00:00:30
```

## Extras para la exposición

- `artifacts/ejemplos_pcap/` contiene un PCAP por cada ataque: ábrelos en
  **Wireshark** para mostrar el tráfico real a nivel de paquete.
- `artifacts/ids_events.jsonl` es el registro de cada decisión con sus
  probabilidades, útil para explicar cómo actúa el umbral θ.
- Para un dataset más grande y realista: `python3 generar_dataset.py --escala 3 --replicas 8`.
