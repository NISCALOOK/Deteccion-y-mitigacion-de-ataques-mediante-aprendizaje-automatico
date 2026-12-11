# IDS/IPS con Machine Learning — Versión de una sola máquina

Versión simplificada del proyecto *"Detección y Mitigación Automatizada de Ataques
ARP, ICMP y TCP mediante Aprendizaje Automático"*. Conserva **toda la esencia** del
documento IEEE (las 18 características, la metodología CRISP-DM, los 3 modelos y la
mitigación con nftables), pero corre **completo en un solo equipo**, sin montar el
laboratorio de 3 máquinas virtuales.

## La idea en una frase

En lugar de inyectar ataques por una red real entre 3 VMs (lo complicado), el
programa **sintetiza el tráfico de cada ataque paquete por paquete** y lo pasa por
el mismo pipeline de detección. Así aprendes y demuestras exactamente lo mismo,
pero sin configurar redes.

> **Nota de honestidad para la defensa:** como el tráfico es sintético (generado
> por software, no capturado de una red real), los números exactos salen de esa
> simulación. Lo que se reproduce fielmente del artículo es la **metodología**: las
> features, CRISP-DM, la comparación de modelos y la lógica de mitigación.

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
