#!/usr/bin/env bash
# ejecutar_todo.sh — Corre el proyecto completo con UN solo comando.
#   1) genera el dataset sintético   2) entrena y evalúa   3) demo de detección en vivo
#
# Uso:  bash ejecutar_todo.sh
set -e
cd "$(dirname "$0")"

echo "==> [1/3] Generando el dataset sintético..."
python3 generar_dataset.py

echo ""
echo "==> [2/3] Entrenando y evaluando los modelos (CRISP-DM)..."
python3 entrenar.py

echo ""
echo "==> [3/3] Detección en tiempo real (demo)..."
python3 detectar.py

echo ""
echo "==> Listo. Revisa artifacts/ (modelo, dataset, log y PCAPs de ejemplo)."
