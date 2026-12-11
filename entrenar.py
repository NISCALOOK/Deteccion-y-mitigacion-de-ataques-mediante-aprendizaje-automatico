#!/usr/bin/env python3
"""
entrenar.py — Fases 4 y 5 de CRISP-DM: Modelado y Evaluación (versión de una máquina).

Entrena y compara Random Forest, XGBoost y MLP (64-32 ReLU) sobre el dataset de
18 características, con partición por bloques de sesión (70/15/15) para evitar fuga
de datos y RobustScaler ajustado solo sobre entrenamiento. Imprime la Tabla VI,
verifica las metas OE3 y guarda el modelo seleccionado para el detector.

Uso:
    python3 entrenar.py
"""
from __future__ import annotations

import argparse
import os
import sys
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit, StratifiedKFold, cross_val_score
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import RobustScaler
from sklearn.utils.class_weight import compute_sample_weight
from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                             f1_score, confusion_matrix, classification_report)

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import config

try:
    from xgboost import XGBClassifier
    HAVE_XGB = True
except ImportError:
    HAVE_XGB = False
    print("[aviso] xgboost no instalado; se omite ese modelo.")


def session_block_split(df, seed=42):
    """
    Partición 70/15/15 por BLOQUES DE SESIÓN y ESTRATIFICADA POR CLASE: dentro de
    cada clase se reparten sus sesiones completas, de modo que (a) ninguna sesión
    se divide entre train y test (sin fuga de datos) y (b) las 4 clases aparecen en
    los tres conjuntos.
    """
    import numpy as _np
    rng = _np.random.default_rng(seed)
    tr_s, val_s, te_s = [], [], []
    for label in df["label"].unique():
        sess = df[df["label"] == label]["session_id"].unique().tolist()
        rng.shuffle(sess)
        n = len(sess)
        n_tr = max(1, int(round(n * 0.70)))
        n_val = max(1, int(round(n * 0.15))) if n - n_tr >= 2 else 0
        tr_s += sess[:n_tr]
        val_s += sess[n_tr:n_tr + n_val]
        te_s += sess[n_tr + n_val:]

    def pick(sessions):
        m = df[df["session_id"].isin(sessions)]
        return m[config.FEATURES].values, m["label"].values

    X_tr, y_tr = pick(tr_s)
    X_val, y_val = pick(val_s)
    X_te, y_te = pick(te_s)
    return X_tr, y_tr, X_val, y_val, X_te, y_te


def fpr_legitimo(y_true, y_pred):
    """Fracción de ventanas Normales (0) clasificadas como ataque = clientes bloqueados por error."""
    mask = (y_true == 0)
    n = int(mask.sum())
    return (int(((y_pred != 0) & mask).sum()) / n) if n else 0.0


def evaluate(model, X, y):
    t0 = time.perf_counter()
    yp = model.predict(X)
    inf_ms = (time.perf_counter() - t0) / max(len(X), 1) * 1000
    return {"accuracy": accuracy_score(y, yp),
            "precision": precision_score(y, yp, average="macro", zero_division=0),
            "recall": recall_score(y, yp, average="macro", zero_division=0),
            "f1_macro": f1_score(y, yp, average="macro", zero_division=0),
            "fpr": fpr_legitimo(y, yp), "inf_ms": inf_ms, "y_pred": yp}


def build_models():
    m = {"Random Forest": RandomForestClassifier(n_estimators=200, class_weight="balanced",
                                                  n_jobs=-1, random_state=42),
         "MLP (64-32 ReLU)": MLPClassifier(hidden_layer_sizes=(64, 32), activation="relu",
                                           max_iter=600, random_state=42)}
    if HAVE_XGB:
        m["XGBoost"] = XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1,
                                     subsample=0.9, colsample_bytree=0.9,
                                     objective="multi:softprob", num_class=len(config.CLASSES),
                                     importance_type="gain", eval_metric="mlogloss",
                                     random_state=42, n_jobs=-1)
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default=config.DATASET_PATH)
    args = ap.parse_args()

    if not os.path.exists(args.dataset):
        sys.exit(f"[ERROR] Falta {args.dataset}. Corre primero: python3 generar_dataset.py")

    df = pd.read_csv(args.dataset)
    print(f"[datos] {len(df)} ventanas | "
          f"{ {config.CLASSES[k]: int((df.label==k).sum()) for k in config.CLASSES} }")

    X_tr, y_tr, X_val, y_val, X_te, y_te = session_block_split(df)
    print(f"[split] train={len(X_tr)} val={len(X_val)} test={len(X_te)} (por sesiones)")

    scaler = RobustScaler().fit(X_tr)
    X_tr_s, X_te_s = scaler.transform(X_tr), scaler.transform(X_te)
    w = compute_sample_weight("balanced", y_tr)
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

    results, trained = {}, {}
    for name, model in build_models().items():
        try:
            cv = cross_val_score(model, X_tr_s, y_tr, cv=skf, scoring="f1_macro", n_jobs=-1).mean()
        except Exception:
            cv = float("nan")
        if name.startswith("MLP"):
            model.fit(X_tr_s, y_tr)
        else:
            model.fit(X_tr_s, y_tr, sample_weight=w)
        r = evaluate(model, X_te_s, y_te); r["cv_f1"] = cv
        results[name], trained[name] = r, model

    print("\n" + "=" * 92)
    print("TABLE VI — Desempeño de clasificadores (conjunto de prueba inédito)")
    print("=" * 92)
    print(f"{'Modelo':<20}{'Accuracy':>10}{'Precision':>11}{'Recall':>9}"
          f"{'F1-Macro':>10}{'FPR':>9}{'Inf(ms)':>10}")
    print("-" * 92)
    for n, r in results.items():
        print(f"{n:<20}{r['accuracy']*100:>9.2f}%{r['precision']:>11.3f}{r['recall']:>9.3f}"
              f"{r['f1_macro']:>10.3f}{r['fpr']*100:>8.2f}%{r['inf_ms']:>10.3f}")
    print("=" * 92)

    print("\nCumplimiento de metas (OE3: F1≥0.96, FPR≤1.5%, Inf<15ms):")
    for n, r in results.items():
        ok = (r["f1_macro"] >= config.TARGET_F1_MACRO and r["fpr"] <= config.MAX_FPR
              and r["inf_ms"] < config.MAX_INFERENCE_MS)
        print(f"  {'✓' if ok else '·'} {n}")

    selected = "XGBoost" if "XGBoost" in trained else max(results, key=lambda n: results[n]["f1_macro"])
    print(f"\n[seleccionado] {selected}")

    if selected == "XGBoost":
        imp = trained["XGBoost"].feature_importances_
        order = np.argsort(imp)[::-1]; total = imp.sum() or 1.0
        print("Top-4 variables por ganancia (Gain):")
        for i in order[:4]:
            print(f"    {config.FEATURES[i]:<22}{imp[i]/total*100:6.2f} %")
        print(f"    -> concentran el {imp[order[:4]].sum()/total*100:.1f} % de la ganancia.")

    yp = results[selected]["y_pred"]
    print("\nMatriz de confusión (filas=real, columnas=predicho):")
    print("        " + "".join(f"{config.CLASSES[k][:8]:>10}" for k in config.CLASSES))
    for k, row in zip(config.CLASSES, confusion_matrix(y_te, yp, labels=list(config.CLASSES))):
        print(f"{config.CLASSES[k][:8]:<8}" + "".join(f"{v:>10}" for v in row))
    print("\n" + classification_report(y_te, yp, labels=list(config.CLASSES),
          target_names=[config.CLASSES[k] for k in config.CLASSES], zero_division=0))

    os.makedirs(os.path.dirname(config.MODEL_PATH), exist_ok=True)
    joblib.dump(trained[selected], config.MODEL_PATH)
    joblib.dump(scaler, config.SCALER_PATH)
    print(f"[guardado] modelo -> {config.MODEL_PATH}\n[guardado] escalador -> {config.SCALER_PATH}")


if __name__ == "__main__":
    main()
