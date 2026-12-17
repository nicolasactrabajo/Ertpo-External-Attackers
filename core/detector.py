"""Clasificación explicable y scoring de mensajes sintéticos."""

from __future__ import annotations

import re

import numpy as np

from core.emulator import MODES

_MODE_TERMS = {
    "trojan": ("instalador", "puerta trasera", "programa"),
    "ransomware": ("rescate", "bloqueo", "cifrado", "archivos"),
    "spyware_adware": ("credenciales", "actividad", "publicidad", "cuenta"),
    "worm": ("reenviar", "contactos", "propagación", "cadena", "compártela", "compartirle"),
    "macro_program_virus": ("macro", "habilitar", "documento", "contenido"),
    "polymorphic": ("polimórfica", "variantes", "variante", "mutación"),
}
_ATTACHMENT_CATEGORY = {
    "exe_stub": "trojan", "archive_zip": "ransomware",
    "script_sim": "spyware_adware", "macro_doc": "macro_program_virus",
}


def _features(message: dict, url_metrics: dict) -> np.ndarray:
    text = f"{message.get('subject', '')} {message.get('body', '')}".lower()
    term_flags = [float(any(term in text for term in _MODE_TERMS.get(mode, ()))) for mode in MODES]
    attachment = message.get("attachment_profile", "none")
    attachment_flags = [float(attachment == name) for name in ("macro_doc", "exe_stub", "archive_zip", "script_sim")]
    url_flags = [
        float(url_metrics.get("url_count", 0)),
        float(url_metrics.get("direct_ip_count", 0)),
        float(url_metrics.get("shortener_count", 0)),
        float(url_metrics.get("unusual_tld_count", 0)),
        float(url_metrics.get("suspicious_param_count", 0)),
        float(url_metrics.get("variation_index", 0)),
    ]
    return np.asarray(term_flags + attachment_flags + url_flags, dtype=float)


def _model():
    try:
        from sklearn.ensemble import RandomForestClassifier

        rng = np.random.default_rng(17)
        samples, labels = [], []
        for mode_index, mode in enumerate(MODES):
            for _ in range(24):
                vector = np.zeros(len(MODES) + 10, dtype=float)
                vector[mode_index] = 1
                if mode == "trojan":
                    vector[len(MODES) + 1] = 1
                elif mode == "ransomware":
                    vector[len(MODES) + 2] = 1
                elif mode == "spyware_adware":
                    vector[len(MODES) + 3] = 1
                elif mode == "macro_program_virus":
                    vector[len(MODES)] = 1
                vector[-6:] = rng.random(6) * (0.25 if mode == "normal" else 0.8)
                vector += rng.random(vector.shape) * 0.08
                samples.append(vector)
                labels.append(mode)
        classifier = RandomForestClassifier(n_estimators=60, random_state=17, class_weight="balanced")
        classifier.fit(np.asarray(samples), np.asarray(labels))
        return classifier
    except ImportError:
        return None


_CLASSIFIER = _model()


def detect(message: dict, url_metrics: dict | None = None) -> dict:
    metrics = url_metrics or {"url_count": 0}
    text = f"{message.get('subject', '')} {message.get('body', '')}".lower()
    signals = []
    category_scores = {mode: 0.0 for mode in MODES}
    attachment = message.get("attachment_profile", "none")
    for mode, terms in _MODE_TERMS.items():
        hits = [term for term in terms if term in text]
        if hits:
            category_scores[mode] += min(0.65, 0.22 * len(hits))
            signals.append(f"Texto relacionado con {mode}: {', '.join(hits[:3])}.")
    if attachment in _ATTACHMENT_CATEGORY:
        category = _ATTACHMENT_CATEGORY[attachment]
        category_scores[category] += 0.45
        signals.append(f"Perfil de adjunto emulado: {attachment} (no es un archivo real).")
    url_risk = (
        18 * metrics.get("direct_ip_count", 0)
        + 14 * metrics.get("shortener_count", 0)
        + 12 * metrics.get("unusual_tld_count", 0)
        + 8 * metrics.get("suspicious_param_count", 0)
    )
    if metrics.get("url_count", 0):
        signals.append(f"Contiene {metrics['url_count']} enlace(s) para inspección estática.")
    if metrics.get("direct_ip_count", 0):
        signals.append("Se observó una dirección IP literal en un enlace.")
    if metrics.get("shortener_count", 0):
        signals.append("Se observó un acortador de URL conocido.")
    if metrics.get("unusual_tld_count", 0):
        signals.append("Se observó un TLD de la lista heurística inusual.")
    if metrics.get("suspicious_param_count", 0):
        signals.append("Se observaron parámetros de URL sensibles.")
    if metrics.get("variation_index", 0) > 0.5:
        category_scores["polymorphic"] += 0.35
        signals.append("La estructura de URL varía respecto a la referencia.")

    vector = _features(message, metrics)
    model_category, model_confidence = "normal", 0.5
    if _CLASSIFIER is not None:
        probabilities = _CLASSIFIER.predict_proba(vector.reshape(1, -1))[0]
        best = int(np.argmax(probabilities))
        model_category = str(_CLASSIFIER.classes_[best])
        model_confidence = float(probabilities[best])
    heuristic_category = max(category_scores, key=category_scores.get)
    if category_scores[heuristic_category] > 0:
        predicted = heuristic_category
        confidence = min(0.98, 0.55 + category_scores[heuristic_category] / 2)
    else:
        predicted = model_category if model_category == "normal" or model_confidence >= 0.8 else "normal"
        confidence = model_confidence if predicted == model_category else 1.0 - model_confidence

    text_risk = min(
        36,
        sum(bool(re.search(rf"\b{re.escape(term)}\b", text)) for terms in _MODE_TERMS.values() for term in terms) * 6,
    )
    attachment_risk = 22 if attachment != "none" else 0
    risk_score = int(min(100, max(0, text_risk + attachment_risk + url_risk)))
    if predicted != "normal":
        risk_score = max(25, risk_score)
    action = "block" if risk_score >= 80 else "quarantine" if risk_score >= 55 else "warn" if risk_score >= 25 else "allow"
    if not signals:
        signals.append("No se encontraron señales heurísticas destacables.")
    return {
        "risk_score": risk_score,
        "predicted_category": predicted,
        "confidence_score": round(float(confidence), 4),
        "action_taken": action,
        "signals_triggered": signals,
    }
