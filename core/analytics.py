"""Consultas y exportaciones sobre los registros locales."""

from __future__ import annotations

import csv
import io
import json

import pandas as pd


CATEGORY_NAMES = {
    "normal": "Correo legítimo",
    "trojan": "Troyano",
    "ransomware": "Ransomware",
    "spyware_adware": "Spyware / Adware",
    "worm": "Gusano",
    "macro_program_virus": "Virus de macro",
    "polymorphic": "Variante polimórfica",
}

INCIDENT_PROFILES = {
    "trojan": {
        "level": 1,
        "name": "Troyano",
        "duration_seconds": 75,
        "summary": "Identifica el proceso y la conexión desconocidos; detén el proceso y bloquea el destino simulado.",
    },
    "ransomware": {
        "level": 2,
        "name": "Ransomware",
        "duration_seconds": 140,
        "summary": "Detén el cifrado ficticio, bloquea el destino asociado y recupera los archivos de prueba.",
    },
    "spyware_adware": {
        "level": 3,
        "name": "Spyware / Adware",
        "duration_seconds": 90,
        "summary": "Identifica la actividad de vigilancia simulada; detén el componente y bloquea su destino.",
    },
    "worm": {
        "level": 4,
        "name": "Gusano",
        "duration_seconds": 135,
        "summary": "Rastrea el origen de la propagación entre hosts ficticios, aísla el destino y detén el replicante.",
    },
    "macro_program_virus": {
        "level": 5,
        "name": "Virus de macro",
        "duration_seconds": 95,
        "summary": "Inspecciona la macro ficticia, pon el documento en cuarentena y verifica que no haya actividad.",
    },
    "polymorphic": {
        "level": 6,
        "name": "Variante polimórfica",
        "duration_seconds": 165,
        "summary": "Compara procesos y conexiones con indicadores variables; contiene todos los PIDs y destinos.",
    },
}


def _review_result(row: dict) -> dict:
    truth = str(row.get("ground_truth_label") or "normal")
    status = row.get("status")
    user_verdict = row.get("user_verdict")
    action = row.get("action_taken")
    unsafe_clicks = int(row.get("unsafe_clicks") or 0)
    compromised = bool(row.get("compromised_by_click")) or unsafe_clicks > 0

    if compromised:
        decision = "Hiciste clic en el enlace malicioso"
        correct = False
        reason = "Abriste un enlace inseguro y el mensaje quedó comprometido."
    elif truth == "normal":
        if user_verdict == "normal":
            decision = (
                "Cuarentena y liberación"
                if status == "released_from_quarantine"
                else "Marcado como normal"
            )
            correct = status not in {"blocked", "quarantined", "released_from_quarantine"}
            reason = (
                "Marcaste como amenaza un correo legítimo antes de liberarlo."
                if not correct and status == "released_from_quarantine"
                else "Bloqueaste o pusiste en cuarentena un correo legítimo."
                if not correct
                else "Identificaste correctamente el correo legítimo."
            )
        else:
            decision = (
                "Liberado de cuarentena"
                if status == "released_from_quarantine"
                else "Enviado a cuarentena"
                if status == "quarantined" or action == "quarantine"
                else "Bloqueado"
                if status == "blocked" or action == "block"
                else "Marcado como amenaza"
            )
            correct = False
            reason = (
                "Marcaste como amenaza un correo legítimo antes de liberarlo."
                if status == "released_from_quarantine"
                else "Bloqueaste o pusiste en cuarentena un correo legítimo."
                if status in {"blocked", "quarantined"} or action in {"block", "quarantine"}
                else "Clasificaste un correo legítimo como sospechoso."
            )
    elif status in {"blocked", "quarantined"} and user_verdict == "threat":
        decision = "Enviado a cuarentena" if status == "quarantined" else "Bloqueado"
        correct = True
        reason = "Aislaste correctamente la amenaza."
    else:
        decision = (
            "Liberado de cuarentena"
            if status == "released_from_quarantine"
            else "Marcado como normal"
            if user_verdict == "normal"
            else "Marcado como sospechoso"
            if action == "warn"
            else "No bloqueado ni puesto en cuarentena"
        )
        correct = False
        reason = (
            "Liberaste de cuarentena una amenaza."
            if status == "released_from_quarantine"
            else "Dejaste pasar una amenaza como si fuera correo legítimo."
            if user_verdict == "normal"
            else "La amenaza no quedó bloqueada ni en cuarentena."
        )

    incident_profile = INCIDENT_PROFILES.get(truth)
    return {
        "id": row.get("id"),
        "subject": str(row.get("subject") or ""),
        "sender": str(row.get("sender") or ""),
        "real_type": CATEGORY_NAMES.get(truth, "Otro"),
        "decision": decision,
        "outcome": "correct" if correct else "incorrect",
        "outcome_label": "Acierto" if correct else "Error",
        "reason": reason,
        "unsafe_clicks": unsafe_clicks,
        "incident_eligible": incident_profile is not None and not correct,
        "incident_level": incident_profile["level"] if incident_profile else None,
        "incident_duration_seconds": (
            incident_profile["duration_seconds"] if incident_profile else None
        ),
        "incident_contained": bool(int(row.get("incident_contained") or 0)),
        "incident_elapsed_seconds": row.get("incident_elapsed_seconds"),
    }


def is_incident_eligible(row: dict) -> bool:
    return bool(row.get("reviewed_by_user")) and bool(
        _review_result(row)["incident_eligible"]
    )


def summarize(rows: list[dict], incident_attempts: list[dict] | None = None) -> dict:
    frame = pd.DataFrame(rows)
    if frame.empty:
        reviewed_rows = []
        type_distribution = []
        link_clicked = 0
        unsafe_clicks = 0
    else:
        reviewed_values = pd.to_numeric(
            frame.get("reviewed_by_user", pd.Series(0, index=frame.index)),
            errors="coerce",
        ).fillna(0)
        reviewed_rows = [
            row for row, is_reviewed in zip(rows, reviewed_values)
            if bool(is_reviewed)
        ]
        truth = frame.get(
            "ground_truth_label", pd.Series("normal", index=frame.index)
        ).fillna("normal").astype(str)
        type_distribution = [
            {"label": CATEGORY_NAMES[category], "count": int((truth == category).sum())}
            for category in CATEGORY_NAMES
            if (truth == category).any()
        ]
        unsafe_values = pd.to_numeric(
            frame.get("unsafe_clicks", pd.Series(0, index=frame.index)),
            errors="coerce",
        ).fillna(0)
        unsafe_clicks = int(unsafe_values.sum())
        clicked_values = pd.to_numeric(
            frame.get("link_clicked", pd.Series(0, index=frame.index)),
            errors="coerce",
        ).fillna(0)
        link_clicked = int(clicked_values.sum())

    review_results = [_review_result(row) for row in reviewed_rows]
    correct_count = sum(result["outcome"] == "correct" for result in review_results)
    incorrect_count = len(review_results) - correct_count
    reviewed_count = len(reviewed_rows)
    attempts = incident_attempts or []
    tactical_attempts = []
    for attempt in attempts:
        total_commands = int(attempt["total_commands"])
        tactical_attempts.append({
            "level": int(attempt["level"]),
            "success": bool(attempt["success"]),
            "time_used_seconds": int(attempt["elapsed_seconds"]),
            "time_limit_seconds": int(attempt["duration_seconds"]),
            "commands_total": total_commands,
            "syntax_errors": int(attempt["syntax_errors"]),
            "invalid_commands": int(attempt["invalid_commands"]),
            "out_of_order_actions": int(attempt["out_of_order_actions"]),
            "decoy_actions": int(attempt["decoy_actions"]),
            "tactical_accuracy": (
                int(attempt["valid_commands"]) / total_commands
                if total_commands else None
            ),
            "action_sequence": [
                {
                    "action": action["action"],
                    "result": action["result"],
                }
                for action in attempt["action_sequence"]
            ],
        })

    level_summaries = []
    error_labels = {
        "syntax_errors": "Errores de sintaxis",
        "invalid_commands": "Comandos inválidos",
        "out_of_order_actions": "Acciones fuera de orden",
        "decoy_actions": "Acciones sobre señuelos",
    }
    for profile in sorted(INCIDENT_PROFILES.values(), key=lambda item: item["level"]):
        level_attempts = [
            attempt for attempt in attempts if attempt["level"] == profile["level"]
        ]
        successes = [attempt for attempt in level_attempts if attempt["success"]]
        error_counts = {
            key: sum(int(attempt[key]) for attempt in level_attempts)
            for key in error_labels
        }
        frequent_errors = [
            {"label": error_labels[key], "count": count}
            for key, count in sorted(
                error_counts.items(), key=lambda item: (-item[1], item[0])
            )
            if count
        ][:3]
        level_summaries.append({
            "level": profile["level"],
            "name": profile["name"],
            "attempts": len(level_attempts),
            "success_rate": len(successes) / len(level_attempts) if level_attempts else None,
            "average_resolution_seconds": (
                sum(int(attempt["elapsed_seconds"]) for attempt in successes) / len(successes)
                if successes else None
            ),
            "frequent_errors": frequent_errors,
        })
    return {
        "total_emails": len(rows),
        "reviewed_count": reviewed_count,
        "pending_reviews": len(rows) - reviewed_count,
        "correct_decisions": correct_count,
        "incorrect_decisions": incorrect_count,
        "link_clicked": link_clicked,
        "unsafe_clicks": unsafe_clicks,
        "user_accuracy": correct_count / reviewed_count if reviewed_count else None,
        "decision_summary": [
            {"label": "Aciertos", "count": correct_count},
            {"label": "Equivocaciones", "count": incorrect_count},
        ],
        "message_type_distribution": type_distribution,
        "review_results": review_results,
        "incident_attempts": tactical_attempts,
        "incident_level_summary": level_summaries,
    }


def export_rows(rows: list[dict], file_format: str) -> str:
    frame = pd.DataFrame(rows)
    for column in frame.columns:
        if frame[column].map(lambda value: isinstance(value, (dict, list))).any():
            frame[column] = frame[column].map(
                lambda value: json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else value
            )
    if file_format == "csv":
        return frame.to_csv(index=False)
    if file_format == "json":
        return frame.to_json(orient="records", force_ascii=False, indent=2)
    raise ValueError("Formato de exportación no admitido.")


def export_incident_attempts_csv(attempts: list[dict]) -> str:
    columns = [
        "nivel",
        "resultado",
        "tiempo_seg",
        "tiempo_limite_seg",
        "comandos_totales",
        "errores",
        "acciones_fuera_de_orden",
        "fecha_iso",
    ]
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(columns)
    for attempt in attempts:
        errors = (
            int(attempt["syntax_errors"])
            + int(attempt["invalid_commands"])
            + int(attempt["decoy_actions"])
        )
        values = [
            attempt["level"],
            "éxito" if attempt["success"] else "fallo",
            attempt["elapsed_seconds"],
            attempt["duration_seconds"],
            attempt["total_commands"],
            errors,
            attempt["out_of_order_actions"],
            attempt["created_at"],
        ]
        writer.writerow(_safe_csv_cell(value) for value in values)
    return output.getvalue()


def _safe_csv_cell(value: object) -> str:
    text = "" if value is None else str(value)
    return f"'{text}" if text.startswith(("=", "+", "-", "@")) else text
