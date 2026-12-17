"""Servidor Flask local para simular y analizar mensajes de entrenamiento."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, abort, jsonify, make_response, redirect, render_template, request, session, url_for

from core.analytics import (
    INCIDENT_PROFILES,
    export_incident_attempts_csv,
    export_rows,
    is_incident_eligible,
    summarize,
)
from core.detector import detect
from core.emulator import (
    CONTEXT_OPTIONS,
    MODES,
    MIXED_CAMPAIGN,
    THREAT_CATALOG,
    generate_campaign,
    generate_email,
)
from core.url_analyzer import analyze_urls, extract_urls

ROOT = Path(__file__).resolve().parent
DEFAULT_DB = ROOT / "data" / "telemetry.db"
INCIDENT_LESSONS = {
    "trojan": "Troyano: correlaciona el PID con su conexión; detén solo el proceso sospechoso y bloquea el destino simulado.",
    "ransomware": "Ransomware: detén el cifrador y bloquea su destino antes de recuperar los archivos de prueba.",
    "spyware_adware": "Spyware/Adware: correlaciona el componente con su destino, detenlo y bloquea la telemetría simulada.",
    "worm": "Gusano: rastrea el origen con trace, aísla primero la red y luego detén el replicante.",
    "macro_program_virus": "Virus de macro: inspecciona el documento, ponlo en cuarentena y verifica que no quede actividad residual.",
    "polymorphic": "Variante polimórfica: compara procesos y conexiones antes de contener cada PID y cada destino.",
}


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("ERTPO_SECRET_KEY", secrets.token_hex(32)),
        DATABASE=str(DEFAULT_DB),
        MAX_CONTENT_LENGTH=64 * 1024,
    )
    if test_config:
        app.config.update(test_config)
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    _initialize_db(app.config["DATABASE"])

    @app.before_request
    def protect_posts():
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            expected = session.get("csrf_token")
            supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
            if not expected or not secrets.compare_digest(expected, supplied or ""):
                return jsonify({"error": "Token CSRF ausente o inválido."}), 400

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
        )
        return response

    @app.context_processor
    def csrf_context():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        return {
            "csrf_token": session["csrf_token"],
            "round_progress": _round_progress(app.config["DATABASE"]),
        }

    @app.get("/")
    def home():
        return render_template(
            "attacker.html",
            modes=MODES,
            mode_names={mode: THREAT_CATALOG[mode]["name"] for mode in MODES},
            contexts=CONTEXT_OPTIONS,
        )

    @app.get("/attacker")
    def attacker():
        return render_template(
            "attacker.html",
            modes=MODES,
            mode_names={mode: THREAT_CATALOG[mode]["name"] for mode in MODES},
            contexts=CONTEXT_OPTIONS,
        )

    @app.get("/receiver")
    def receiver():
        return render_template(
            "receiver.html",
            modes=MODES,
            mode_names={mode: THREAT_CATALOG[mode]["name"] for mode in MODES},
        )

    @app.get("/analytics")
    def analytics():
        progress = _round_progress(app.config["DATABASE"])
        return render_template(
            "analytics.html",
            modes=MODES,
            locked=progress["pending_count"] > 0,
            progress=progress,
        )

    @app.get("/incident/<int:email_id>")
    def incident_terminal(email_id: int):
        email = _get_email(app.config["DATABASE"], email_id)
        if email is None:
            abort(404)
        incident_profile = INCIDENT_PROFILES.get(email["ground_truth_label"])
        if not is_incident_eligible(email) or incident_profile is None:
            return redirect(url_for("analytics"))
        return render_template(
            "incident_terminal.html",
            email=email,
            incident_profile=incident_profile,
            incident_profiles=INCIDENT_PROFILES,
            threat_name=incident_profile["name"],
            incident_lesson=INCIDENT_LESSONS[email["ground_truth_label"]],
        )

    @app.post("/api/simulate")
    def simulate():
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"error": "El cuerpo debe ser un objeto JSON."}), 400
        mode = payload.get("mode", "normal")
        if mode != MIXED_CAMPAIGN and mode not in MODES:
            return jsonify({"error": "Modo no reconocido."}), 400
        try:
            manual_fields = {"subject", "body", "sender", "recipient"} & payload.keys()
            if manual_fields:
                raise ValueError("El contenido y el remitente se generan automáticamente.")
            context = payload.get("context", "Trabajo")
            if context not in CONTEXT_OPTIONS:
                raise ValueError("Selecciona un contexto de correo válido.")
            count = int(payload.get("count", 1))
            if not 1 <= count <= 50:
                raise ValueError("La cantidad debe estar entre 1 y 50.")
            if mode == MIXED_CAMPAIGN:
                attack_count = int(payload.get("attack_count", 1))
                messages = generate_campaign(
                    count,
                    attack_count,
                    seed=int(payload.get("seed", secrets.randbits(32))),
                    context=context,
                )
            else:
                if count != 1:
                    raise ValueError("Los modos individuales generan exactamente un mensaje.")
                messages = [generate_email(
                    mode, seed=int(payload.get("seed", secrets.randbits(32))),
                    context=context,
                )]
            replace_existing = payload.get("replace_existing", True)
            if not isinstance(replace_existing, bool):
                raise ValueError("replace_existing debe ser un valor booleano.")
            if replace_existing:
                _clear_emails(app.config["DATABASE"])
            saved = [_process_message(app.config["DATABASE"], message) for message in messages]
            for email in saved:
                email.pop("risk_score", None)
            return jsonify({
                "created": len(saved),
                "campaign_id": saved[0]["campaign_id"] if saved else None,
                "replaced_previous": replace_existing,
                "progress": _round_progress(app.config["DATABASE"]),
                "emails": saved,
            }), 201
        except (TypeError, ValueError, OverflowError) as exc:
            return jsonify({"error": str(exc) or "Parámetros de simulación inválidos."}), 400

    @app.post("/api/emails/clear")
    def clear_emails():
        _clear_emails(app.config["DATABASE"])
        return jsonify({"cleared": True, "progress": _round_progress(app.config["DATABASE"])})

    @app.get("/api/emails")
    def emails():
        with _connect(app.config["DATABASE"]) as connection:
            rows = [
                dict(row) for row in connection.execute(
                    "SELECT * FROM emails ORDER BY id DESC"
                ).fetchall()
            ]
        public_emails = []
        for row in rows:
            email = _decode_row(row)
            email["has_emulated_attachment"] = email.get("attachment_profile") != "none"
            email["compromised_by_click"] = bool(email.get("compromised_by_click"))
            if email["compromised_by_click"]:
                catalog = THREAT_CATALOG[email["compromise_category"]]
                email["compromise_name"] = catalog["name"]
                email["compromise_explanation"] = catalog["education"]
                email["compromise_clues"] = catalog["clues"]
            else:
                email.pop("compromise_category", None)
            (
                email["review_label"],
                email["review_label_class"],
                email["review_state"],
            ) = _public_review_label(email)
            email["reviewed_by_user"] = bool(email.get("reviewed_by_user"))
            for hidden in (
                "ground_truth_label", "predicted_category", "signals_triggered",
                "url_metrics", "mode", "attachment_profile", "context", "risk_score",
                "action_taken", "review_verdict", "user_verdict",
            ):
                email.pop(hidden, None)
            email["link_count"] = len(email["links"])
            public_emails.append(email)
        return jsonify({
            "emails": public_emails,
            "progress": _round_progress(app.config["DATABASE"]),
        })

    @app.post("/api/emails/<int:email_id>/audit")
    def reveal_audit(email_id: int):
        email = _get_email(app.config["DATABASE"], email_id)
        if email is None:
            return jsonify({"error": "Correo no encontrado."}), 404
        catalog = THREAT_CATALOG[email["ground_truth_label"]]
        return jsonify({
            "type": catalog["name"],
            "explanation": catalog["education"],
        })

    @app.post("/api/emails/<int:email_id>/link-click")
    def record_link_click(email_id: int):
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"error": "El cuerpo debe ser un objeto JSON."}), 400
        try:
            link_index = int(payload.get("link_index", -1))
        except (TypeError, ValueError):
            return jsonify({"error": "Índice de enlace inválido."}), 400
        with _connect(app.config["DATABASE"]) as connection:
            row = connection.execute(
                "SELECT * FROM emails WHERE id = ?", (email_id,)
            ).fetchone()
            if row is None:
                return jsonify({"error": "Correo no encontrado."}), 404
            email = _decode_row(dict(row))
            if not 0 <= link_index < len(email["links"]):
                return jsonify({"error": "Enlace no encontrado."}), 404
            unsafe = email["ground_truth_label"] != "normal"
            connection.execute(
                """
                UPDATE emails
                SET link_clicked = 1,
                    unsafe_clicks = unsafe_clicks + ?,
                    reviewed_by_user = 1,
                    user_verdict = ?,
                    review_verdict = ?,
                    compromised_by_click = ?,
                    compromise_category = ?,
                    status = ?,
                    action_taken = ?
                WHERE id = ?
                """,
                (
                    int(unsafe),
                    "normal",
                    None if unsafe else "safe",
                    int(unsafe),
                    email["ground_truth_label"] if unsafe else None,
                    "compromised" if unsafe else (
                        "inspected" if email["status"] == "unread" else email["status"]
                    ),
                    "block" if unsafe else email["action_taken"],
                    email_id,
                ),
            )
        click_counts = {
            "link_clicked": True,
            "unsafe_clicks": email["unsafe_clicks"] + int(unsafe),
            "progress": _round_progress(app.config["DATABASE"]),
        }
        if not unsafe:
            return jsonify({
                "verdict": "safe",
                **click_counts,
                "reasons": [
                    "El mensaje coincide con una comunicación cotidiana esperada.",
                    "El enlace solo representa un destino local de práctica bajo .invalid.",
                    "La simulación no abrió el enlace ni contactó ningún servidor.",
                ],
            })
        catalog = THREAT_CATALOG[email["ground_truth_label"]]
        return jsonify({
            "verdict": "unsafe",
            **click_counts,
            "compromised_by_click": True,
            "threat_category": email["ground_truth_label"],
            "threat_name": catalog["name"],
            "explanation": catalog["education"],
            "clues": catalog["clues"],
        })

    @app.post("/api/emails/<int:email_id>/action")
    def update_email_action(email_id: int):
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"error": "El cuerpo debe ser un objeto JSON."}), 400
        status = payload.get("status")
        action = payload.get("action_taken")
        valid_statuses = {
            "unread", "inspected", "quarantined", "blocked", "released_from_quarantine",
        }
        valid_actions = {"allow", "warn", "quarantine", "block"}
        if status is not None and status not in valid_statuses:
            return jsonify({"error": "Estado no permitido."}), 400
        if action is not None and action not in valid_actions:
            return jsonify({"error": "Acción no permitida."}), 400
        if action == "quarantine":
            if status not in {None, "quarantined"}:
                return jsonify({"error": "La acción de cuarentena requiere el estado correspondiente."}), 400
            status = "quarantined"
        if status == "quarantined":
            if action not in {None, "quarantine"}:
                return jsonify({"error": "La cuarentena no puede combinarse con otra acción."}), 400
            action = "quarantine"
        if status == "released_from_quarantine":
            if action not in {None, "allow"}:
                return jsonify({"error": "Liberar de cuarentena requiere la acción permitir."}), 400
            action = "allow"
        if action == "block":
            if status not in {None, "blocked"}:
                return jsonify({"error": "La acción de bloqueo requiere el estado correspondiente."}), 400
            status = "blocked"
        if status == "blocked":
            if action not in {None, "block"}:
                return jsonify({"error": "El bloqueo no puede combinarse con otra acción."}), 400
            action = "block"
        if action == "allow":
            if status not in {None, "inspected", "released_from_quarantine"}:
                return jsonify({"error": "La acción permitir no coincide con el estado."}), 400
            if status is None:
                status = "inspected"
        if action == "warn":
            if status not in {None, "inspected"}:
                return jsonify({"error": "La advertencia requiere un mensaje revisado."}), 400
            status = "inspected"
        if status is None and action is None:
            return jsonify({"error": "Indica un estado o una acción."}), 400
        with _connect(app.config["DATABASE"]) as connection:
            current = connection.execute(
                "SELECT status, compromised_by_click FROM emails WHERE id = ?", (email_id,)
            ).fetchone()
            if current is None:
                return jsonify({"error": "Correo no encontrado."}), 404
            if current["compromised_by_click"]:
                return jsonify({
                    "error": "El mensaje quedó comprometido por un clic y su veredicto es irreversible."
                }), 409
            if current["status"] == "quarantined" and status in {"unread", "inspected"}:
                return jsonify({
                    "error": "Libera el mensaje de cuarentena antes de cambiar su veredicto."
                }), 409
            if status == "released_from_quarantine" and current["status"] != "quarantined":
                return jsonify({"error": "El mensaje no está en cuarentena."}), 409

            updates, values = [], []
            if status is not None:
                updates.append("status = ?")
                values.append(status)
            if status == "released_from_quarantine":
                pass
            elif status == "unread":
                updates.extend([
                    "reviewed_by_user = 0",
                    "user_verdict = NULL",
                    "review_verdict = NULL",
                ])
            else:
                user_verdict = (
                    "normal"
                    if status == "inspected" and action in {None, "allow"}
                    else "threat"
                )
                updates.extend([
                    "reviewed_by_user = 1",
                    "user_verdict = ?",
                    "review_verdict = ?",
                ])
                values.extend([user_verdict, "safe" if user_verdict == "normal" else None])
            if action is not None:
                updates.append("action_taken = ?")
                values.append(action)
            values.append(email_id)
            connection.execute(f"UPDATE emails SET {', '.join(updates)} WHERE id = ?", values)
        return jsonify({
            "updated": True,
            "progress": _round_progress(app.config["DATABASE"]),
        })

    @app.post("/api/analyze-url")
    def analyze_url_endpoint():
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"error": "El cuerpo debe ser un objeto JSON."}), 400
        text = payload.get("text", "")
        if not isinstance(text, str) or len(text) > 8192:
            return jsonify({"error": "El texto debe ser una cadena de hasta 8192 caracteres."}), 400
        return jsonify(analyze_urls(text))

    @app.get("/api/analytics")
    def analytics_data():
        progress = _round_progress(app.config["DATABASE"])
        if progress["pending_count"]:
            return jsonify({
                "error": "Completa la revisión de todos los correos para consultar los resultados.",
                "results_locked": True,
                **progress,
            }), 423
        reviewed_round = _all_rows(app.config["DATABASE"])
        return jsonify(summarize(
            reviewed_round, _all_incident_attempts(app.config["DATABASE"])
        ))

    @app.get("/api/analytics/incident-attempts.csv")
    def export_incident_attempts():
        progress = _round_progress(app.config["DATABASE"])
        if progress["pending_count"]:
            return jsonify({
                "error": "Completa la revisión de todos los correos para exportar los intentos.",
                "results_locked": True,
                **progress,
            }), 423
        content = export_incident_attempts_csv(
            _all_incident_attempts(app.config["DATABASE"])
        )
        response = make_response(content)
        response.headers["Content-Type"] = "text/csv; charset=utf-8"
        response.headers["Content-Disposition"] = (
            "attachment; filename=ertpo-incident-attempts.csv"
        )
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.post("/api/emails/<int:email_id>/incident-attempt")
    def record_incident_attempt(email_id: int):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "El cuerpo debe ser un objeto JSON."}), 400
        email = _get_email(app.config["DATABASE"], email_id)
        if email is None:
            return jsonify({"error": "Correo no encontrado."}), 404
        incident_profile = INCIDENT_PROFILES.get(email["ground_truth_label"])
        if not is_incident_eligible(email) or incident_profile is None:
            return jsonify({"error": "Este correo no tiene un incidente elegible."}), 409

        succeeded = payload.get("success")
        elapsed_seconds = payload.get("elapsed_seconds")
        actions = payload.get("actions")
        duration_seconds = incident_profile["duration_seconds"]
        allowed_actions = {
            "help", "clear", "inspect_processes", "inspect_connections", "trace",
            "compare", "stop_process", "block_connection", "inspect_document",
            "quarantine_document", "verify", "recover_files", "invalid",
        }
        allowed_results = {
            "valid", "syntax_error", "invalid_command", "out_of_order", "decoy_action",
        }
        if (
            type(succeeded) is not bool
            or type(elapsed_seconds) is not int
            or not 0 <= elapsed_seconds <= duration_seconds
            or not isinstance(actions, list)
            or len(actions) > 500
            or any(
                not isinstance(action, dict)
                or set(action) != {"action", "result"}
                or not isinstance(action.get("action"), str)
                or action.get("action") not in allowed_actions
                or not isinstance(action.get("result"), str)
                or action.get("result") not in allowed_results
                for action in actions
            )
        ):
            return jsonify({"error": "Los datos del intento no son válidos."}), 400

        total_commands = len(actions)
        counts = {
            result: sum(action["result"] == result for action in actions)
            for result in allowed_results
        }
        action_sequence_json = json.dumps(actions, separators=(",", ":"))
        with _connect(app.config["DATABASE"]) as connection:
            connection.execute(
                """
                INSERT INTO incident_attempts (
                    email_id, level, success, elapsed_seconds, duration_seconds,
                    total_commands, syntax_errors, invalid_commands,
                    out_of_order_actions, decoy_actions, valid_commands,
                    action_sequence_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    email_id, incident_profile["level"], int(succeeded),
                    elapsed_seconds, duration_seconds, total_commands,
                    counts["syntax_error"], counts["invalid_command"],
                    counts["out_of_order"], counts["decoy_action"], counts["valid"],
                    action_sequence_json, datetime.now(timezone.utc).isoformat(),
                ),
            )
            if succeeded:
                connection.execute(
                    """
                    UPDATE emails
                    SET incident_contained = 1,
                        incident_elapsed_seconds = ?,
                        incident_contained_at = ?
                    WHERE id = ?
                    """,
                    (elapsed_seconds, datetime.now(timezone.utc).isoformat(), email_id),
                )
        return jsonify({
            "recorded": True,
            "success": succeeded,
            "commands_total": total_commands,
        })

    @app.post("/api/emails/<int:email_id>/contain")
    def contain_incident(email_id: int):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "El cuerpo debe ser un objeto JSON."}), 400
        email = _get_email(app.config["DATABASE"], email_id)
        if email is None:
            return jsonify({"error": "Correo no encontrado."}), 404
        incident_profile = INCIDENT_PROFILES.get(email["ground_truth_label"])
        if not is_incident_eligible(email) or incident_profile is None:
            return jsonify({"error": "Este correo no tiene un incidente elegible para contener."}), 409
        elapsed_seconds = payload.get("elapsed_seconds")
        duration_seconds = incident_profile["duration_seconds"]
        if type(elapsed_seconds) is not int or not 0 <= elapsed_seconds <= duration_seconds:
            return jsonify({
                "error": f"El tiempo informado debe estar entre 0 y {duration_seconds} segundos."
            }), 400
        with _connect(app.config["DATABASE"]) as connection:
            connection.execute(
                """
                UPDATE emails
                SET incident_contained = 1,
                    incident_elapsed_seconds = ?,
                    incident_contained_at = ?
                WHERE id = ?
                """,
                (elapsed_seconds, datetime.now(timezone.utc).isoformat(), email_id),
            )
        return jsonify({"contained": True, "elapsed_seconds": elapsed_seconds})

    @app.get("/api/export.<file_format>")
    def export_data(file_format: str):
        if file_format not in {"csv", "json"}:
            return jsonify({"error": "Formato no admitido."}), 404
        progress = _round_progress(app.config["DATABASE"])
        if progress["pending_count"]:
            return jsonify({
                "error": "Completa la revisión de todos los correos para exportar los resultados.",
                "results_locked": True,
                **progress,
            }), 423
        content = export_rows(_all_rows(app.config["DATABASE"]), file_format)
        response = make_response(content)
        response.headers["Content-Type"] = "text/csv; charset=utf-8" if file_format == "csv" else "application/json; charset=utf-8"
        response.headers["Content-Disposition"] = f"attachment; filename=ertpo-telemetry.{file_format}"
        return response

    return app


@contextmanager
def _connect(database: str):
    connection = sqlite3.connect(database)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _initialize_db(database: str) -> None:
    with _connect(database) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS emails (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                mode TEXT NOT NULL,
                sender TEXT NOT NULL,
                recipient TEXT NOT NULL,
                subject TEXT NOT NULL,
                body TEXT NOT NULL,
                links_json TEXT NOT NULL,
                attachment_profile TEXT NOT NULL,
                url_metrics_json TEXT NOT NULL,
                signals_triggered_json TEXT NOT NULL DEFAULT '[]',
                context TEXT,
                risk_score INTEGER NOT NULL,
                predicted_category TEXT NOT NULL,
                confidence_score REAL NOT NULL,
                action_taken TEXT NOT NULL,
                ground_truth_label TEXT NOT NULL,
                status TEXT NOT NULL,
                review_verdict TEXT,
                reviewed_by_user INTEGER NOT NULL DEFAULT 0,
                user_verdict TEXT,
                compromised_by_click INTEGER NOT NULL DEFAULT 0,
                compromise_category TEXT,
                campaign_id TEXT,
                campaign_mixed INTEGER NOT NULL DEFAULT 0,
                link_clicked INTEGER NOT NULL DEFAULT 0,
                unsafe_clicks INTEGER NOT NULL DEFAULT 0,
                incident_contained INTEGER NOT NULL DEFAULT 0,
                incident_elapsed_seconds INTEGER,
                incident_contained_at TEXT
            )
        """)
        columns = {row["name"] for row in connection.execute("PRAGMA table_info(emails)")}
        migrations = {
            "signals_triggered_json": "TEXT NOT NULL DEFAULT '[]'",
            "context": "TEXT",
            "review_verdict": "TEXT",
            "reviewed_by_user": "INTEGER NOT NULL DEFAULT 0",
            "user_verdict": "TEXT",
            "compromised_by_click": "INTEGER NOT NULL DEFAULT 0",
            "compromise_category": "TEXT",
            "campaign_id": "TEXT",
            "campaign_mixed": "INTEGER NOT NULL DEFAULT 0",
            "link_clicked": "INTEGER NOT NULL DEFAULT 0",
            "unsafe_clicks": "INTEGER NOT NULL DEFAULT 0",
            "incident_contained": "INTEGER NOT NULL DEFAULT 0",
            "incident_elapsed_seconds": "INTEGER",
            "incident_contained_at": "TEXT",
        }
        for column, definition in migrations.items():
            if column not in columns:
                connection.execute(f"ALTER TABLE emails ADD COLUMN {column} {definition}")
        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email_id INTEGER NOT NULL,
                level INTEGER NOT NULL,
                success INTEGER NOT NULL,
                elapsed_seconds INTEGER NOT NULL,
                duration_seconds INTEGER NOT NULL,
                total_commands INTEGER NOT NULL,
                syntax_errors INTEGER NOT NULL,
                invalid_commands INTEGER NOT NULL,
                out_of_order_actions INTEGER NOT NULL,
                decoy_actions INTEGER NOT NULL,
                valid_commands INTEGER NOT NULL,
                action_sequence_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)


def _clear_emails(database: str) -> None:
    with _connect(database) as connection:
        connection.execute("DELETE FROM incident_attempts")
        connection.execute("DELETE FROM emails")


def _round_progress(database: str) -> dict:
    with _connect(database) as connection:
        row = connection.execute(
            """
            SELECT COUNT(*) AS total_count,
                   COALESCE(SUM(reviewed_by_user), 0) AS reviewed_count
            FROM emails
            """
        ).fetchone()
    total = int(row["total_count"])
    reviewed = int(row["reviewed_count"])
    pending = max(0, total - reviewed)
    return {
        "total_count": total,
        "reviewed_count": reviewed,
        "pending_count": pending,
        "results_unlocked": pending == 0,
    }


def _public_review_label(email: dict) -> tuple[str, str, str]:
    if email.get("compromised_by_click"):
        return f"Comprometido · {email.get('compromise_name', 'Amenaza')}", "block", "compromised"
    if not email.get("reviewed_by_user"):
        return "Sin revisar", "pending", "pending"
    status = email.get("status")
    if status == "quarantined":
        return "Cuarentena", "quarantine", "quarantined"
    if status == "blocked":
        return "Bloqueado", "block", "blocked"
    if status == "released_from_quarantine":
        return "Liberado de cuarentena", "allow", "released"
    if email.get("review_verdict") == "safe" or email.get("user_verdict") == "normal":
        return "Seguro", "allow", "safe"
    if email.get("action_taken") == "warn":
        return "Advertencia", "warn", "warning"
    if email.get("action_taken") == "quarantine":
        return "Cuarentena", "quarantine", "quarantined"
    if email.get("action_taken") == "block":
        return "Bloqueado", "block", "blocked"
    return "Revisado", "allow", "reviewed"


def _process_message(database: str, message: dict) -> dict:
    urls = list(dict.fromkeys([*extract_urls(message.get("body", "")), *message.get("links", [])]))
    message["links"] = urls
    combined_text = "\n".join([message.get("body", ""), *urls])
    metrics = analyze_urls(combined_text, _previous_urls(database))
    detection = detect(message, metrics)
    timestamp = datetime.now(timezone.utc).isoformat()
    with _connect(database) as connection:
        cursor = connection.execute("""
            INSERT INTO emails (
                timestamp, mode, sender, recipient, subject, body, links_json,
                attachment_profile, url_metrics_json, signals_triggered_json, context, risk_score, predicted_category,
                confidence_score, action_taken, ground_truth_label, status, campaign_id, campaign_mixed
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            timestamp, message["mode"], message["sender"], message["recipient"],
            message["subject"], message["body"], json.dumps(urls),
            message["attachment_profile"], json.dumps(metrics),
            json.dumps(detection["signals_triggered"], ensure_ascii=False), message.get("context"),
            detection["risk_score"],
            detection["predicted_category"], detection["confidence_score"],
            detection["action_taken"], message["ground_truth_label"],
            "unread", message.get("campaign_id"), int(message.get("campaign_mixed", False)),
        ))
        email_id = cursor.lastrowid
    return {
        "id": email_id, "timestamp": timestamp, **message, "url_metrics": metrics,
        **detection, "status": "unread", "reviewed_by_user": 0,
        "user_verdict": None, "compromised_by_click": False,
    }


def _previous_urls(database: str) -> list[str]:
    with _connect(database) as connection:
        rows = connection.execute(
            "SELECT links_json FROM emails ORDER BY id DESC LIMIT 100"
        ).fetchall()
    return [url for row in rows for url in json.loads(row["links_json"])]


def _decode_row(row: dict) -> dict:
    row["links"] = json.loads(row.pop("links_json"))
    row["url_metrics"] = json.loads(row.pop("url_metrics_json"))
    row["signals_triggered"] = json.loads(row.pop("signals_triggered_json", "[]"))
    return row


def _get_email(database: str, email_id: int) -> dict | None:
    with _connect(database) as connection:
        row = connection.execute("SELECT * FROM emails WHERE id = ?", (email_id,)).fetchone()
    return _decode_row(dict(row)) if row else None


def _all_rows(database: str) -> list[dict]:
    with _connect(database) as connection:
        return [_decode_row(dict(row)) for row in connection.execute("SELECT * FROM emails ORDER BY id").fetchall()]


def _all_incident_attempts(database: str) -> list[dict]:
    with _connect(database) as connection:
        rows = connection.execute(
            """
            SELECT level, success, elapsed_seconds, duration_seconds, total_commands,
                   syntax_errors, invalid_commands, out_of_order_actions,
                   decoy_actions, valid_commands, action_sequence_json, created_at
            FROM incident_attempts
            ORDER BY id
            """
        ).fetchall()
    attempts = []
    for row in rows:
        attempt = dict(row)
        attempt["success"] = bool(attempt["success"])
        attempt["action_sequence"] = json.loads(attempt.pop("action_sequence_json"))
        attempts.append(attempt)
    return attempts


app = create_app()

if __name__ == "__main__":
    app.run(debug=True)
