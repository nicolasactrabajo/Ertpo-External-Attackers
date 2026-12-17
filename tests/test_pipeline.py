import csv
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from app import create_app
from core.analytics import (
    CATEGORY_NAMES,
    INCIDENT_PROFILES,
    export_incident_attempts_csv,
    summarize,
)
from core.detector import detect
from core.emulator import ATTACHMENTS, CONTEXT_OPTIONS, MODES, THREAT_CATALOG, generate_batch, generate_campaign, generate_email
from core.url_analyzer import analyze_urls, extract_urls


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        database = str(Path(self.temp_dir.name) / "test.db")
        self.app = create_app({"TESTING": True, "SECRET_KEY": "test-secret", "DATABASE": database})
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def csrf_headers(self):
        page = self.client.get("/attacker")
        token = self.client.get_cookie("session")
        self.assertIsNotNone(token)
        with self.client.session_transaction() as state:
            csrf = state["csrf_token"]
        return {"X-CSRF-Token": csrf, "Content-Type": "application/json"}

    def test_project_branding_uses_full_name_in_page_titles(self):
        expected_titles = {
            "/": "Simulaciones · Ertpo External Attackers",
            "/attacker": "Simulaciones · Ertpo External Attackers",
            "/receiver": "Análisis de correos · Ertpo External Attackers",
            "/analytics": "Resultados y métricas · Ertpo External Attackers",
        }
        for path, title in expected_titles.items():
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                html = response.get_data(as_text=True)
                self.assertIn(f"<title>{title}</title>", html)
                self.assertIn(
                    '<span class="brand-name">Ertpo External Attackers</span>',
                    html,
                )

    def test_static_url_analysis_never_requests_urls(self):
        text = "Revisar https://sub.example.invalid/path?token=demo y www.bit.ly/a."
        self.assertEqual(len(extract_urls(text)), 2)
        result = analyze_urls(text)
        self.assertEqual(result["url_count"], 2)
        self.assertEqual(result["shortener_count"], 1)
        self.assertEqual(result["suspicious_param_count"], 1)
        self.assertGreaterEqual(result["subdomain_count"], 1)
        self.assertIn("items", result)
        prior = ["https://variant-a.example.invalid/check?ref=1"]
        varied = analyze_urls("https://variant-b.example.invalid/check?ref=2", prior)
        self.assertEqual(varied["variation_index"], 1.0)

    def test_all_modes_are_safe_and_labeled(self):
        for mode in MODES:
            message = generate_email(mode, iteration=5)
            self.assertEqual(message["ground_truth_label"], mode)
            self.assertTrue(all(url.endswith(".invalid/check?ref=5") or ".invalid/" in url for url in message["links"]))
            self.assertIn(message["attachment_profile"], ATTACHMENTS)
        variants = generate_batch("polymorphic", 10)
        self.assertEqual(len({item["subject"] for item in variants}), 10)

    def test_individual_messages_are_formal_contextual_and_reserved(self):
        self.assertEqual(
            CONTEXT_OPTIONS,
            (
                "Trabajo", "Universidad", "Escuela", "Recepción de dinero",
                "Ofertas de compras", "Cupones", "Partes o infracciones",
                "Ofertas laborales", "Recuperación de correo", "Seguridad de correos",
            ),
        )
        for mode in MODES:
            for context in CONTEXT_OPTIONS:
                message = generate_email(mode, context=context, seed=13)
                self.assertEqual(message["context"], context)
                self.assertIn(context, message["subject"])
                self.assertIn("simulada", message["sender"].lower())
                self.assertIn(".invalid>", message["sender"])
                self.assertEqual(len(message["links"]), 1)
                self.assertTrue(urlsplit(message["links"][0]).hostname.endswith(".invalid"))
                if mode == "normal":
                    self.assertTrue(any(
                        marker in message["body"].lower()
                        for marker in ("mensaje sintético", "ejercicio local", "recordatorio de práctica")
                    ))
                    self.assertIn("no solicita datos", message["body"].lower())
                else:
                    self.assertIn("[SIMULACIÓN]", message["subject"])
                    self.assertIn("SIMULACIÓN EDUCATIVA", message["body"])
                    self.assertIn("Institución ficticia:", message["body"])
                    self.assertTrue(any(
                        marker in message["body"].lower()
                        for marker in (
                            "no requiere ninguna acción",
                            "no se modifican archivos",
                            "no contacta servicios externos",
                            "no hay procesos ni envíos reales",
                        )
                    ))

    def test_threat_templates_vary_neutrally_across_contexts(self):
        for mode in MODES:
            if mode == "normal":
                continue
            for context in CONTEXT_OPTIONS:
                samples = [
                    generate_email(mode, context=context, seed=seed)
                    for seed in range(24)
                ]
                self.assertGreaterEqual(len({message["subject"] for message in samples}), 3)
                self.assertGreaterEqual(len({message["body"] for message in samples}), 8)
                self.assertGreaterEqual(len({message["sender"] for message in samples}), 2)
                self.assertGreaterEqual(
                    len({message["links"][0] for message in samples}), 3
                )
                self.assertTrue(all("[SIMULACIÓN]" in message["subject"] for message in samples))
                self.assertTrue(all("SIMULACIÓN EDUCATIVA" in message["body"] for message in samples))
                self.assertTrue(all(
                    urlsplit(message["links"][0]).hostname.endswith(".invalid")
                    for message in samples
                ))

    def test_normal_messages_vary_across_contexts_and_mixed_campaigns(self):
        for context in CONTEXT_OPTIONS:
            samples = [
                generate_email("normal", context=context, seed=seed)
                for seed in range(24)
            ]
            self.assertGreaterEqual(len({message["subject"] for message in samples}), 4)
            self.assertGreaterEqual(len({message["body"] for message in samples}), 12)
            self.assertTrue(all(message["attachment_profile"] in ATTACHMENTS for message in samples))
            self.assertTrue(any(message["attachment_profile"] != "none" for message in samples))
            self.assertTrue(any(message["attachment_profile"] == "none" for message in samples))
            self.assertTrue(all(".invalid" in message["links"][0] for message in samples))
            self.assertTrue(all("no solicita datos" in message["body"].lower() for message in samples))
            attached = next(message for message in samples if message["attachment_profile"] != "none")
            detection = detect(attached, analyze_urls(attached["body"]))
            self.assertFalse(any("Perfil de adjunto emulado" in signal for signal in detection["signals_triggered"]))

        campaign = generate_campaign(20, 5, seed=35, context="Universidad")
        normal_messages = [
            message for message in campaign if message["ground_truth_label"] == "normal"
        ]
        self.assertGreaterEqual(len({message["subject"] for message in normal_messages}), 4)
        self.assertGreaterEqual(len({message["body"] for message in normal_messages}), 10)
        self.assertTrue(all("Universidad" in message["subject"] for message in normal_messages))
        self.assertTrue(any(message["attachment_profile"] != "none" for message in normal_messages))
        self.assertTrue(all(message["attachment_profile"] in ATTACHMENTS for message in campaign))
        self.assertEqual(generate_email("worm")["attachment_profile"], "none")
        self.assertEqual(generate_email("polymorphic")["attachment_profile"], "none")

    def test_mixed_campaign_has_random_attacks_and_shared_id(self):
        messages = generate_campaign(3, 1, seed=29, context="Universidad")
        self.assertEqual(len(messages), 3)
        self.assertEqual(sum(message["ground_truth_label"] != "normal" for message in messages), 1)
        campaign_ids = {message["campaign_id"] for message in messages}
        self.assertEqual(len(campaign_ids), 1)
        self.assertTrue(all(message["campaign_mixed"] for message in messages))
        self.assertTrue(all(message["context"] == "Universidad" for message in messages))
        self.assertTrue(all("Universidad" in message["subject"] for message in messages))
        self.assertTrue(all("Universidad Horizonte Ficticia" in message["sender"] for message in messages))
        self.assertTrue(all(".invalid>" in message["sender"] for message in messages))
        self.assertTrue(all("institución ficticia" in message["body"].lower() for message in messages))
        self.assertTrue(all(url.endswith(".invalid/meeting-notes") or ".invalid/" in url for message in messages for url in message["links"]))

    def test_detection_and_analytics(self):
        message = generate_email("macro_program_virus")
        result = detect(message, analyze_urls(message["body"]))
        self.assertEqual(result["predicted_category"], "macro_program_virus")
        self.assertGreaterEqual(result["risk_score"], 25)
        summary = summarize([{
            **message, **result, "mode": message["mode"], "status": "unread",
        }])
        self.assertEqual(summary["total_emails"], 1)
        self.assertEqual(summary["reviewed_count"], 0)
        self.assertEqual(summary["pending_reviews"], 1)
        self.assertIsNone(summary["user_accuracy"])
        self.assertEqual(summary["review_results"], [])
        user_results = summarize([
            {
                **message, **result, "mode": message["mode"], "status": "blocked",
                "reviewed_by_user": 1, "user_verdict": "threat",
            },
            {
                **generate_email("normal"), "risk_score": 0, "predicted_category": "normal",
                "mode": "normal", "reviewed_by_user": 1, "user_verdict": "normal",
            },
        ])
        self.assertEqual(user_results["user_accuracy"], 1.0)
        self.assertEqual(user_results["correct_decisions"], 2)
        self.assertEqual(user_results["incorrect_decisions"], 0)
        self.assertEqual(
            [item["real_type"] for item in user_results["review_results"]],
            ["Virus de macro", "Correo legítimo"],
        )
        self.assertEqual(user_results["decision_summary"], [
            {"label": "Aciertos", "count": 2},
            {"label": "Equivocaciones", "count": 0},
        ])

    def test_user_result_details_follow_saved_decisions(self):
        rows = [
            {
                "id": 1, "subject": "Alerta", "sender": "Remitente A",
                "ground_truth_label": "worm", "reviewed_by_user": 1,
                "user_verdict": "normal", "status": "inspected",
            },
            {
                "id": 2, "subject": "Aviso", "sender": "Remitente B",
                "ground_truth_label": "normal", "reviewed_by_user": 1,
                "user_verdict": "threat", "status": "quarantined",
                "action_taken": "quarantine",
            },
            {
                "id": 3, "subject": "Documento", "sender": "Remitente C",
                "ground_truth_label": "trojan", "reviewed_by_user": 1,
                "user_verdict": "threat", "status": "blocked",
                "action_taken": "block",
            },
            {
                "id": 4, "subject": "Clic", "sender": "Remitente D",
                "ground_truth_label": "ransomware", "reviewed_by_user": 1,
                "user_verdict": "normal", "status": "compromised",
                "compromised_by_click": 1, "unsafe_clicks": 1,
            },
            {
                "id": 5, "subject": "Agenda", "sender": "Remitente E",
                "ground_truth_label": "normal", "reviewed_by_user": 1,
                "user_verdict": "normal", "status": "inspected",
            },
        ]
        results = summarize(rows)
        details = {item["id"]: item for item in results["review_results"]}
        self.assertEqual(results["user_accuracy"], 0.4)
        self.assertEqual(results["correct_decisions"], 2)
        self.assertEqual(results["incorrect_decisions"], 3)
        self.assertEqual(details[1]["real_type"], "Gusano")
        self.assertEqual(details[1]["reason"], "Dejaste pasar una amenaza como si fuera correo legítimo.")
        self.assertEqual(details[2]["reason"], "Bloqueaste o pusiste en cuarentena un correo legítimo.")
        self.assertEqual(details[3]["outcome_label"], "Acierto")
        self.assertEqual(details[4]["decision"], "Hiciste clic en el enlace malicioso")
        self.assertEqual(details[4]["outcome_label"], "Error")
        self.assertEqual(details[5]["outcome_label"], "Acierto")

    def test_post_requires_csrf_and_simulation_persists(self):
        blocked = self.client.post("/api/simulate", json={"mode": "normal"})
        self.assertEqual(blocked.status_code, 400)
        response = self.client.post("/api/simulate", headers=self.csrf_headers(), json={"mode": "normal"})
        self.assertEqual(response.status_code, 201)
        email = response.get_json()["emails"][0]
        self.assertEqual(email["ground_truth_label"], "normal")
        self.assertNotIn("risk_score", email)
        listed = self.client.get("/api/emails").get_json()["emails"]
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["id"], email["id"])
        self.assertNotIn("signals_triggered", listed[0])
        self.assertNotIn("risk_score", listed[0])
        self.assertNotIn("action_taken", listed[0])
        self.assertEqual(listed[0]["review_label"], "Sin revisar")
        self.assertEqual(listed[0]["review_label_class"], "pending")
        self.assertEqual(listed[0]["review_state"], "pending")

    def test_individual_api_requires_one_message_and_uses_context(self):
        headers = self.csrf_headers()
        created = self.client.post(
            "/api/simulate",
            headers=headers,
            json={"mode": "trojan", "context": "Universidad"},
        )
        self.assertEqual(created.status_code, 201)
        message = created.get_json()["emails"][0]
        self.assertEqual(message["context"], "Universidad")
        self.assertIn("Universidad", message["subject"])
        self.assertIn("simulada", message["sender"].lower())

        too_many = self.client.post(
            "/api/simulate",
            headers=headers,
            json={"mode": "trojan", "count": 2, "context": "Universidad"},
        )
        self.assertEqual(too_many.status_code, 400)
        invalid_context = self.client.post(
            "/api/simulate",
            headers=headers,
            json={"mode": "normal", "context": "Un contexto no admitido"},
        )
        self.assertEqual(invalid_context.status_code, 400)
        self.assertEqual(len(self.client.get("/api/emails").get_json()["emails"]), 1)

    def test_new_simulation_replaces_previous_round_by_default(self):
        headers = self.csrf_headers()
        first = self.client.post("/api/simulate", headers=headers, json={"mode": "normal"})
        self.assertEqual(first.status_code, 201)
        first_id = first.get_json()["emails"][0]["id"]

        replacement = self.client.post(
            "/api/simulate",
            headers=headers,
            json={"mode": "trojan", "replace_existing": True},
        )
        self.assertEqual(replacement.status_code, 201)
        self.assertTrue(replacement.get_json()["replaced_previous"])
        current = self.client.get("/api/emails").get_json()["emails"]
        self.assertEqual(len(current), 1)
        self.assertNotEqual(current[0]["id"], first_id)
        self.assertTrue(current[0]["has_emulated_attachment"])

        appended = self.client.post(
            "/api/simulate",
            headers=headers,
            json={"mode": "normal", "replace_existing": False},
        )
        self.assertEqual(appended.status_code, 201)
        self.assertEqual(len(self.client.get("/api/emails").get_json()["emails"]), 2)

    def test_clear_round_requires_csrf_and_removes_messages(self):
        headers = self.csrf_headers()
        self.client.post("/api/simulate", headers=headers, json={"mode": "normal"})
        self.assertEqual(self.client.post("/api/emails/clear").status_code, 400)
        result = self.client.post("/api/emails/clear", headers=headers).get_json()
        self.assertTrue(result["cleared"])
        self.assertEqual(self.client.get("/api/emails").get_json()["emails"], [])

    def test_api_rejects_non_object_json(self):
        response = self.client.post("/api/analyze-url", headers=self.csrf_headers(), json=["not", "an object"])
        self.assertEqual(response.status_code, 400)

    def test_role_pages_render_with_security_headers(self):
        for path in ("/attacker", "/receiver", "/analytics"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200)
            self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])
            self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        simulation = self.client.get("/attacker").get_data(as_text=True)
        self.assertIn("Laboratorio de simulación", simulation)
        self.assertIn("Mensajes sospechosos", simulation)
        self.assertNotIn('id="context-field" hidden', simulation)
        for context in CONTEXT_OPTIONS:
            self.assertIn(f'<option value="{context}">{context}</option>', simulation)
        analysis = self.client.get("/receiver").get_data(as_text=True)
        self.assertIn("class=\"analysis-layout\"", analysis)
        self.assertIn("adjunto emulado", analysis)
        analytics = self.client.get("/analytics").get_data(as_text=True)
        self.assertIn('id="metric-cards" class="analytics-kpis"', analytics)
        self.assertIn("Resumen de tus decisiones", analytics)
        self.assertIn("Tipos de mensajes en la ronda", analytics)
        self.assertIn("Desempeño por nivel", analytics)
        self.assertIn("Detalle anonimizado por intento", analytics)
        self.assertIn("Cómo te fue en cada correo", analytics)
        self.assertNotIn("Riesgo promedio por escenario", analytics)
        self.assertNotIn("Falsos positivos del detector", analytics)

    def test_batch_limit_and_action_validation(self):
        headers = self.csrf_headers()
        over_limit = self.client.post("/api/simulate", headers=headers, json={"mode": "worm", "count": 51})
        self.assertEqual(over_limit.status_code, 400)
        created = self.client.post("/api/simulate", headers=headers, json={"mode": "normal"}).get_json()["emails"][0]
        invalid_action = self.client.post(
            f"/api/emails/{created['id']}/action", headers=headers, json={"action_taken": "execute"}
        )
        self.assertEqual(invalid_action.status_code, 400)
        update = self.client.post(
            f"/api/emails/{created['id']}/action", headers=headers, json={"status": "inspected"}
        )
        self.assertEqual(update.status_code, 200)

    def test_mark_reviewed_persists_safe_label_without_changing_detection(self):
        headers = self.csrf_headers()
        created = self.client.post(
            "/api/simulate", headers=headers, json={"mode": "trojan"}
        ).get_json()["emails"][0]
        original_action = created["action_taken"]

        updated = self.client.post(
            f"/api/emails/{created['id']}/action",
            headers=headers,
            json={"status": "inspected"},
        )
        self.assertEqual(updated.status_code, 200)
        listed = self.client.get("/api/emails").get_json()["emails"][0]
        self.assertEqual(listed["status"], "inspected")
        self.assertEqual(listed["review_label"], "Seguro")
        self.assertNotIn("action_taken", listed)
        self.assertNotIn("review_verdict", listed)
        connection = sqlite3.connect(self.app.config["DATABASE"])
        try:
            persisted_action = connection.execute(
                "SELECT action_taken FROM emails WHERE id = ?", (created["id"],)
            ).fetchone()[0]
        finally:
            connection.close()
        self.assertEqual(persisted_action, original_action)

    def test_quarantine_actions_are_mutually_exclusive_and_require_quarantined_state(self):
        headers = self.csrf_headers()
        created = self.client.post(
            "/api/simulate", headers=headers, json={"mode": "normal"}
        ).get_json()["emails"][0]
        action_url = f"/api/emails/{created['id']}/action"

        invalid_release = self.client.post(
            action_url, headers=headers, json={"status": "released_from_quarantine"}
        )
        self.assertEqual(invalid_release.status_code, 409)
        conflict = self.client.post(
            action_url,
            headers=headers,
            json={"status": "quarantined", "action_taken": "block"},
        )
        self.assertEqual(conflict.status_code, 400)

        quarantined = self.client.post(
            action_url, headers=headers, json={"status": "quarantined"}
        )
        self.assertEqual(quarantined.status_code, 200)
        listed = self.client.get("/api/emails").get_json()["emails"][0]
        self.assertEqual(listed["status"], "quarantined")
        self.assertEqual(listed["review_label"], "Cuarentena")
        self.assertNotIn("action_taken", listed)
        unsafe_mark_safe = self.client.post(
            action_url, headers=headers, json={"status": "inspected"}
        )
        self.assertEqual(unsafe_mark_safe.status_code, 409)

        released = self.client.post(
            action_url, headers=headers, json={"status": "released_from_quarantine"}
        )
        self.assertEqual(released.status_code, 200)
        listed = self.client.get("/api/emails").get_json()["emails"][0]
        self.assertEqual(listed["status"], "released_from_quarantine")
        self.assertEqual(listed["review_label"], "Liberado de cuarentena")
        self.assertNotIn("action_taken", listed)
        repeated_release = self.client.post(
            action_url, headers=headers, json={"status": "released_from_quarantine"}
        )
        self.assertEqual(repeated_release.status_code, 409)

    def test_exports_are_available(self):
        headers = self.csrf_headers()
        created = self.client.post(
            "/api/simulate", headers=headers, json={"mode": "normal"}
        ).get_json()["emails"][0]
        self.assertEqual(
            self.client.get("/api/analytics/incident-attempts.csv").status_code,
            423,
        )
        self.client.post(
            f"/api/emails/{created['id']}/action",
            headers=headers,
            json={"status": "inspected"},
        )
        self.assertIn("text/csv", self.client.get("/api/export.csv").content_type)
        exported = self.client.get("/api/export.json").get_data(as_text=True)
        self.assertEqual(json.loads(exported)[0]["ground_truth_label"], "normal")
        attempts_csv = self.client.get("/api/analytics/incident-attempts.csv")
        self.assertEqual(attempts_csv.status_code, 200)
        self.assertIn("attachment; filename=ertpo-incident-attempts.csv", attempts_csv.headers["Content-Disposition"])
        self.assertIn(
            "Exportar intentos anónimos (CSV)",
            self.client.get("/analytics").get_data(as_text=True),
        )
        self.assertEqual(
            next(csv.reader(io.StringIO(attempts_csv.get_data(as_text=True)))),
            [
                "nivel", "resultado", "tiempo_seg", "tiempo_limite_seg",
                "comandos_totales", "errores", "acciones_fuera_de_orden", "fecha_iso",
            ],
        )

    def test_incident_attempt_csv_escapes_formula_values(self):
        attempts = [{
            "level": "=6",
            "success": False,
            "elapsed_seconds": "+45",
            "duration_seconds": "-165",
            "total_commands": "@SUM(1,1)",
            "syntax_errors": 1,
            "invalid_commands": 2,
            "decoy_actions": 3,
            "out_of_order_actions": "=4",
            "created_at": "+2026-12-17T01:00:00+00:00",
        }]
        rows = list(csv.reader(io.StringIO(export_incident_attempts_csv(attempts))))
        self.assertEqual(
            rows[1],
            [
                "'=6", "fallo", "'+45", "'-165", "'@SUM(1,1)", "6",
                "'=4", "'+2026-12-17T01:00:00+00:00",
            ],
        )

    def test_campaign_ground_truth_and_link_verdict_are_hidden_until_click(self):
        response = self.client.post(
            "/api/simulate",
            headers=self.csrf_headers(),
            json={
                "mode": "campaign_mixed", "count": 3, "attack_count": 1,
                "seed": 41, "context": "Escuela",
            },
        )
        self.assertEqual(response.status_code, 201)
        created = response.get_json()
        self.assertEqual(created["created"], 3)
        self.assertTrue(created["campaign_id"])
        self.assertTrue(all(email["campaign_id"] == created["campaign_id"] for email in created["emails"]))
        self.assertTrue(all(email["context"] == "Escuela" for email in created["emails"]))
        self.assertTrue(all("Instituto Educativo de Muestra" in email["sender"] for email in created["emails"]))
        attack = next(email for email in created["emails"] if email["ground_truth_label"] != "normal")

        inbox = self.client.get("/api/emails").get_json()["emails"]
        listed = next(email for email in inbox if email["id"] == attack["id"])
        for hidden_field in ("ground_truth_label", "mode", "predicted_category", "signals_triggered", "url_metrics"):
            self.assertNotIn(hidden_field, listed)
        self.assertNotIn("action_taken", listed)
        self.assertNotIn("user_verdict", listed)
        self.assertEqual(listed["review_label"], "Sin revisar")
        self.assertEqual(listed["review_state"], "pending")
        self.assertNotIn("verdict", listed)
        self.assertTrue(listed["links"])
        filtered_inbox = self.client.get(
            "/api/emails?action_taken=allow&predicted_category=trojan"
        ).get_json()["emails"]
        self.assertEqual(len(filtered_inbox), 3)
        self.assertTrue(all(email["review_state"] == "pending" for email in filtered_inbox))
        receiver_html = self.client.get("/receiver").get_data(as_text=True)
        self.assertNotIn("El subdominio cambia entre mensajes similares", receiver_html)
        self.assertIn("Estado de revisión", receiver_html)
        self.assertNotIn("Categoría detectada", receiver_html)

        click = self.client.post(
            f"/api/emails/{attack['id']}/link-click",
            headers=self.csrf_headers(),
            json={"link_index": 0},
        )
        result = click.get_json()
        self.assertEqual(result["verdict"], "unsafe")
        self.assertEqual(result["threat_category"], attack["ground_truth_label"])
        self.assertGreaterEqual(len(result["clues"]), 2)
        self.assertTrue(result["compromised_by_click"])
        compromised = next(
            email for email in self.client.get("/api/emails").get_json()["emails"]
            if email["id"] == attack["id"]
        )
        self.assertEqual(compromised["status"], "compromised")
        self.assertEqual(compromised["review_label"], f"Comprometido · {THREAT_CATALOG[attack['ground_truth_label']]['name']}")
        self.assertNotIn("action_taken", compromised)
        self.assertTrue(compromised["compromised_by_click"])
        self.assertEqual(compromised["compromise_category"], attack["ground_truth_label"])
        self.assertEqual(compromised["compromise_name"], THREAT_CATALOG[attack["ground_truth_label"]]["name"])
        self.assertEqual(compromised["compromise_clues"], THREAT_CATALOG[attack["ground_truth_label"]]["clues"])
        self.assertTrue(compromised["reviewed_by_user"])
        self.assertNotIn("ground_truth_label", compromised)

        for email in created["emails"]:
            if email["id"] != attack["id"]:
                self.client.post(
                    f"/api/emails/{email['id']}/action",
                    headers=self.csrf_headers(),
                    json={"status": "inspected"},
                )
        irreversible = self.client.post(
            f"/api/emails/{attack['id']}/action",
            headers=self.csrf_headers(),
            json={"status": "inspected"},
        )
        self.assertEqual(irreversible.status_code, 409)
        release = self.client.post(
            f"/api/emails/{attack['id']}/action",
            headers=self.csrf_headers(),
            json={"status": "released_from_quarantine"},
        )
        self.assertEqual(release.status_code, 409)
        allow = self.client.post(
            f"/api/emails/{attack['id']}/action",
            headers=self.csrf_headers(),
            json={"action_taken": "allow"},
        )
        self.assertEqual(allow.status_code, 409)

        audit = self.client.post(f"/api/emails/{attack['id']}/audit", headers=self.csrf_headers(), json={})
        audit_result = audit.get_json()
        self.assertEqual(set(audit_result), {"type", "explanation"})
        self.assertEqual(audit_result["type"], THREAT_CATALOG[attack["ground_truth_label"]]["name"])
        self.assertEqual(audit_result["explanation"], THREAT_CATALOG[attack["ground_truth_label"]]["education"])
        analytics = self.client.get("/api/analytics").get_json()
        self.assertEqual(analytics["link_clicked"], 1)
        self.assertEqual(analytics["unsafe_clicks"], 1)
        self.assertEqual(analytics["correct_decisions"], 2)
        self.assertEqual(analytics["incorrect_decisions"], 1)
        self.assertNotIn("average_risk_score", analytics)
        self.assertNotIn("false_positive_rate", analytics)

    def test_safe_link_click_is_recorded_without_unsafe_click(self):
        headers = self.csrf_headers()
        created = self.client.post(
            "/api/simulate", headers=headers, json={"mode": "normal"}
        ).get_json()["emails"][0]
        result = self.client.post(
            f"/api/emails/{created['id']}/link-click",
            headers=headers,
            json={"link_index": 0},
        )
        self.assertEqual(result.get_json()["verdict"], "safe")
        listed = self.client.get("/api/emails").get_json()["emails"][0]
        self.assertEqual(listed["status"], "inspected")
        self.assertEqual(listed["review_label"], "Seguro")
        self.assertTrue(listed["reviewed_by_user"])
        metrics = self.client.get("/api/analytics").get_json()
        self.assertEqual(metrics["link_clicked"], 1)
        self.assertEqual(metrics["unsafe_clicks"], 0)

    def test_results_are_locked_until_every_current_message_is_answered(self):
        headers = self.csrf_headers()
        created = self.client.post(
            "/api/simulate",
            headers=headers,
            json={
                "mode": "campaign_mixed", "count": 3, "attack_count": 1,
                "seed": 74, "context": "Trabajo",
            },
        ).get_json()
        attack = next(email for email in created["emails"] if email["ground_truth_label"] != "normal")
        normal_messages = [
            email for email in created["emails"] if email["ground_truth_label"] == "normal"
        ]

        progress = self.client.get("/api/emails").get_json()["progress"]
        self.assertEqual(progress["pending_count"], 3)
        self.assertEqual(progress["reviewed_count"], 0)
        locked = self.client.get("/api/analytics")
        self.assertEqual(locked.status_code, 423)
        self.assertEqual(locked.get_json()["pending_count"], 3)
        self.assertEqual(self.client.get("/api/export.csv").status_code, 423)
        locked_page = self.client.get("/analytics").get_data(as_text=True)
        self.assertIn("Resultados bloqueados", locked_page)
        self.assertIn("3 mensajes pendientes", locked_page)
        self.assertIn('aria-disabled="true"', locked_page)

        self.client.post(
            f"/api/emails/{normal_messages[0]['id']}/action",
            headers=headers,
            json={"status": "inspected"},
        )
        self.client.post(
            f"/api/emails/{attack['id']}/link-click",
            headers=headers,
            json={"link_index": 0},
        )
        self.client.post(
            f"/api/emails/{normal_messages[1]['id']}/action",
            headers=headers,
            json={"action_taken": "block"},
        )

        results = self.client.get("/api/analytics")
        self.assertEqual(results.status_code, 200)
        metrics = results.get_json()
        self.assertEqual(metrics["reviewed_count"], 3)
        self.assertEqual(metrics["pending_reviews"], 0)
        self.assertEqual(metrics["correct_decisions"], 1)
        self.assertEqual(metrics["incorrect_decisions"], 2)
        self.assertAlmostEqual(metrics["user_accuracy"], 1 / 3)
        self.assertEqual(metrics["unsafe_clicks"], 1)
        decisions = {item["id"]: item for item in metrics["review_results"]}
        self.assertEqual(decisions[attack["id"]]["decision"], "Hiciste clic en el enlace malicioso")
        self.assertEqual(decisions[attack["id"]]["outcome_label"], "Error")
        self.assertEqual(decisions[normal_messages[0]["id"]]["outcome_label"], "Acierto")
        self.assertEqual(decisions[normal_messages[1]["id"]]["decision"], "Bloqueado")
        self.assertEqual(decisions[normal_messages[1]["id"]]["reason"], "Bloqueaste o pusiste en cuarentena un correo legítimo.")
        types = {item["label"]: item["count"] for item in metrics["message_type_distribution"]}
        self.assertEqual(types, {
            "Correo legítimo": 2,
            CATEGORY_NAMES[attack["ground_truth_label"]]: 1,
        })
        self.assertEqual(self.client.get("/api/export.csv").status_code, 200)

    def test_incident_terminal_records_containment_with_csrf(self):
        headers = self.csrf_headers()
        created = self.client.post(
            "/api/simulate", headers=headers, json={"mode": "worm"}
        ).get_json()["emails"][0]
        email_id = created["id"]
        reviewed = self.client.post(
            f"/api/emails/{email_id}/action",
            headers=headers,
            json={"status": "inspected"},
        )
        self.assertEqual(reviewed.status_code, 200)

        terminal = self.client.get(f"/incident/{email_id}")
        self.assertEqual(terminal.status_code, 200)
        terminal_html = terminal.get_data(as_text=True)
        self.assertIn(
            "<title>Contención de incidente · Ertpo External Attackers</title>",
            terminal_html,
        )
        self.assertIn("Ertpo External Attackers · CONSOLA DE PRÁCTICA", terminal_html)
        self.assertIn("Ertpo External Attackers · MATERIAL DE APOYO", terminal_html)
        self.assertIn("INCIDENTE SIMULADO", terminal_html)
        self.assertIn('id="incident-timer"', terminal_html)
        self.assertIn('data-level="4"', terminal_html)
        self.assertIn('data-duration="135"', terminal_html)
        self.assertIn('id="guide-response-phase"', terminal_html)
        self.assertIn('id="incident-debrief-good"', terminal_html)
        self.assertIn('id="incident-debrief-improve"', terminal_html)
        self.assertIn('id="incident-result-lesson"', terminal_html)
        self.assertIn("02:15", terminal_html)
        self.assertIn('id="incident-objectives-list"', terminal_html)
        self.assertIn('id="guide-open"', terminal_html)
        self.assertIn('<dialog id="dfir-guide"', terminal_html)
        for category in (
            "trojan",
            "ransomware",
            "spyware_adware",
            "worm",
            "macro_program_virus",
            "polymorphic",
        ):
            self.assertIn(f'data-guide-tab="{category}"', terminal_html)
        self.assertIn("Cómo funciona", terminal_html)
        self.assertIn("Cómo te ataca", terminal_html)
        self.assertIn("Consecuencias si no se contiene", terminal_html)
        self.assertIn("Paso a paso en el simulador", terminal_html)
        self.assertIn("100% aislado en el navegador", terminal_html)
        self.assertIn('<dialog id="incident-result"', terminal_html)
        self.assertIn('id="incident-result-guide"', terminal_html)
        self.assertIn("incident_terminal.js", terminal_html)
        terminal_script = self.client.get("/static/js/incident_terminal.js").get_data(as_text=True)
        for phase in ("Detección/Análisis", "Contención", "Erradicación/Recuperación"):
            self.assertIn(phase, terminal_script)
        expected_phases = {
            "trojan": "Detección/Análisis · Contención",
            "ransomware": "Contención · Erradicación/Recuperación",
            "spyware_adware": "Detección/Análisis · Contención",
            "worm": "Detección/Análisis · Contención · Erradicación/Recuperación",
            "macro_program_virus": "Detección/Análisis · Contención · Erradicación/Recuperación",
            "polymorphic": "Detección/Análisis · Contención",
        }
        for scenario, phases in expected_phases.items():
            self.assertIn(f'{scenario}: "{phases}"', terminal_script)
        help_section = terminal_script.split("function showHelp() {", 1)[1].split(
            "function selectGuideTab(", 1
        )[0].lower()
        for threat_name in (
            "troyano",
            "ransomware",
            "spyware",
            "adware",
            "gusano",
            "virus de macro",
            "variante polimórfica",
        ):
            self.assertNotIn(threat_name, help_section)
        self.assertNotIn("identificador de documento inventado", terminal_script)
        for command in ("ps -aux", "netstat -ano", "kill -9 <PID>", "block <IP>"):
            self.assertIn(command, terminal_script)
        self.assertIn('input.addEventListener("paste"', terminal_script)
        self.assertIn('output.addEventListener("selectstart"', terminal_script)
        self.assertIn('document.addEventListener("copy"', terminal_script)
        self.assertIn("Sintaxis incompleta: kill requiere un PID numérico.", terminal_script)
        self.assertIn('writeLine("1140    sim       navegador-de-practica [ACTIVO]")', terminal_script)
        self.assertIn('writeLine("2381    sim       visor-documentos-demo [ACTIVO]")', terminal_script)
        self.assertIn("uniqueRandomIntegers(indicatorCount, 41000, 64000)", terminal_script)
        self.assertIn('category === "worm" && !state.connectionBlocked.size', terminal_script)
        self.assertIn("state.wormSpreadCount = spreadCount", terminal_script)
        self.assertIn("macroHasResidual && !state.macroResidualDetected", terminal_script)
        self.assertIn("profile.objectives.splice(verifyObjectiveIndex, 0, residualObjective)", terminal_script)
        self.assertIn("Detener el proceso hijo residual", terminal_script)
        self.assertIn("Bloquear la conexión residual", terminal_script)
        self.assertIn('resultTitle.textContent = "HAS FALLADO"', terminal_script)
        self.assertIn('resultTitle.textContent = "INCIDENTE CONTENIDO"', terminal_script)
        self.assertIn("resultPanel.showModal()", terminal_script)
        self.assertIn("resultGuideButton.hidden = false", terminal_script)
        terminal_styles = self.client.get("/static/css/app.css").get_data(as_text=True)
        self.assertIn("-webkit-user-select: none; user-select: none;", terminal_styles)
        self.assertIn(
            ".incident-lost .incident-result-dialog > .eyebrow { color: var(--alert); }",
            terminal_styles,
        )
        self.assertIn(
            ".incident-result-actions button:focus-visible, .incident-result-actions a:focus-visible",
            terminal_styles,
        )
        review = self.client.get("/api/analytics").get_json()["review_results"][0]
        self.assertTrue(review["incident_eligible"])
        self.assertEqual(review["incident_level"], 4)
        self.assertEqual(review["incident_duration_seconds"], 135)
        self.assertFalse(review["incident_contained"])

        endpoint = f"/api/emails/{email_id}/contain"
        self.assertEqual(
            self.client.post(endpoint, json={"elapsed_seconds": 18}).status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                endpoint, headers=headers, json={"elapsed_seconds": 136}
            ).status_code,
            400,
        )
        saved = self.client.post(
            endpoint, headers=headers, json={"elapsed_seconds": 18}
        )
        self.assertEqual(saved.status_code, 200)
        self.assertEqual(saved.get_json(), {"contained": True, "elapsed_seconds": 18})

        connection = sqlite3.connect(self.app.config["DATABASE"])
        try:
            row = connection.execute(
                "SELECT incident_contained, incident_elapsed_seconds, incident_contained_at "
                "FROM emails WHERE id = ?",
                (email_id,),
            ).fetchone()
        finally:
            connection.close()
        self.assertEqual(row[0:2], (1, 18))
        self.assertTrue(row[2])
        review = self.client.get("/api/analytics").get_json()["review_results"][0]
        self.assertTrue(review["incident_contained"])
        self.assertEqual(review["incident_elapsed_seconds"], 18)

    def test_tactical_attempts_are_anonymous_csrf_protected_and_aggregated(self):
        headers = self.csrf_headers()
        email = self.client.post(
            "/api/simulate", headers=headers, json={"mode": "polymorphic"}
        ).get_json()["emails"][0]
        email_id = email["id"]
        reviewed = self.client.post(
            f"/api/emails/{email_id}/action",
            headers=headers,
            json={"status": "inspected"},
        )
        self.assertEqual(reviewed.status_code, 200)

        endpoint = f"/api/emails/{email_id}/incident-attempt"
        failed_actions = [
            {"action": "inspect_processes", "result": "valid"},
            {"action": "stop_process", "result": "out_of_order"},
            {"action": "invalid", "result": "syntax_error"},
            {"action": "invalid", "result": "invalid_command"},
            {"action": "block_connection", "result": "decoy_action"},
            {"action": "inspect_connections", "result": "valid"},
            {"action": "compare", "result": "valid"},
        ]
        self.assertEqual(
            self.client.post(
                endpoint,
                json={"success": False, "elapsed_seconds": 37, "actions": failed_actions},
            ).status_code,
            400,
        )
        raw_command = self.client.post(
            endpoint,
            headers=headers,
            json={
                "success": False,
                "elapsed_seconds": 37,
                "actions": [{"action": "kill -9 1140", "result": "decoy_action"}],
            },
        )
        self.assertEqual(raw_command.status_code, 400)
        malformed = self.client.post(
            endpoint,
            headers=headers,
            json={
                "success": False,
                "elapsed_seconds": 37,
                "actions": [{"action": [], "result": {}}],
            },
        )
        self.assertEqual(malformed.status_code, 400)
        failed = self.client.post(
            endpoint,
            headers=headers,
            json={
                "success": False,
                "elapsed_seconds": 37,
                "actions": failed_actions,
            },
        )
        self.assertEqual(failed.status_code, 200)

        successful = self.client.post(
            endpoint,
            headers=headers,
            json={
                "success": True,
                "elapsed_seconds": 22,
                "actions": [
                    {"action": "inspect_processes", "result": "valid"},
                    {"action": "inspect_connections", "result": "valid"},
                    {"action": "compare", "result": "valid"},
                    {"action": "stop_process", "result": "valid"},
                    {"action": "block_connection", "result": "valid"},
                ],
            },
        )
        self.assertEqual(successful.status_code, 200)
        self.assertEqual(successful.get_json()["commands_total"], 5)

        analytics = self.client.get("/api/analytics").get_json()
        attempts = analytics["incident_attempts"]
        self.assertEqual(len(attempts), 2)
        failed_attempt = attempts[0]
        self.assertEqual(failed_attempt["level"], 6)
        self.assertFalse(failed_attempt["success"])
        self.assertEqual(failed_attempt["time_used_seconds"], 37)
        self.assertEqual(failed_attempt["time_limit_seconds"], 165)
        self.assertEqual(failed_attempt["commands_total"], 7)
        self.assertEqual(failed_attempt["syntax_errors"], 1)
        self.assertEqual(failed_attempt["invalid_commands"], 1)
        self.assertEqual(failed_attempt["out_of_order_actions"], 1)
        self.assertEqual(failed_attempt["decoy_actions"], 1)
        self.assertAlmostEqual(failed_attempt["tactical_accuracy"], 3 / 7)
        self.assertNotIn("email_id", failed_attempt)
        self.assertNotIn("kill", json.dumps(failed_attempt["action_sequence"]))

        level_six = next(
            item for item in analytics["incident_level_summary"] if item["level"] == 6
        )
        self.assertEqual(level_six["attempts"], 2)
        self.assertEqual(level_six["success_rate"], 0.5)
        self.assertEqual(level_six["average_resolution_seconds"], 22)
        self.assertEqual(
            {item["label"]: item["count"] for item in level_six["frequent_errors"]},
            {
                "Acciones fuera de orden": 1,
                "Acciones sobre señuelos": 1,
                "Comandos inválidos": 1,
            },
        )
        review = analytics["review_results"][0]
        self.assertTrue(review["incident_contained"])
        self.assertEqual(review["incident_elapsed_seconds"], 22)
        exported = self.client.get("/api/analytics/incident-attempts.csv")
        self.assertEqual(exported.status_code, 200)
        exported_rows = list(csv.reader(io.StringIO(exported.get_data(as_text=True))))
        self.assertEqual(len(exported_rows), 3)
        self.assertEqual(
            exported_rows[1][:7],
            ["6", "fallo", "37", "165", "7", "3", "1"],
        )
        self.assertEqual(exported_rows[2][:7], ["6", "éxito", "22", "165", "5", "0", "0"])
        self.assertRegex(exported_rows[1][7], r"^\d{4}-\d\d-\d\dT")
        csv_text = exported.get_data(as_text=True)
        self.assertNotIn("email_id", csv_text)
        self.assertNotIn("subject", csv_text)
        self.assertNotIn("kill", csv_text)

    def test_each_threat_has_an_independent_incident_level_and_timer(self):
        expected = {
            "trojan": (1, "Troyano", 75, "01:15"),
            "ransomware": (2, "Ransomware", 140, "02:20"),
            "spyware_adware": (3, "Spyware / Adware", 90, "01:30"),
            "worm": (4, "Gusano", 135, "02:15"),
            "macro_program_virus": (5, "Virus de macro", 95, "01:35"),
            "polymorphic": (6, "Variante polimórfica", 165, "02:45"),
        }
        expected_lessons = {
            "trojan": "Troyano: correlaciona el PID con su conexión; detén solo el proceso sospechoso y bloquea el destino simulado.",
            "ransomware": "Ransomware: detén el cifrador y bloquea su destino antes de recuperar los archivos de prueba.",
            "spyware_adware": "Spyware/Adware: correlaciona el componente con su destino, detenlo y bloquea la telemetría simulada.",
            "worm": "Gusano: rastrea el origen con trace, aísla primero la red y luego detén el replicante.",
            "macro_program_virus": "Virus de macro: inspecciona el documento, ponlo en cuarentena y verifica que no quede actividad residual.",
            "polymorphic": "Variante polimórfica: compara procesos y conexiones antes de contener cada PID y cada destino.",
        }
        self.assertEqual(set(INCIDENT_PROFILES), set(expected))
        headers = self.csrf_headers()

        for mode, (level, name, duration, timer) in expected.items():
            with self.subTest(mode=mode):
                email = self.client.post(
                    "/api/simulate", headers=headers, json={"mode": mode}
                ).get_json()["emails"][0]
                email_id = email["id"]
                reviewed = self.client.post(
                    f"/api/emails/{email_id}/action",
                    headers=headers,
                    json={"status": "inspected"},
                )
                self.assertEqual(reviewed.status_code, 200)

                terminal = self.client.get(f"/incident/{email_id}")
                self.assertEqual(terminal.status_code, 200)
                html = terminal.get_data(as_text=True)
                self.assertIn(f'data-level="{level}"', html)
                self.assertIn(f'data-duration="{duration}"', html)
                self.assertIn(f'data-lesson="{expected_lessons[mode]}"', html)
                self.assertIn(f"{timer}</strong>", html)
                self.assertIn(f"Nivel {level} — {name}", html)
                self.assertIn(
                    f"<div><span>ESCENARIO</span><strong>{name}</strong></div>",
                    html,
                )

                result = self.client.get("/api/analytics").get_json()
                review = next(
                    item for item in result["review_results"] if item["id"] == email_id
                )
                self.assertTrue(review["incident_eligible"])
                self.assertEqual(review["incident_level"], level)
                self.assertEqual(review["incident_duration_seconds"], duration)

                endpoint = f"/api/emails/{email_id}/contain"
                too_late = self.client.post(
                    endpoint,
                    headers=headers,
                    json={"elapsed_seconds": duration + 1},
                )
                self.assertEqual(too_late.status_code, 400)
                saved = self.client.post(
                    endpoint,
                    headers=headers,
                    json={"elapsed_seconds": duration},
                )
                self.assertEqual(saved.status_code, 200)
                self.assertEqual(saved.get_json()["elapsed_seconds"], duration)

    def test_incident_terminal_rejects_non_error_and_legitimate_messages(self):
        headers = self.csrf_headers()
        correct_threat = self.client.post(
            "/api/simulate", headers=headers, json={"mode": "trojan"}
        ).get_json()["emails"][0]
        correct_url = f"/api/emails/{correct_threat['id']}/action"
        self.client.post(correct_url, headers=headers, json={"status": "blocked"})
        response = self.client.get(f"/incident/{correct_threat['id']}")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            self.client.post(
                f"/api/emails/{correct_threat['id']}/contain",
                headers=headers,
                json={"elapsed_seconds": 10},
            ).status_code,
            409,
        )

        legitimate = self.client.post(
            "/api/simulate", headers=headers, json={"mode": "normal"}
        ).get_json()["emails"][0]
        false_positive_url = f"/api/emails/{legitimate['id']}/action"
        self.client.post(
            false_positive_url, headers=headers, json={"action_taken": "block"}
        )
        self.assertEqual(self.client.get(f"/incident/{legitimate['id']}").status_code, 302)
        self.assertEqual(
            self.client.post(
                f"/api/emails/{legitimate['id']}/contain",
                headers=headers,
                json={"elapsed_seconds": 10},
            ).status_code,
            409,
        )


if __name__ == "__main__":
    unittest.main()
