"""Generación reproducible de mensajes realistas para ejercicios defensivos."""

from __future__ import annotations

import random
import uuid

MODES = (
    "normal", "trojan", "ransomware", "spyware_adware", "worm",
    "macro_program_virus", "polymorphic",
)
ATTACHMENTS = (
    "none", "macro_doc", "exe_stub", "archive_zip", "script_sim",
    "document_sample", "notice_sample", "receipt_sample",
)
MIXED_CAMPAIGN = "campaign_mixed"
CONTEXT_OPTIONS = (
    "Trabajo", "Universidad", "Escuela", "Recepción de dinero",
    "Ofertas de compras", "Cupones", "Partes o infracciones",
    "Ofertas laborales", "Recuperación de correo", "Seguridad de correos",
)
CAMPAIGN_ATTACK_MODES = (
    "trojan", "ransomware", "spyware_adware", "worm",
    "macro_program_virus", "polymorphic",
)

THREAT_CATALOG = {
    "normal": {
        "name": "Correo legítimo",
        "education": "Mensaje cotidiano operativo, sin indicadores maliciosos; dirige a rutas internas esperadas.",
        "clues": [
            "El tono es informativo y no exige acciones bajo presión.",
            "El dominio del remitente coincide exactamente con el enlace.",
            "No solicita credenciales ni descarga de ejecutables.",
        ],
    },
    "trojan": {
        "name": "Troyano",
        "education": "Suplanta un recurso o herramienta legítima para inducir la descarga o apertura de carga maliciosa.",
        "clues": [
            "Ofrece un recurso o actualización inesperada disfrazada de herramienta útil.",
            "El dominio del enlace presenta variaciones sutiles (typosquatting o combosquatting).",
            "Combina urgencia o curiosidad para evitar que verifiques el remitente.",
        ],
    },
    "ransomware": {
        "name": "Ransomware",
        "education": "Busca comprometer el equipo mediante archivos comprimidos o enlaces trampa para cifrar información.",
        "clues": [
            "Presiona con bloqueos inminentes de cuenta, pagos o archivos retenidos.",
            "Usa subdominios engañosos que anteponen el nombre de la institución.",
            "Induce a abrir comprobantes o expedientes urgentes.",
        ],
    },
    "spyware_adware": {
        "name": "Spyware / Adware",
        "education": "Intenta capturar credenciales, rastrear actividad o redirigir a portales de recolección de datos.",
        "clues": [
            "Invita a revisar actividad, beneficios o preferencias mediante tokens de sesión.",
            "Emplea caracteres homográficos o acortadores para ocultar el destino real.",
            "Utiliza tonos cotidianos o promocionales para bajar la guardia.",
        ],
    },
    "worm": {
        "name": "Gusano",
        "education": "Diseñado para propagarse aprovechando cadenas de reenvío o listas de contactos internos.",
        "clues": [
            "Incentiva explícitamente a reenviar el aviso a otros compañeros o contactos.",
            "Apela a comunicados colectivos o alertas compartidas.",
            "La ruta de destino no corresponde a un portal institucional estándar.",
        ],
    },
    "macro_program_virus": {
        "name": "Virus de macro",
        "education": "Utiliza documentos ofimáticos que solicitan habilitar macros o contenido activo para ejecutarse.",
        "clues": [
            "Pide revisar planillas, actas o formularios con instrucciones de habilitar edición.",
            "Usa pretextos administrativos rutinarios para parecer inofensivo.",
            "El enlace o archivo apunta a un entorno externo no oficial.",
        ],
    },
    "polymorphic": {
        "name": "Variante polimórfica",
        "education": "Altera constantemente remitentes, identificadores y rutas para evadir filtros estáticos.",
        "clues": [
            "Incluye códigos de seguimiento o subdominios dinámicos atípicos.",
            "Mezcla psicología inversa o avisos breves para provocar clics por descuido.",
            "El dominio base difiere ligeramente del dominio oficial del remitente.",
        ],
    },
}

_CONTEXT_DETAILS = {
    "Trabajo": {
        "purpose": "la coordinación de proyectos y documentación interna",
        "department": "Coordinación de Operaciones",
        "institution": "Grupo Empresarial Meridiano",
        "domain": "grupo-meridiano",
        "typo_domains": (
            "grupo-meridian0", "grupomeridiano-soporte",
            "grupo-meridiano.portal-interno", "g-meridiano-docs",
        ),
    },
    "Universidad": {
        "purpose": "el seguimiento académico y trámites semestrales",
        "department": "Secretaría de Estudios",
        "institution": "Universidad Técnica del Pacífico",
        "domain": "utpacifico",
        "typo_domains": (
            "utpacif1co", "utpacifico-alumnos",
            "utpacifico.acceso-campus", "portal-utpacifico",
        ),
    },
    "Escuela": {
        "purpose": "las circulares y actividades de la comunidad escolar",
        "department": "Inspectoría General",
        "institution": "Colegio San Cristóbal",
        "domain": "colegiosancristobal",
        "typo_domains": (
            "colegiosancrist0bal", "colegiosancristobal-apoderados",
            "colegiosancristobal.comunicados-web", "c-sancristobal",
        ),
    },
    "Recepción de dinero": {
        "purpose": "la gestión de abonos y transferencias pendientes",
        "department": "Departamento de Tesorería",
        "institution": "Banco Austral",
        "domain": "bancoaustral",
        "typo_domains": (
            "bancoaustra1", "bancoaustral-transferencias",
            "bancoaustral.verificacion-abono", "pagos-bancoaustral",
        ),
    },
    "Ofertas de compras": {
        "purpose": "las promociones y seguimiento de pedidos",
        "department": "Atención al Cliente",
        "institution": "Almacenes Central",
        "domain": "almacenescentral",
        "typo_domains": (
            "almacenescentra1", "almacenescentral-pedidos",
            "almacenescentral.despacho-express", "ofertas-almacenescentral",
        ),
    },
    "Cupones": {
        "purpose": "los beneficios y códigos de descuento vigentes",
        "department": "Programa de Beneficios",
        "institution": "Club Alianza",
        "domain": "clubalianza",
        "typo_domains": (
            "clubal1anza", "clubalianza-canje",
            "clubalianza.cupones-activos", "beneficios-clubalianza",
        ),
    },
    "Partes o infracciones": {
        "purpose": "las notificaciones de tránsito y regularización vial",
        "department": "Juzgado de Policía Local",
        "institution": "Dirección de Tránsito Municipal",
        "domain": "transitomunicipal",
        "typo_domains": (
            "transitomunic1pal", "transitomunicipal-multas",
            "transitomunicipal.consulta-infraccion", "portal-transitomunicipal",
        ),
    },
    "Ofertas laborales": {
        "purpose": "los procesos de selección y postulaciones",
        "department": "Selección y Talento",
        "institution": "Consultora Talento Sur",
        "domain": "talentosur",
        "typo_domains": (
            "talent0sur", "talentosur-postulaciones",
            "talentosur.entrevista-online", "rrhh-talentosur",
        ),
    },
    "Recuperación de correo": {
        "purpose": "el respaldo y restablecimiento de acceso a buzones",
        "department": "Soporte de Cuentas",
        "institution": "Servicios Cloud Correo",
        "domain": "cloudcorreo",
        "typo_domains": (
            "c1oudcorreo", "cloudcorreo-recuperacion",
            "cloudcorreo.soporte-acceso", "ayuda-cloudcorreo",
        ),
    },
    "Seguridad de correos": {
        "purpose": "la protección y monitoreo de sesiones activas",
        "department": "Centro de Seguridad Digital",
        "institution": "Red Corporativa Segura",
        "domain": "redcorporativa",
        "typo_domains": (
            "redc0rporativa", "redcorporativa-alerta",
            "redcorporativa.validar-sesion", "seguridad-redcorporativa",
        ),
    },
}

_NORMAL_ATTACHMENT_PROFILES = {
    "Trabajo": ("none", "document_sample", "none"),
    "Universidad": ("none", "document_sample", "notice_sample"),
    "Escuela": ("none", "notice_sample"),
    "Recepción de dinero": ("none", "receipt_sample"),
    "Ofertas de compras": ("none", "receipt_sample", "none"),
    "Cupones": ("none", "receipt_sample", "none"),
    "Partes o infracciones": ("none", "notice_sample"),
    "Ofertas laborales": ("none", "document_sample", "none"),
    "Recuperación de correo": ("none", "notice_sample"),
    "Seguridad de correos": ("none", "notice_sample"),
}

_THREAT_ATTACHMENT_PROFILES = {
    "trojan": ("none", "exe_stub", "archive_zip"),
    "ransomware": ("none", "archive_zip", "document_sample"),
    "spyware_adware": ("none", "script_sim", "receipt_sample"),
    "worm": ("none", "notice_sample", "archive_zip"),
    "macro_program_virus": ("macro_doc", "document_sample", "none"),
    "polymorphic": ("none", "archive_zip", "macro_doc", "script_sim"),
}

_NORMAL_MESSAGE_VARIANTS = (
    (
        "Resumen semanal · {context}",
        "Te comparto la actualización correspondiente a {purpose}. Todo quedó ordenado en el repositorio habitual por si necesitas revisarlo durante la semana.",
    ),
    (
        "Comprobante de registro · {context}",
        "Confirmamos que la gestión vinculada a {purpose} fue procesada sin observaciones. Puedes consultar el detalle en tu panel cuando lo estimes conveniente.",
    ),
    (
        "Cronograma actualizado · {context}",
        "Se publicaron las fechas y referencias actualizadas sobre {purpose}. No requiere respuesta inmediata; queda disponible para tu consulta.",
    ),
    (
        "Minuta y acuerdos · {context}",
        "Dejamos consolidados los puntos tratados respecto a {purpose}. Si detectas algún alcance pendiente, lo revisamos en la próxima sesión.",
    ),
    (
        "Aviso informativo · {context}",
        "Te informamos que ya se encuentra disponible la documentación asociada a {purpose} dentro del portal institucional.",
    ),
    (
        "Seguimiento de solicitud · {context}",
        "Tu requerimiento relacionado con {purpose} continúa en curso dentro de los plazos normales. Te dejamos el enlace directo al historial.",
    ),
)

_NORMAL_GREETINGS = (
    "Hola,",
    "Estimado/a,",
    "Buen día,",
    "Buenas tardes,",
    "Hola, ¿qué tal?",
)
_NORMAL_CLOSINGS = (
    "Saludos cordiales,",
    "Atentamente,",
    "Quedamos atentos,",
    "Muchas gracias,",
    "Que tengas buena jornada,",
)
_NORMAL_LINK_PATHS = (
    "/portal/consulta",
    "/documentos/resumen",
    "/historial/detalle",
    "/panel/seguimiento",
    "/informacion/general",
)

# Variantes de amenazas organizadas por estilo psicológico:
# urgencia/alarma, tono tranquilo/rutinario y psicología inversa/curiosidad
_THREAT_TONE_VARIANTS = {
    "urgent": (
        (
            "AVISO URGENTE: Acción requerida en menos de 24 horas ({context})",
            "Nuestro sistema detectó una inconsistencia crítica vinculada a {purpose}. Si no validas tus datos antes del cierre de hoy, el acceso quedará suspendido automáticamente.",
        ),
        (
            "Último aviso · Bloqueo preventivo programado ({context})",
            "Se ha emitido una orden de restricción temporal sobre tu registro en {purpose}. Confirma tu identidad de inmediato para evitar la cancelación definitiva.",
        ),
        (
            "Notificación prioritaria: Irregularidad detectada ({context})",
            "Registramos un movimiento no autorizado asociado a {purpose}. Revisa el expediente adjunto o ingresa al enlace de verificación antes de que expire el plazo.",
        ),
    ),
    "calm": (
        (
            "Actualización rutinaria · {context}",
            "Cuando tengas un momento disponible, por favor dale un vistazo al documento actualizado de {purpose}. Es solo para mantener al día los registros del mes.",
        ),
        (
            "Respaldo de información · {context}",
            "Te dejo por aquí la copia de respaldo correspondiente a {purpose}. No es urgente, pero conviene que confirmes que los datos aparecen correctos.",
        ),
        (
            "Copia de comprobante · {context}",
            "Adjuntamos el detalle operativo generado hoy para {purpose}. Si ya estabas al tanto de este movimiento, puedes revisarlo directamente en el enlace.",
        ),
    ),
    "reverse_psychology": (
        (
            "Probablemente no aplique a tu caso · {context}",
            "Estamos depurando registros antiguos de {purpose}. Lo más seguro es que tu cuenta ya esté excluida, así que no hace falta que entres salvo que quieras verificar si sigues en la lista de baja.",
        ),
        (
            "No es obligatorio responder · Aviso de {context}",
            "Este comunicado sobre {purpose} es meramente opcional. Solo quienes deseen conservar los beneficios actuales deben confirmar su estado en el enlace antes del viernes.",
        ),
        (
            "Revisión opcional antes del cierre · {context}",
            "Si ya completaste tu trámite de {purpose}, ignora este mensaje. En caso contrario, dejamos el acceso directo por si prefieres evitar gestiones presenciales después.",
        ),
    ),
    "social_propagation": (
        (
            "Compartir con el equipo · Aviso importante de {context}",
            "Por favor reenvía este enlace a tus compañeros vinculados a {purpose} para que todos descarguen la actualización antes de la próxima jornada.",
        ),
        (
            "Comunicado interno para difusión · {context}",
            "Solicitamos apoyar la difusión de esta circular sobre {purpose}. Cada integrante debe abrir el recurso y confirmar recepción en el formulario.",
        ),
    ),
}

_THREAT_EXTRA_SENDER_PREFIXES = (
    "Notificaciones",
    "Soporte Técnico",
    "Administración",
    "Gestión Documental",
    "Verificación",
    "Atención Prioritaria",
)

_THREAT_LINK_PATHS = (
    "/auth/verificar?token={token}&ref={context}",
    "/secure/validacion-{sample}?area={context}",
    "/doc/descarga-directa?id={token}&cat={context}",
    "/acceso/confirmar-estado?sesion={token}&m={sample}",
    "/s/{short_code}",
)

_CONTEXT_QUERY_VALUES = {
    "Trabajo": "trabajo",
    "Universidad": "universidad",
    "Escuela": "escuela",
    "Recepción de dinero": "abono",
    "Ofertas de compras": "pedido",
    "Cupones": "beneficio",
    "Partes o infracciones": "infraccion",
    "Ofertas laborales": "postulacion",
    "Recuperación de correo": "recuperacion",
    "Seguridad de correos": "seguridad",
}


def _normal_message_copy(
    rng: random.Random, context: str, details: dict
) -> tuple[str, str, str]:
    subject_template, body_template = rng.choice(_NORMAL_MESSAGE_VARIANTS)
    subject = subject_template.format(context=context)
    greeting = rng.choice(_NORMAL_GREETINGS)
    closing = rng.choice(_NORMAL_CLOSINGS)
    signature = f"{closing}\n{details['department']}\n{details['institution']}"
    body = (
        f"{greeting}\n\n"
        f"{body_template.format(purpose=details['purpose'])}\n\n"
        f"{signature}"
    )
    link = (
        f"https://{details['domain']}.example.invalid"
        f"{rng.choice(_NORMAL_LINK_PATHS)}"
    )
    return subject, body, link


def _threat_message_copy(
    rng: random.Random, mode: str, context: str, details: dict
) -> tuple[str, str, str, str]:
    if mode == "worm":
        tone = rng.choice(("social_propagation", "urgent", "calm"))
    elif mode == "polymorphic":
        tone = rng.choice(("reverse_psychology", "calm", "urgent"))
    else:
        tone = rng.choice(("urgent", "calm", "reverse_psychology"))

    subject_template, body_template = rng.choice(_THREAT_TONE_VARIANTS[tone])
    sample = rng.randrange(100, 999)
    subject = subject_template.format(context=context)
    if mode == "polymorphic":
        subject = f"{subject} [Ref #{sample}]"

    greeting = rng.choice(_NORMAL_GREETINGS)
    closing = rng.choice(_NORMAL_CLOSINGS)
    sender_area = rng.choice(
        (details["department"], rng.choice(_THREAT_EXTRA_SENDER_PREFIXES))
    )

    spoofed_domain = rng.choice(details["typo_domains"])
    sender = (
        f"{sender_area} · {details['institution']} "
        f"<avisos@{spoofed_domain}.invalid>"
    )

    body = (
        f"{greeting}\n\n"
        f"{body_template.format(purpose=details['purpose'])}\n\n"
        f"{closing}\n"
        f"{sender_area}\n"
        f"{details['institution']}"
    )

    context_value = _CONTEXT_QUERY_VALUES[context]
    token = f"{rng.randrange(100000, 999999):x}{sample}"
    short_code = f"{rng.choice('abcdefghjkmnpqrstuvwxyz')}{sample}{rng.choice('xyz')}"
    link_path = rng.choice(_THREAT_LINK_PATHS).format(
        context=context_value,
        sample=sample,
        token=token,
        short_code=short_code,
    )
    link = f"https://{spoofed_domain}.invalid{link_path}"
    return subject, body, link, sender


def generate_email(
    mode: str = "normal",
    *,
    iteration: int = 0,
    seed: int | None = None,
    subject: str | None = None,
    body: str | None = None,
    sender: str | None = None,
    recipient: str | None = None,
    campaign_id: str | None = None,
    campaign_mixed: bool = False,
    context: str | None = "Trabajo",
) -> dict:
    """Construye un mensaje realista con enlaces reservados y sin adjuntos ejecutables."""
    if mode not in MODES:
        raise ValueError(f"Modo no reconocido: {mode}")
    if context is not None and context not in CONTEXT_OPTIONS:
        raise ValueError(f"Contexto no reconocido: {context}")

    rng = random.Random(seed if seed is not None else iteration)
    effective_context = context or "Trabajo"
    details = _CONTEXT_DETAILS[effective_context]

    if mode == "normal":
        attachment_profile = rng.choice(_NORMAL_ATTACHMENT_PROFILES[effective_context])
        generated_subject, generated_body, link = _normal_message_copy(
            rng, effective_context, details
        )
        default_sender = (
            f"{details['department']} · {details['institution']} "
            f"<notificaciones@{details['domain']}.example.invalid>"
        )
    else:
        attachment_profile = rng.choice(_THREAT_ATTACHMENT_PROFILES[mode])
        (
            generated_subject,
            generated_body,
            link,
            default_sender,
        ) = _threat_message_copy(rng, mode, effective_context, details)

    return {
        "mode": mode,
        "sender": sender or default_sender,
        "recipient": recipient or "usuario@empresa-local.invalid",
        "subject": subject if subject is not None else generated_subject,
        "body": body if body is not None else generated_body,
        "links": [link],
        "attachment_profile": attachment_profile,
        "ground_truth_label": mode,
        "campaign_id": campaign_id,
        "campaign_mixed": campaign_mixed,
        "context": context,
    }


def generate_batch(mode: str = "normal", count: int = 10, *, seed: int = 1) -> list[dict]:
    """Genera lote acotado y determinista de mensajes sintéticos."""
    if not 1 <= count <= 50:
        raise ValueError("El lote debe contener entre 1 y 50 mensajes.")
    return [generate_email(mode, iteration=i, seed=seed + i) for i in range(count)]


def generate_campaign(
    count: int, attack_count: int, *, seed: int = 1, context: str = "Trabajo"
) -> list[dict]:
    """Crea una campaña mixta; mezcla mensajes legítimos y amenazas con estilos variados."""
    if not 1 <= count <= 50:
        raise ValueError("La campaña debe contener entre 1 y 50 mensajes.")
    if not 0 <= attack_count <= count:
        raise ValueError("La cantidad de ataques debe estar entre 0 y el total de mensajes.")
    if context not in CONTEXT_OPTIONS:
        raise ValueError("Selecciona un contexto de correo válido.")

    rng = random.Random(seed)
    campaign_id = str(uuid.uuid4())
    modes = [rng.choice(CAMPAIGN_ATTACK_MODES) for _ in range(attack_count)]
    labels = modes + ["normal"] * (count - attack_count)
    rng.shuffle(labels)

    details = _CONTEXT_DETAILS[context]
    messages = []
    for index, mode in enumerate(labels):
        if mode == "normal":
            subject, formal_body, link = _normal_message_copy(rng, context, details)
            attachment = rng.choice(_NORMAL_ATTACHMENT_PROFILES[context])
            sender = (
                f"{details['department']} · {details['institution']} "
                f"<notificaciones@{details['domain']}.example.invalid>"
            )
        else:
            subject, formal_body, link, sender = _threat_message_copy(
                rng, mode, context, details
            )
            attachment = rng.choice(_THREAT_ATTACHMENT_PROFILES[mode])

        message = generate_email(
            mode,
            iteration=index,
            seed=seed + index,
            subject=subject,
            body=formal_body,
            sender=sender,
            campaign_id=campaign_id,
            campaign_mixed=True,
            context=context,
        )
        message["attachment_profile"] = attachment
        message["links"] = [link] if link else []
        messages.append(message)

    return messages