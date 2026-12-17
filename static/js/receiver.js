(() => {
  const list = document.querySelector("#email-list");
  if (!list) return;
  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const detail = document.querySelector("#email-detail");
  const filters = document.querySelector("#filters");
  const dialog = document.querySelector("#link-verdict");
  const verdictContent = document.querySelector("#verdict-content");
  const countLabel = document.querySelector("#inbox-count");
  const progressLabel = document.querySelector("#review-progress");
  const clearButton = document.querySelector("#clear-inbox");
  let emails = [];
  let selectedId = null;

  const node = (tag, text, className) => {
    const element = document.createElement(tag);
    if (text !== undefined) element.textContent = String(text);
    if (className) element.className = className;
    return element;
  };
  const badge = (text, className) => node("span", text, `badge ${className}`);
  const actionLabel = email => email.review_label || "Sin revisar";
  const actionSeverity = email => email.review_label_class || "pending";

  async function postJson(url, payload) {
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(payload || {})
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "No se pudo completar la acción.");
    return result;
  }

  function showEmptyViewer(message = "Selecciona un mensaje de la lista para revisar su contenido.") {
    detail.replaceChildren();
    const empty = node("div", undefined, "inspection-empty");
    empty.append(node("span", "✉", "empty-icon"));
    empty.append(node("h2", "Visor de correo"));
    empty.append(node("p", message));
    detail.append(empty);
    selectedId = null;
  }

  async function load() {
    const response = await fetch("/api/emails");
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "No se pudo cargar la bandeja.");
    emails = result.emails;
    const selectedState = filters.elements.review_state.value;
    const visibleEmails = selectedState
      ? emails.filter(email => email.review_state === selectedState)
      : emails;
    document.dispatchEvent(new CustomEvent("ertpo:round-progress", { detail: result.progress }));
    const progress = result.progress;
    progressLabel.textContent = progress.pending_count
      ? `Faltan ${progress.pending_count} de ${progress.total_count} mensajes por revisar.`
      : progress.total_count
        ? `Ronda revisada: ${progress.reviewed_count} de ${progress.total_count}. Resultados habilitados.`
        : "Aún no hay mensajes en la ronda actual.";
    countLabel.textContent = `Mensajes en vista: ${visibleEmails.length} de ${emails.length}`;
    list.replaceChildren();
    if (!visibleEmails.length) {
      const emptyMessage = emails.length
        ? "No hay mensajes que coincidan con este estado de revisión."
        : "No hay mensajes en esta ronda. Inicia una simulación para crear una.";
      list.append(node("p", emptyMessage, "empty-state"));
      showEmptyViewer();
      return;
    }

    visibleEmails.forEach(email => {
      const item = node("button", undefined, `message-row${email.id === selectedId ? " selected" : ""}`);
      item.type = "button";
      item.setAttribute("role", "listitem");
      item.dataset.emailId = String(email.id);
      item.setAttribute("aria-label", `Abrir correo: ${email.subject}`);
      const heading = node("span", email.subject, "message-subject");
      const sender = node("span", email.sender, "message-sender");
      const metadata = node("span", undefined, "message-metadata");
      metadata.append(node("time", new Date(email.timestamp).toLocaleString()));
      const state = node("span", undefined, "message-state");
      state.append(badge(actionLabel(email), actionSeverity(email)));
      item.append(heading, sender, metadata, state);
      item.addEventListener("click", () => show(email));
      list.append(item);
    });

    const selected = visibleEmails.find(email => email.id === selectedId);
    if (selected) show(selected);
    else showEmptyViewer();
  }

  function labeledValue(label, value, className = "") {
    const row = node("div", undefined, `mail-field ${className}`.trim());
    row.append(node("dt", label));
    row.append(node("dd", value));
    return row;
  }

  function attachmentPreview(email) {
    const figure = node("figure", undefined, "attachment-preview");
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 640 330");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Previsualización gráfica ficticia del adjunto emulado");
    const add = (tag, attributes, text) => {
      const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
      Object.entries(attributes).forEach(([name, value]) => element.setAttribute(name, value));
      if (text !== undefined) element.textContent = text;
      svg.append(element);
      return element;
    };
    const senderName = String(email.sender || "")
      .split("<")[0].replace("(simulada)", "").trim().slice(0, 68) || "Institución ficticia";
    const subject = String(email.subject || "Aviso de práctica").slice(0, 76);
    add("rect", { x: 1, y: 1, width: 638, height: 328, rx: 12, class: "preview-paper" });
    add("rect", { x: 1, y: 1, width: 638, height: 66, rx: 12, class: "preview-header" });
    add("rect", { x: 1, y: 54, width: 638, height: 13, class: "preview-header" });
    add("circle", { cx: 37, cy: 34, r: 16, class: "preview-mark" });
    add("path", { d: "M29 34h16M37 26v16", class: "preview-mark-line" });
    add("text", { x: 66, y: 31, class: "preview-brand" }, senderName);
    add("text", { x: 66, y: 49, class: "preview-subbrand" }, "PORTAL DE FORMACIÓN · DOCUMENTO DE MUESTRA");
    add("rect", { x: 30, y: 91, width: 196, height: 25, rx: 12, class: "preview-stamp" });
    add("text", { x: 45, y: 108, class: "preview-stamp-text" }, "SIMULACIÓN · SIN ARCHIVO REAL");
    add("text", { x: 30, y: 156, class: "preview-title" }, subject);
    add("line", { x1: 30, y1: 178, x2: 610, y2: 178, class: "preview-rule" });
    add("text", { x: 30, y: 211, class: "preview-copy" }, "Vista previa generada localmente para el ejercicio.");
    add("text", { x: 30, y: 235, class: "preview-copy" }, "Este contenido es ficticio y no solicita acciones ni datos personales.");
    add("rect", { x: 30, y: 267, width: 580, height: 1, class: "preview-rule-fill" });
    add("text", { x: 30, y: 300, class: "preview-footer" }, "Ertpo External Attackers · ENTORNO AISLADO");
    figure.append(svg, node("figcaption", "Previsualización ficticia: no se creó ni adjuntó ningún archivo."));
    return figure;
  }

  function show(email) {
    selectedId = email.id;
    list.querySelectorAll(".message-row").forEach(row => row.classList.remove("selected"));
    const active = list.querySelector(`[data-email-id="${email.id}"]`);
    if (active) active.classList.add("selected");

    detail.replaceChildren();
    detail.classList.remove("is-inspecting");
    void detail.offsetWidth;
    detail.classList.add("is-inspecting");

    const header = node("header", undefined, "mail-header");
    header.append(node("div", "MENSAJE SELECCIONADO", "eyebrow"));
    header.append(node("h2", email.subject, "mail-subject"));
    header.append(node("p", new Date(email.timestamp).toLocaleString(), "mail-date"));

    const fields = node("dl", undefined, "mail-fields");
    fields.append(
      labeledValue("De", email.sender),
      labeledValue("Para", email.recipient),
      labeledValue("Asunto", email.subject, "subject-field")
    );
    const bodySection = node("section", undefined, "mail-body");
    bodySection.append(node("h3", "Cuerpo"));
    bodySection.append(node("p", email.body));
    let compromisedNotice = null;
    if (email.compromised_by_click) {
      compromisedNotice = node("section", undefined, "compromised-alert");
      compromisedNotice.append(node("strong", `Amenaza activada por clic · ${email.compromise_name}`));
      compromisedNotice.append(node("p", email.compromise_explanation));
      const clues = node("ul", undefined, "compromised-clues");
      (email.compromise_clues || []).forEach(clue => clues.append(node("li", clue)));
      if (clues.childElementCount) compromisedNotice.append(clues);
      compromisedNotice.append(node("p", "El mensaje quedó bloqueado y no puede marcarse como seguro ni liberarse."));
    }

    const linkSection = node("section", undefined, "mail-links");
    linkSection.append(node("h3", "Enlaces"));
    linkSection.append(node("p", "Los enlaces son simulados. Al seleccionarlos no se navega ni se envía ninguna solicitud externa.", "inspection-hint"));
    const linkList = node("div", undefined, "link-list");
    if (email.links.length) {
      email.links.forEach((url, index) => {
        const linkButton = node("button", url, "simulated-link");
        linkButton.type = "button";
        linkButton.disabled = Boolean(email.compromised_by_click);
        linkButton.addEventListener("click", () => clickLink(email, index));
        linkList.append(linkButton);
      });
    } else {
      linkList.append(node("span", "No hay enlaces detectados.", "muted"));
    }
    linkSection.append(linkList);

    const attachmentSection = node("section", undefined, "attachment-box");
    attachmentSection.append(node("span", "Adjunto emulado", "attachment-label"));
    if (email.has_emulated_attachment) {
      attachmentSection.append(node("strong", "Vista previa disponible · no ejecutable"));
      attachmentSection.append(attachmentPreview(email));
    } else {
      attachmentSection.append(node("strong", "Ninguno"));
    }

    const riskLine = node("div", undefined, "inspection-risk");
    riskLine.append(badge(
      `Acción: ${actionLabel(email)}`,
      actionSeverity(email)
    ));
    const activity = node(
      "p",
      `Clics registrados: ${email.link_clicked ? "sí" : "no"} · clics inseguros: ${email.unsafe_clicks}`,
      "activity-note"
    );
    const controls = node("div", undefined, "inspection-actions");
    const auditButton = node("button", "Revelar auditoría", "quiet-button");
    auditButton.type = "button";
    auditButton.addEventListener("click", () => revealAudit(email.id, auditButton));
    controls.append(auditButton);
    const reviewedButton = node(
      "button",
      email.compromised_by_click
        ? "Amenaza fijada"
        : email.status === "quarantined" ? "Libera para revisar" : "Marcar revisado",
      "quiet-button"
    );
    reviewedButton.type = "button";
    reviewedButton.disabled = Boolean(email.compromised_by_click) || email.status === "quarantined";
    reviewedButton.addEventListener("click", () => update(email.id, { status: "inspected" }));
    controls.append(reviewedButton);

    const quarantineMenu = document.createElement("details");
    quarantineMenu.className = "quarantine-menu";
    quarantineMenu.open = email.status === "quarantined";
    const quarantineLabel = node("summary", "Cuarentena", "quiet-button");
    quarantineMenu.append(quarantineLabel);
    const quarantineActions = node("div", undefined, "quarantine-actions");
    const sendToQuarantine = node("button", "Enviar a cuarentena", "quiet-button");
    sendToQuarantine.type = "button";
    sendToQuarantine.disabled = email.compromised_by_click || email.status === "quarantined";
    sendToQuarantine.addEventListener("click", () => update(email.id, { status: "quarantined" }));
    const releaseFromQuarantine = node("button", "Liberar de cuarentena", "quiet-button");
    releaseFromQuarantine.type = "button";
    releaseFromQuarantine.disabled = email.compromised_by_click || email.status !== "quarantined";
    releaseFromQuarantine.addEventListener("click", () => update(email.id, { status: "released_from_quarantine" }));
    quarantineActions.append(sendToQuarantine, releaseFromQuarantine);
    quarantineMenu.append(quarantineActions);
    controls.append(quarantineMenu);

    const blockButton = node("button", "Bloquear", "danger-button");
    blockButton.type = "button";
    blockButton.disabled = Boolean(email.compromised_by_click);
    blockButton.addEventListener("click", () => update(email.id, { action_taken: "block" }));
    controls.append(blockButton);

    detail.append(header, fields, bodySection);
    if (compromisedNotice) detail.append(compromisedNotice);
    detail.append(linkSection, attachmentSection, riskLine, activity, controls);
  }

  async function clickLink(email, index) {
    try {
      const result = await postJson(`/api/emails/${email.id}/link-click`, { link_index: index });
      email.link_clicked = result.link_clicked;
      email.unsafe_clicks = result.unsafe_clicks;
      email.compromised_by_click = Boolean(result.compromised_by_click);
      if (result.compromised_by_click) {
        email.compromise_name = result.threat_name;
        email.compromise_explanation = result.explanation;
      }
      const activity = detail.querySelector(".activity-note");
      if (activity) activity.textContent = `Clics registrados: sí · clics inseguros: ${email.unsafe_clicks}`;
      verdictContent.replaceChildren();
      if (result.verdict === "safe") {
        verdictContent.append(node("span", "ENLACE VERÍDICO", "verdict-kicker safe"));
        const title = node("h2", "Era un enlace seguro");
        title.id = "verdict-title";
        verdictContent.append(title);
        verdictContent.append(node("p", "El destino era una referencia legítima de práctica."));
        const reasons = node("ul", undefined, "signals");
        result.reasons.forEach(reason => reasons.append(node("li", reason)));
        verdictContent.append(reasons);
      } else {
        verdictContent.append(node("span", "ENLACE NO SEGURO", "verdict-kicker unsafe"));
        const title = node("h2", `Simulación: ${result.threat_name}`);
        title.id = "verdict-title";
        verdictContent.append(title);
        verdictContent.append(node("p", result.explanation));
        verdictContent.append(node("h3", "Pistas distintivas"));
        const clues = node("ul", undefined, "signals");
        result.clues.forEach(clue => clues.append(node("li", clue)));
        verdictContent.append(clues);
        verdictContent.append(node("p", `Clase simulada: ${result.threat_category}`, "audit-category"));
      }
      dialog.showModal();
      await load();
    } catch (error) {
      detail.append(node("p", error.message, "status"));
    }
  }

  async function revealAudit(id, button) {
    try {
      const result = await postJson(`/api/emails/${id}/audit`);
      const panel = node("section", undefined, "audit-panel");
      panel.append(node("span", "TIPO DE MENSAJE", "audit-kicker"));
      panel.append(node("h3", result.type));
      panel.append(node("p", result.explanation));
      button.replaceWith(panel);
    } catch (error) {
      detail.append(node("p", error.message, "status"));
    }
  }

  async function update(id, change) {
    try {
      await postJson(`/api/emails/${id}/action`, change);
      await load();
    } catch (error) {
      detail.append(node("p", error.message, "status"));
    }
  }

  clearButton.addEventListener("click", async () => {
    if (!window.confirm("Se eliminarán los correos y resultados de esta ronda. ¿Continuar?")) return;
    clearButton.disabled = true;
    try {
      await postJson("/api/emails/clear");
      selectedId = null;
      await load();
    } catch (error) {
      countLabel.textContent = error.message;
    } finally {
      clearButton.disabled = false;
    }
  });
  filters.addEventListener("change", () => load().catch(error => {
    list.replaceChildren(node("p", error.message, "error-state"));
  }));
  load().catch(error => list.replaceChildren(node("p", error.message, "error-state")));
})();
