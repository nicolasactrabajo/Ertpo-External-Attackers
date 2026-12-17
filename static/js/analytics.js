(() => {
  const root = document.querySelector("#analytics-data");
  if (!root) return;

  const status = document.querySelector("#analytics-status");
  const cards = document.querySelector("#metric-cards");
  const reviewRows = document.querySelector("#review-rows");
  const reviewCount = document.querySelector("#review-count");
  const reviewEmpty = document.querySelector("#review-empty");
  const legend = document.querySelector("#decision-legend");
  const levelResults = document.querySelector("#incident-level-results");
  const attemptResults = document.querySelector("#incident-attempt-results");
  const attemptsEmpty = document.querySelector("#incident-attempts-empty");
  let resultData;

  function makeNode(tag, text, className) {
    const element = document.createElement(tag);
    if (text !== undefined) element.textContent = String(text);
    if (className) element.className = className;
    return element;
  }

  function addMetric(label, value, detail, accent) {
    const card = makeNode("section", undefined, `card result-card ${accent}`);
    const title = makeNode("span", label, "result-card-label");
    const metric = makeNode("strong", value, "result-card-value");
    const caption = makeNode("span", detail, "result-card-detail");
    card.append(title, metric, caption);
    cards.append(card);
  }

  function renderMetrics(data) {
    cards.replaceChildren();
    const accuracy = data.user_accuracy === null
      ? "—"
      : `${(Number(data.user_accuracy) * 100).toFixed(0)}%`;
    addMetric("Precisión de tu revisión", accuracy, "Aciertos sobre correos revisados", "accuracy");
    addMetric("Aciertos", data.correct_decisions, "Decisiones correctas", "correct");
    addMetric("Equivocaciones", data.incorrect_decisions, "Decisiones que puedes revisar", "incorrect");
    addMetric("Enlaces maliciosos abiertos", data.unsafe_clicks, "Clics en enlaces inseguros", "clicks");
  }

  function renderLegend(entries) {
    legend.replaceChildren();
    entries.forEach((entry, index) => {
      const item = makeNode("div", undefined, "chart-legend-item");
      item.append(makeNode("span", undefined, `legend-swatch swatch-${index}`));
      item.append(makeNode("span", entry.label, "legend-name"));
      item.append(makeNode("strong", entry.count, "legend-value"));
      legend.append(item);
    });
  }

  function renderReviewTable(results) {
    reviewRows.replaceChildren();
    reviewCount.textContent = `${results.length} ${results.length === 1 ? "correo evaluado" : "correos evaluados"}`;
    reviewEmpty.hidden = results.length !== 0;
    results.forEach(result => {
      const row = document.createElement("tr");
      const mail = makeNode("td", undefined, "review-mail");
      mail.append(makeNode("strong", result.subject || "(Sin asunto)"));
      mail.append(makeNode("span", result.sender));

      const type = makeNode("td", result.real_type, "review-type");
      const decision = makeNode("td", result.decision, "review-decision");
      const outcome = makeNode("td", undefined, "review-outcome");
      const outcomeClass = result.outcome === "correct" ? "correct" : "incorrect";
      outcome.append(makeNode("span", result.outcome_label, `outcome-pill ${outcomeClass}`));
      outcome.append(makeNode("span", result.reason, "outcome-reason"));
      if (result.incident_eligible) {
        if (result.incident_contained) {
          const elapsed = Number.isInteger(result.incident_elapsed_seconds)
            ? ` · ${result.incident_elapsed_seconds} s`
            : "";
          outcome.append(makeNode("span", `Incidente contenido${elapsed}`, "containment-state"));
        }
        const incidentLink = makeNode(
          "a",
          result.incident_contained ? "Volver a intentar" : "Contener incidente (Terminal)",
          `incident-launch${result.incident_contained ? " secondary" : ""}`
        );
        incidentLink.href = `/incident/${encodeURIComponent(result.id)}`;
        outcome.append(incidentLink);
      }
      row.append(mail, type, decision, outcome);
      reviewRows.append(row);
    });
  }

  function renderIncidentResults(levels, attempts) {
    levelResults.replaceChildren();
    levels.forEach(level => {
      const card = makeNode("section", undefined, "incident-level-card");
      card.append(makeNode("h3", `Nivel ${level.level} · ${level.name}`));
      const successRate = level.success_rate === null
        ? "—"
        : `${(Number(level.success_rate) * 100).toFixed(0)}%`;
      const average = level.average_resolution_seconds === null
        ? "—"
        : `${Number(level.average_resolution_seconds).toFixed(1)} s`;
      const summary = makeNode("dl", undefined, "incident-level-metrics");
      [
        ["Intentos", level.attempts],
        ["Tasa de éxito", successRate],
        ["Resolución promedio", average]
      ].forEach(([label, value]) => {
        summary.append(makeNode("dt", label));
        summary.append(makeNode("dd", value));
      });
      card.append(summary);
      const errors = level.frequent_errors.length
        ? level.frequent_errors.map(error => `${error.label}: ${error.count}`).join(" · ")
        : "Sin errores registrados";
      card.append(makeNode("p", errors, "incident-level-errors"));
      levelResults.append(card);
    });

    attemptResults.replaceChildren();
    attemptsEmpty.hidden = attempts.length !== 0;
    const actionLabels = {
      help: "Ayuda",
      clear: "Limpiar salida",
      inspect_processes: "Consultar procesos",
      inspect_connections: "Consultar conexiones",
      trace: "Rastrear propagación",
      compare: "Comparar indicadores",
      stop_process: "Detener proceso",
      block_connection: "Bloquear destino",
      inspect_document: "Inspeccionar documento",
      quarantine_document: "Poner en cuarentena",
      verify: "Verificar actividad",
      recover_files: "Recuperar archivos",
      invalid: "Entrada no reconocida"
    };
    const resultLabels = {
      valid: "válida y en orden",
      syntax_error: "error de sintaxis",
      invalid_command: "comando inválido",
      out_of_order: "fuera de orden",
      decoy_action: "acción sobre señuelo"
    };
    attempts.forEach(attempt => {
      const card = makeNode("article", undefined, "incident-attempt-card");
      const title = makeNode(
        "h3",
        `Nivel ${attempt.level} · ${attempt.success ? "Contención lograda" : "Tiempo agotado"}`
      );
      card.append(title);
      const accuracy = attempt.tactical_accuracy === null
        ? "—"
        : `${(Number(attempt.tactical_accuracy) * 100).toFixed(0)}%`;
      card.append(makeNode(
        "p",
        `Tiempo usado: ${attempt.time_used_seconds} / ${attempt.time_limit_seconds} s · ` +
        `Comandos: ${attempt.commands_total} · Precisión táctica: ${accuracy}`,
        "attempt-summary"
      ));
      card.append(makeNode(
        "p",
        `Sintaxis: ${attempt.syntax_errors} · Inválidos: ${attempt.invalid_commands} · ` +
        `Fuera de orden: ${attempt.out_of_order_actions} · Señuelos: ${attempt.decoy_actions}`,
        "attempt-errors"
      ));
      const sequence = attempt.action_sequence.map((item, index) =>
        `${index + 1}. ${actionLabels[item.action] || "Acción"} (${resultLabels[item.result] || "resultado"})`
      ).join(" → ");
      card.append(makeNode("p", `Secuencia: ${sequence || "Sin comandos"}`, "attempt-sequence"));
      attemptResults.append(card);
    });
  }

  function canvasContext(canvas, height) {
    const width = Math.max(280, canvas.clientWidth);
    const ratio = window.devicePixelRatio || 1;
    canvas.width = width * ratio;
    canvas.height = height * ratio;
    canvas.style.height = `${height}px`;
    const context = canvas.getContext("2d");
    context.setTransform(ratio, 0, 0, ratio, 0, 0);
    context.clearRect(0, 0, width, height);
    return { context, width, height };
  }

  function drawDecisionChart(entries) {
    const canvas = document.querySelector("#decision-chart");
    if (!canvas) return;
    const { context, width, height } = canvasContext(canvas, 230);
    const total = entries.reduce((sum, entry) => sum + Number(entry.count || 0), 0);
    if (!total) {
      context.fillStyle = "#9eacc1";
      context.font = "13px system-ui, sans-serif";
      context.textAlign = "center";
      context.fillText("Todavía no hay decisiones registradas", width / 2, height / 2);
      return;
    }

    const centerX = width / 2;
    const centerY = height / 2;
    const radius = Math.min(width, height) * 0.37;
    const colors = ["#31c6ae", "#f2a93b"];
    let start = -Math.PI / 2;
    entries.forEach((entry, index) => {
      const value = Number(entry.count || 0);
      if (!value) return;
      const end = start + (value / total) * Math.PI * 2;
      context.beginPath();
      context.arc(centerX, centerY, radius, start, end);
      context.strokeStyle = colors[index] || "#74839b";
      context.lineWidth = 24;
      context.lineCap = "butt";
      context.stroke();
      start = end;
    });
    context.textAlign = "center";
    context.fillStyle = "#e7edf7";
    context.font = "700 27px system-ui, sans-serif";
    context.fillText(String(total), centerX, centerY + 2);
    context.fillStyle = "#9eacc1";
    context.font = "11px system-ui, sans-serif";
    context.fillText("DECISIONES", centerX, centerY + 22);
  }

  function drawTypeChart(entries) {
    const canvas = document.querySelector("#type-chart");
    if (!canvas) return;
    const height = Math.max(230, entries.length * 36 + 34);
    const { context, width } = canvasContext(canvas, height);
    if (!entries.length) {
      context.fillStyle = "#9eacc1";
      context.font = "13px system-ui, sans-serif";
      context.textAlign = "center";
      context.fillText("Todavía no hay mensajes en la ronda", width / 2, height / 2);
      return;
    }

    const margin = { top: 12, right: 34, bottom: 12, left: 142 };
    const chartWidth = Math.max(30, width - margin.left - margin.right);
    const maximum = Math.max(1, ...entries.map(entry => Number(entry.count) || 0));
    const rowHeight = 32;
    const barHeight = 11;
    context.font = "11px system-ui, sans-serif";
    entries.forEach((entry, index) => {
      const y = margin.top + index * rowHeight;
      const value = Number(entry.count) || 0;
      const barWidth = chartWidth * value / maximum;
      context.textAlign = "right";
      context.fillStyle = "#b8c5d7";
      context.fillText(String(entry.label), margin.left - 10, y + 11);
      context.fillStyle = "#26374d";
      fillRoundedRect(context, margin.left, y + 2, chartWidth, barHeight, 6);
      if (barWidth > 0) {
        context.fillStyle = entry.label === "Correo legítimo" ? "#31c6ae" : "#f2a93b";
        fillRoundedRect(context, margin.left, y + 2, Math.max(6, barWidth), barHeight, 6);
      }
      context.textAlign = "left";
      context.fillStyle = "#e7edf7";
      context.fillText(String(value), margin.left + chartWidth + 9, y + 12);
    });
  }

  function redrawCharts() {
    if (!resultData) return;
    drawDecisionChart(resultData.decision_summary);
    drawTypeChart(resultData.message_type_distribution);
  }

  function fillRoundedRect(context, x, y, width, height, radius) {
    context.beginPath();
    if (typeof context.roundRect === "function") {
      context.roundRect(x, y, width, height, radius);
    } else {
      context.rect(x, y, width, height);
    }
    context.fill();
  }

  fetch("/api/analytics").then(async response => {
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "No se pudieron cargar los resultados.");
    return data;
  }).then(data => {
    resultData = data;
    renderMetrics(data);
    renderLegend(data.decision_summary);
    renderIncidentResults(data.incident_level_summary, data.incident_attempts);
    renderReviewTable(data.review_results);
    redrawCharts();
    window.addEventListener("resize", redrawCharts, { passive: true });
    status.textContent = "Resultados calculados a partir de los mensajes guardados en esta ronda.";
  }).catch(error => {
    status.textContent = error.message;
    status.classList.add("error-state");
  });
})();
