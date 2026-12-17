(() => {
  const form = document.querySelector("#simulation-form");
  if (!form) return;
  const status = document.querySelector("#simulation-status");
  const button = document.querySelector("#start-simulation");
  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const mode = form.elements.mode;
  const count = form.elements.count;
  const attackCount = form.elements.attack_count;
  const context = form.elements.context;
  const replaceExisting = form.elements.replace_existing;
  const campaignFields = document.querySelector("#campaign-fields");
  const contextField = document.querySelector("#context-field");
  const campaignHint = document.querySelector("#campaign-hint");
  const attackCountField = document.querySelector("#attack-count-field");
  let wasCampaign = mode.value === "campaign_mixed";
  let savedCampaignCount = Number(count.value) || 3;

  function updateSummary() {
    const mixed = mode.value === "campaign_mixed";
    const total = mixed ? Math.max(1, Number(count.value) || 1) : 1;
    const suspicious = mixed
      ? Math.min(total, Number(attackCount.value) || 0)
      : mode.value === "normal" ? 0 : 1;
    document.querySelector("#summary-mode").textContent = mode.options[mode.selectedIndex].textContent;
    document.querySelector("#summary-count").textContent = String(total);
    document.querySelector("#summary-attacks").textContent = String(suspicious);
    document.querySelector("#summary-normal").textContent = String(total - suspicious);
    document.querySelector("#summary-context").textContent = context.value;
    document.querySelector("#summary-replace").textContent = replaceExisting.checked ? "Se reemplazará" : "Se conservará";
    const detail = mixed
      ? `Se generarán ${total} mensajes sobre “${context.value}”, incluidos ${suspicious} sospechosos elegidos al azar y remitentes de instituciones ficticias.`
      : `Se generará un mensaje formal sobre “${context.value}”, con una institución ficticia y un enlace de práctica.`;
    const retention = replaceExisting.checked
      ? " La ronda anterior se eliminará al iniciar."
      : " Los mensajes se añadirán a los existentes.";
    document.querySelector("#summary-description").textContent = detail + retention;
  }

  function updateMode() {
    const mixed = mode.value === "campaign_mixed";
    campaignFields.hidden = !mixed;
    contextField.hidden = false;
    campaignHint.hidden = !mixed;
    attackCountField.hidden = !mixed;
    if (mixed && !wasCampaign) count.value = String(savedCampaignCount);
    if (!mixed && wasCampaign) {
      savedCampaignCount = Number(count.value) || savedCampaignCount;
      count.value = "1";
    }
    wasCampaign = mixed;
    updateSummary();
  }

  mode.addEventListener("change", updateMode);
  context.addEventListener("change", updateSummary);
  count.addEventListener("input", () => {
    attackCount.max = count.value || "50";
    if (Number(attackCount.value) > Number(count.value)) attackCount.value = count.value;
    if (mode.value === "campaign_mixed") savedCampaignCount = Number(count.value) || savedCampaignCount;
    updateSummary();
  });
  attackCount.addEventListener("input", updateSummary);
  replaceExisting.addEventListener("change", updateSummary);
  updateMode();

  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (!form.reportValidity()) return;
    if (replaceExisting.checked && !window.confirm(
      "Iniciar esta simulación eliminará los correos y resultados de la ronda anterior. ¿Deseas continuar?"
    )) return;

    const data = Object.fromEntries(new FormData(form));
    const mixed = data.mode === "campaign_mixed";
    data.count = mixed ? Number(count.value) : 1;
    data.replace_existing = replaceExisting.checked;
    if (mixed) {
      data.attack_count = Number(attackCount.value);
    } else {
      data.context = context.value;
      delete data.attack_count;
    }

    status.textContent = "Preparando la nueva ronda…";
    button.disabled = true;
    form.classList.add("is-running");
    try {
      const response = await fetch("/api/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify(data)
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || "No se pudo completar la simulación.");
      const replacement = result.replaced_previous
        ? "La ronda anterior fue reemplazada."
        : "Los mensajes se añadieron a la bandeja.";
      status.textContent = `${result.created} mensajes creados. ${replacement}`;
      document.dispatchEvent(new CustomEvent("ertpo:round-progress", { detail: result.progress }));
    } catch (error) {
      status.textContent = error.message;
    } finally {
      button.disabled = false;
      form.classList.remove("is-running");
    }
  });
})();
