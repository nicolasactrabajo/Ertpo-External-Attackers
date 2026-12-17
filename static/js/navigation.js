(() => {
  const link = document.querySelector("#analytics-nav");
  if (!link) return;

  function update(progress) {
    const pending = Math.max(0, Number(progress.pending_count) || 0);
    link.dataset.pendingCount = String(pending);
    link.setAttribute("aria-disabled", pending > 0 ? "true" : "false");
    link.tabIndex = pending > 0 ? -1 : 0;
    link.querySelector("small").textContent = pending > 0
      ? `Bloqueado · faltan ${pending} mensajes por revisar.`
      : "Consultar estadísticas y resultados.";
  }

  link.addEventListener("click", event => {
    if (link.getAttribute("aria-disabled") === "true") event.preventDefault();
  });
  document.addEventListener("ertpo:round-progress", event => update(event.detail || {}));
})();
