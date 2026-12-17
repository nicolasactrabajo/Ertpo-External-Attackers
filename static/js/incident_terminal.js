(() => {
  const app = document.querySelector(".incident-app");
  if (!app) return;

  const emailId = Number(app.dataset.emailId);
  const category = app.dataset.category;
  const durationSeconds = Number(app.dataset.duration);
  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const output = document.querySelector("#terminal-output");
  const timerLabel = document.querySelector("#incident-timer");
  const timerPanel = timerLabel.parentElement;
  const form = document.querySelector("#terminal-form");
  const input = document.querySelector("#terminal-command");
  const submit = document.querySelector("#terminal-submit");
  const resultPanel = document.querySelector("#incident-result");
  const resultLabel = document.querySelector("#incident-result-label");
  const resultTitle = document.querySelector("#incident-result-title");
  const resultDescription = document.querySelector("#incident-result-description");
  const resultLesson = document.querySelector("#incident-result-lesson");
  const debriefGood = document.querySelector("#incident-debrief-good");
  const debriefImprove = document.querySelector("#incident-debrief-improve");
  const retryButton = document.querySelector("#incident-retry");
  const resultGuideButton = document.querySelector("#incident-result-guide");
  const objectivesList = document.querySelector("#incident-objectives-list");
  const progressLabel = document.querySelector("#incident-progress-label");
  const simulationStatus = document.querySelector("#incident-simulation-status");
  const guideDialog = document.querySelector("#dfir-guide");
  const guideOpenButton = document.querySelector("#guide-open");
  const guideCloseButton = document.querySelector("#guide-close");
  const guideTabs = [...document.querySelectorAll("[data-guide-tab]")];
  const guidePanel = document.querySelector("#guide-panel");
  const guideLevel = document.querySelector("#guide-level");
  const guideResponsePhase = document.querySelector("#guide-response-phase");
  const guideThreatTitle = document.querySelector("#guide-threat-title");
  const guideHowWorks = document.querySelector("#guide-how-works");
  const guideHowAttacks = document.querySelector("#guide-how-attacks");
  const guideConsequences = document.querySelector("#guide-consequences");
  const guideSteps = document.querySelector("#guide-steps");

  const profiles = {
    trojan: {
      objectives: [
        ["processesSeen", "Identificar el proceso con ps -aux"],
        ["connectionsSeen", "Revisar la conexión con netstat -ano"],
        ["processStopped", "Detener el PID sospechoso"],
        ["connectionBlocked", "Bloquear el destino simulado"]
      ],
      opening: "Se observa un proceso señuelo y una conexión externa ficticia."
    },
    ransomware: {
      objectives: [
        ["processesSeen", "Identificar el proceso de cifrado simulado"],
        ["connectionsSeen", "Revisar el destino asociado"],
        ["processStopped", "Detener el proceso responsable"],
        ["connectionBlocked", "Bloquear el destino asociado"],
        ["filesRecovered", "Recuperar los archivos de prueba"]
      ],
      opening: "Comenzó un cifrado progresivo de archivos de prueba ficticios."
    },
    spyware_adware: {
      objectives: [
        ["processesSeen", "Identificar el componente sospechoso"],
        ["connectionsSeen", "Inspeccionar sus destinos ficticios"],
        ["processStopped", "Detener el componente"],
        ["connectionBlocked", "Bloquear el destino de telemetría simulado"]
      ],
      opening: "Se simula actividad de vigilancia y telemetría hacia un destino ficticio."
    },
    worm: {
      objectives: [
        ["processesSeen", "Identificar el proceso replicante"],
        ["propagationSeen", "Rastrear origen con trace"],
        ["connectionBlocked", "Aislar la red antes de detener el proceso"],
        ["processStopped", "Detener el replicante después del aislamiento"]
      ],
      opening: "Se simula propagación lateral entre hosts de práctica aislados."
    },
    macro_program_virus: {
      objectives: [
        ["macroInspected", "Inspeccionar la macro ficticia"],
        ["documentQuarantined", "Poner el documento en cuarentena"],
        ["activityVerified", "Verificar que no quede actividad"]
      ],
      opening: "Se simula actividad iniciada por un documento de práctica con macro."
    },
    polymorphic: {
      objectives: [
        ["processesSeen", "Comparar los procesos con ps -aux"],
        ["connectionsSeen", "Comparar las conexiones con netstat -ano"],
        ["variantsCompared", "Identificar el comportamiento común con compare"],
        ["allProcessesStopped", "Detener todos los PID de las variantes"],
        ["allConnectionsBlocked", "Bloquear todas las IP de las variantes"]
      ],
      opening: "Se simulan varias variantes con indicadores cambiantes y comportamiento anómalo común."
    }
  };
  const guideContent = {
    trojan: {
      howWorks: "Un troyano se hace pasar por una aplicación, documento o recurso confiable. A diferencia de un gusano, no necesita replicarse: tras la interacción inicial puede iniciar un componente oculto y comunicarse con un servidor de mando.",
      howAttacks: "Suele aprovechar ingeniería social: un aviso, factura o archivo invita a abrir contenido inesperado. En esta práctica, esa acción se representa con un proceso resaltado y una conexión a una IP reservada.",
      consequences: "Si no se contiene, un troyano podría mantener acceso no autorizado, facilitar el robo de información o servir como punto de entrada para otras actividades. La consola solo muestra indicadores ficticios.",
      steps: [
        "Ejecuta ps -aux; compara los nombres de procesos y anota el PID del actualizador fuera de contexto.",
        "Ejecuta netstat -ano; relaciona ese PID con la conexión ESTABLISHED y anota la IP.",
        "Detén el proceso identificado con kill -9 <PID>.",
        "Bloquea la IP con block <IP> o iptables -A INPUT -s <IP> -j DROP.",
        "Entre acciones, repite ps -aux y netstat -ano. Si un indicador sigue ACTIVO o ESTABLISHED, aplica kill o block al PID/IP correspondiente."
      ]
    },
    ransomware: {
      howWorks: "El ransomware transforma el contenido de archivos para impedir su lectura, normalmente conserva una clave fuera del equipo y puede comunicarse con infraestructura remota. Bloquear la conexión no revierte por sí solo el cifrado.",
      howAttacks: "Un mensaje puede presentar un comprobante, documento o aviso urgente. La práctica representa la actividad como una lista de archivos de prueba que avanza con el temporizador; no se escribe en el disco.",
      consequences: "Una infección no contenida puede detener operaciones, dejar datos inaccesibles y afectar copias conectadas. En un incidente real se aísla el equipo y se recupera desde respaldos verificados.",
      steps: [
        "Ejecuta ps -aux y netstat -ano; anota el PID del cifrador y la IP asociada.",
        "Detén el proceso con kill -9 <PID> y bloquea la IP con block <IP> o la regla iptables -A INPUT -s <IP> -j DROP.",
        "Vuelve a ejecutar ps -aux y netstat -ano antes de recuperar. Si hay otro indicador activo, repite kill -9 <PID> o block <IP>.",
        "Cuando la actividad esté contenida, ejecuta recover --test-files para restaurar los archivos ficticios."
      ]
    },
    spyware_adware: {
      howWorks: "El spyware puede vigilar actividad del usuario y recopilar datos; el adware suele inyectar anuncios, redirigir navegación o degradar el rendimiento. Ambos pueden mantener procesos y conexiones persistentes.",
      howAttacks: "Puede llegar mediante un instalador engañoso, una extensión o un enlace incluido en un mensaje. Aquí se representa por un componente de telemetría y su destino de red ficticio.",
      consequences: "La actividad no contenida puede exponer privacidad, generar tráfico no autorizado, mostrar publicidad intrusiva o reducir el rendimiento del equipo.",
      steps: [
        "Ejecuta ps -aux; identifica el sincronizador de actividad y anota su PID.",
        "Ejecuta netstat -ano; revisa la IP asociada al PID y su estado.",
        "Detén el componente con kill -9 <PID> y bloquea su destino con block <IP> o iptables -A INPUT -s <IP> -j DROP.",
        "Vuelve a consultar ps -aux y netstat -ano. Si el proceso o la conexión siguen activos, repite la acción correspondiente."
      ]
    },
    worm: {
      howWorks: "Un gusano puede propagarse automáticamente entre sistemas conectados, sin que cada usuario tenga que abrir de nuevo el archivo original. La práctica dibuja una ruta lateral entre hosts de laboratorio ficticios.",
      howAttacks: "Tras entrar por un mensaje o archivo, un gusano puede buscar otros equipos accesibles y repetir la infección. En el simulador, trace muestra el origen y los saltos sin generar tráfico.",
      consequences: "La propagación puede saturar recursos, interrumpir servicios y ampliar rápidamente el alcance de un incidente; cada host afectado requeriría revisión y contención.",
      steps: [
        "Ejecuta ps -aux y netstat -ano; anota el PID replicante y el destino asociado.",
        "Ejecuta trace para identificar el nodo de origen y los hosts alcanzados.",
        "Aísla primero la IP/segmento con block <IP> o iptables -A INPUT -s <IP> -j DROP; así se detiene el avance simulado.",
        "Después del aislamiento, ejecuta kill -9 <PID> para detener el replicante.",
        "Revisa de nuevo ps -aux y netstat -ano. Si queda un PID ACTIVO o conexión ESTABLISHED, vuelve a contenerlo."
      ]
    },
    macro_program_virus: {
      howWorks: "Una macro es una secuencia automatizada incluida en un documento. Una macro maliciosa puede abusar de la confianza del usuario para iniciar acciones al abrir el archivo o habilitar su contenido.",
      howAttacks: "El mensaje presenta el documento como informe, formulario o comprobante y anima a habilitar funciones. Tras inspeccionarlo y ponerlo en cuarentena, algunas rondas simulan un proceso hijo o una conexión que quedó activa.",
      consequences: "Una macro no contenida podría modificar documentos, iniciar procesos o servir de punto de entrada para otra amenaza; los archivos de esta práctica no se crean ni alteran.",
      steps: [
        "Copia el ID mostrado al inicio y ejecuta inspect <DOC-ID> para revisar la macro simulada.",
        "Aísla el documento con quarantine <DOC-ID>; no habilites su contenido.",
        "Ejecuta verify. En algunas rondas detectará un proceso hijo o una conexión residual.",
        "Si hay residuo, consulta ps -aux y netstat -ano; usa kill -9 <PID> para el proceso hijo o block <IP> para el destino ESTABLISHED.",
        "Ejecuta verify otra vez para confirmar que no quede actividad adicional."
      ]
    },
    polymorphic: {
      howWorks: "El malware polimórfico modifica su apariencia o firma entre variantes mientras conserva la misma conducta. Por eso una coincidencia estática puede no identificar todas las instancias.",
      howAttacks: "El escenario presenta procesos con nombres y conexiones distintos pero correlacionados. La detección requiere comparar las salidas y reconocer el patrón común, no confiar en un único indicador.",
      consequences: "Si se contiene solo una variante, las demás pueden mantener la actividad, la comunicación o una nueva propagación dentro del escenario.",
      steps: [
        "Ejecuta ps -aux y registra los PID de las variantes; compáralos con los procesos señuelo.",
        "Ejecuta netstat -ano; asocia cada conexión ESTABLISHED con su PID y anota todas las IP.",
        "Usa compare para confirmar el comportamiento común antes de actuar.",
        "Ejecuta kill -9 <PID> para cada PID y block <IP> para cada destino; también puedes usar la regla iptables.",
        "Revisa de nuevo ps -aux y netstat -ano entre acciones. Si queda alguna variante activa, repite la contención para su PID/IP."
      ]
    }
  };
  const guideResponsePhases = {
    trojan: "Detección/Análisis · Contención",
    ransomware: "Contención · Erradicación/Recuperación",
    spyware_adware: "Detección/Análisis · Contención",
    worm: "Detección/Análisis · Contención · Erradicación/Recuperación",
    macro_program_virus: "Detección/Análisis · Contención · Erradicación/Recuperación",
    polymorphic: "Detección/Análisis · Contención"
  };
  const profile = profiles[category];

  if (!Number.isSafeInteger(emailId) || emailId <= 0 ||
      !Number.isInteger(durationSeconds) || durationSeconds <= 0 || !profile) {
    input.disabled = true;
    submit.disabled = true;
    resultLabel.textContent = "EJERCICIO NO DISPONIBLE";
    resultTitle.textContent = "No se pudo iniciar el nivel";
    resultDescription.textContent = "No se pudo identificar el nivel de este ejercicio.";
    resultPanel.showModal();
    return;
  }

  const randomInteger = (minimum, maximum) =>
    Math.floor(Math.random() * (maximum - minimum + 1)) + minimum;
  function uniqueRandomIntegers(count, minimum, maximum) {
    const values = new Set();
    while (values.size < count) values.add(randomInteger(minimum, maximum));
    return [...values];
  }
  const indicatorCount = category === "polymorphic" ? 3 : 1;
  const suspiciousPids = uniqueRandomIntegers(indicatorCount, 2100, 8999);
  const ipPrefix = Math.random() < 0.5 ? "198.51.100" : "203.0.113";
  const suspiciousIps = uniqueRandomIntegers(indicatorCount, 1, 254)
    .map(lastOctet => `${ipPrefix}.${lastOctet}`);
  const suspiciousPorts = category === "polymorphic"
    ? uniqueRandomIntegers(indicatorCount, 41000, 64000)
    : [54122];
  const macroHasResidual = category === "macro_program_virus" && Math.random() < 0.5;
  const macroResidualKind = macroHasResidual
    ? (Math.random() < 0.5 ? "process" : "connection")
    : null;
  const wormNodes = ["LAB-WS-04", "LAB-WS-07", "LAB-WS-09", "LAB-WS-12", "LAB-WS-15"];
  const documentId = `DOC-${randomInteger(1000, 9999)}`;
  const testFiles = [
    "informe-prueba.txt",
    "agenda-demo.csv",
    "resumen-ficticio.pdf",
    "notas-locales.doc",
    "registro-simulacion.txt",
    "copia-de-prueba.csv"
  ];
  const state = {
    processesSeen: false,
    connectionsSeen: false,
    processStopped: new Set(),
    connectionBlocked: new Set(),
    filesRecovered: false,
    propagationSeen: false,
    macroInspected: false,
    documentQuarantined: false,
    macroResidualDetected: false,
    activityVerified: false,
    variantsCompared: false,
    encryptedFileCount: 0,
    wormSpreadCount: 1
  };
  const startedAt = Date.now();
  const deadline = startedAt + durationSeconds * 1000;
  const attemptActions = [];
  let ended = false;
  let recorded = false;
  const timer = window.setInterval(updateTimer, 250);

  function writeLine(text, kind = "") {
    const line = document.createElement("div");
    line.className = `terminal-line ${kind}`.trim();
    line.textContent = String(text);
    output.append(line);
    output.scrollTop = output.scrollHeight;
  }

  function goalIsComplete(key) {
    if (key === "processStopped") return suspiciousPids.every(pid => state.processStopped.has(pid));
    if (key === "connectionBlocked") return suspiciousIps.every(ip => state.connectionBlocked.has(ip));
    if (key === "allProcessesStopped") return suspiciousPids.every(pid => state.processStopped.has(pid));
    if (key === "allConnectionsBlocked") return suspiciousIps.every(ip => state.connectionBlocked.has(ip));
    return Boolean(state[key]);
  }

  function updateObjectives() {
    const completeCount = profile.objectives.filter(([key]) => goalIsComplete(key)).length;
    progressLabel.textContent = `${completeCount}/${profile.objectives.length} pasos`;
    objectivesList.replaceChildren();
    profile.objectives.forEach(([key, label]) => {
      const item = document.createElement("li");
      item.dataset.complete = String(goalIsComplete(key));
      const description = document.createElement("span");
      description.textContent = label;
      const status = document.createElement("span");
      status.textContent = goalIsComplete(key) ? "COMPLETADO" : "PENDIENTE";
      item.append(description, status);
      objectivesList.append(item);
    });
    updateSimulationStatus();
  }

  function updateSimulationStatus() {
    if (category === "ransomware") {
      if (state.filesRecovered) {
        simulationStatus.textContent = "Archivos ficticios de prueba recuperados; no se modificó ningún archivo real.";
      } else if (state.processStopped.size) {
        simulationStatus.textContent = `Cifrado simulado detenido: ${state.encryptedFileCount}/${testFiles.length} archivos de prueba afectados.`;
      } else {
        simulationStatus.textContent = `Cifrado simulado: ${state.encryptedFileCount}/${testFiles.length} archivos de prueba afectados. Ningún archivo real está involucrado.`;
      }
    } else if (category === "worm") {
      simulationStatus.textContent = state.connectionBlocked.size
        ? `Propagación simulada aislada; ${state.wormSpreadCount} nodo(s) alcanzado(s).`
        : `Propagación simulada: ${state.wormSpreadCount} nodo(s) alcanzado(s); el avance sigue activo.`;
    } else if (category === "macro_program_virus") {
      simulationStatus.textContent = state.activityVerified
        ? "Verificación simulada: no queda actividad asociada al documento."
        : state.macroResidualDetected
          ? "Verificación detectó actividad residual; localízala y conténla antes de verificar otra vez."
        : `Documento de práctica disponible: ${documentId}.`;
    } else if (category === "polymorphic") {
      simulationStatus.textContent = state.variantsCompared
        ? "Las variantes comparten un patrón anómalo; todos los indicadores deben contenerse."
        : "Los identificadores varían por sesión; compara ambas salidas antes de contener.";
    } else {
      simulationStatus.textContent = profile.opening;
    }
  }

  function updateTimer() {
    if (ended) return;
    const remaining = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
    const minutes = Math.floor(remaining / 60);
    const seconds = remaining % 60;
    timerLabel.textContent = `${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
    timerPanel.classList.toggle("urgent", remaining <= 15 && remaining > 0);

    if (category === "ransomware" && !state.processStopped.size && !state.filesRecovered) {
      const progress = Math.min(
        testFiles.length,
        Math.floor(((durationSeconds - remaining) / durationSeconds) * testFiles.length)
      );
      if (progress > state.encryptedFileCount) {
        state.encryptedFileCount = progress;
        writeLine(`Actividad simulada: ${testFiles[progress - 1]} afectado (${progress}/${testFiles.length}).`, "terminal-alert");
        updateObjectives();
      }
    }
    if (category === "worm" && !state.connectionBlocked.size && !state.processStopped.size) {
      const spreadCount = Math.min(
        wormNodes.length,
        1 + Math.floor((durationSeconds - remaining) / 15)
      );
      if (spreadCount > state.wormSpreadCount) {
        state.wormSpreadCount = spreadCount;
        const newNode = wormNodes[spreadCount - 1];
        writeLine(`Propagación simulada: nuevo nodo alcanzado ${newNode} (${spreadCount}/${wormNodes.length}).`, "terminal-alert");
        updateObjectives();
      }
    }
    if (remaining === 0) {
      finish(false);
    }
  }

  function classifyCommand(command) {
    const result = (action, outcome = "valid") => ({ action, result: outcome });
    if (command === "help" || command === "?") return result("help");
    if (command === "clear" || command === "cls") return result("clear");
    if (command === "ps" || command === "ps -aux" || command === "tasklist") {
      return result("inspect_processes");
    }
    if (command === "netstat" || command === "netstat -ano") {
      return result("inspect_connections");
    }
    if (command === "trace") {
      return category === "worm"
        ? result("trace")
        : result("invalid", "invalid_command");
    }
    if (command === "compare") {
      if (category !== "polymorphic") return result("invalid", "invalid_command");
      return state.processesSeen && state.connectionsSeen
        ? result("compare")
        : result("compare", "out_of_order");
    }

    if (category === "macro_program_virus") {
      const inspectMatch = command.match(/^inspect\s+([a-z0-9-]+)$/i);
      if (inspectMatch) {
        return inspectMatch[1].toUpperCase() === documentId
          ? result("inspect_document")
          : result("inspect_document", "invalid_command");
      }
      const quarantineMatch = command.match(/^quarantine\s+([a-z0-9-]+)$/i);
      if (quarantineMatch) {
        if (quarantineMatch[1].toUpperCase() !== documentId) {
          return result("quarantine_document", "invalid_command");
        }
        return state.macroInspected
          ? result("quarantine_document")
          : result("quarantine_document", "out_of_order");
      }
      if (command === "verify") {
        if (!state.documentQuarantined) return result("verify", "out_of_order");
        const residualPending = state.macroResidualDetected &&
          ((macroResidualKind === "process" && !state.processStopped.has(suspiciousPids[0])) ||
           (macroResidualKind === "connection" && !state.connectionBlocked.has(suspiciousIps[0])));
        return residualPending
          ? result("verify", "out_of_order")
          : result("verify");
      }
    }

    const recoverMatch = command.match(/^recover(?:\s+--test-files)?$/);
    if (recoverMatch) {
      if (category !== "ransomware") return result("recover_files", "invalid_command");
      return state.processStopped.size && state.connectionBlocked.size
        ? result("recover_files")
        : result("recover_files", "out_of_order");
    }

    const killMatch = command.match(/^kill(?:\s+-9)?\s+(\d+)$/);
    if (killMatch) {
      const pid = Number(killMatch[1]);
      if ([1140, 2381, 4012].includes(pid)) return result("stop_process", "decoy_action");
      if (!suspiciousPids.includes(pid)) return result("stop_process", "invalid_command");
      if (category === "worm" && (!state.propagationSeen || !state.connectionBlocked.size)) {
        return result("stop_process", "out_of_order");
      }
      if (category === "polymorphic" && !state.variantsCompared) {
        return result("stop_process", "out_of_order");
      }
      if (category === "macro_program_virus" &&
          (!state.macroResidualDetected || macroResidualKind !== "process")) {
        return result("stop_process", "out_of_order");
      }
      return result("stop_process");
    }

    const blockAlias = command.match(/^block\s+([0-9.]+)$/);
    const firewallRule = command.match(/^iptables\s+-a\s+input\s+-s\s+([0-9.]+)\s+-j\s+drop$/);
    const ip = blockAlias ? blockAlias[1] : firewallRule ? firewallRule[1] : null;
    if (ip) {
      if (["127.0.0.1", "10.0.0.12"].includes(ip)) {
        return result("block_connection", "decoy_action");
      }
      if (!suspiciousIps.includes(ip)) return result("block_connection", "invalid_command");
      if (category === "worm" && !state.propagationSeen) {
        return result("block_connection", "out_of_order");
      }
      if (category === "polymorphic" && !state.variantsCompared) {
        return result("block_connection", "out_of_order");
      }
      if (category === "macro_program_virus" &&
          (!state.macroResidualDetected || macroResidualKind !== "connection")) {
        return result("block_connection", "out_of_order");
      }
      return result("block_connection");
    }

    if (/^kill(?:\s|$)/.test(command) || /^block(?:\s|$)/.test(command) ||
        /^iptables(?:\s|$)/.test(command) ||
        (category === "macro_program_virus" && /^(inspect|quarantine)(?:\s|$)/.test(command)) ||
        /^recover(?:\s|$)/.test(command)) {
      return result("invalid", "syntax_error");
    }
    return result("invalid", "invalid_command");
  }

  function trackCommand(command, expired = false) {
    const action = expired
      ? { action: "invalid", result: "invalid_command" }
      : classifyCommand(command);
    attemptActions.push(action);
  }

  function showHelp() {
    const commands = [
      "Comandos disponibles · simulación exclusiva del navegador:",
      "  help o ?                 — muestra esta guía",
      "  ps -aux, ps, tasklist    — lista procesos ficticios",
      "  netstat -ano, netstat    — lista conexiones ficticias",
      "  kill -9 <PID> o kill <PID> — detiene un proceso simulado",
      "  block <IP>               — bloquea un destino ficticio",
      "  iptables -A INPUT -s <IP> -j DROP — alias de bloqueo simulado",
      "  trace                    — muestra una ruta ficticia entre hosts",
      "  compare                  — compara indicadores de procesos y conexiones",
      "  recover --test-files     — restaura archivos de prueba",
      `  inspect ${documentId}      — examina un documento de práctica`,
      `  quarantine ${documentId}  — aísla un documento en esta simulación`,
      "  verify                   — comprueba actividad residual",
      "  clear o cls              — limpia la salida",
      "Los comandos se interpretan localmente; nunca se ejecutan en el sistema operativo."
    ];
    commands.forEach(line => writeLine(line, "terminal-muted"));
  }

  function selectGuideTab(selectedCategory, moveFocus = false) {
    const guide = guideContent[selectedCategory];
    const guideProfile = profiles[selectedCategory];
    if (!guide || !guideProfile) return;

    guideTabs.forEach(tab => {
      const selected = tab.dataset.guideTab === selectedCategory;
      tab.setAttribute("aria-selected", String(selected));
      tab.tabIndex = selected ? 0 : -1;
    });
    const selectedTab = guideTabs.find(tab => tab.dataset.guideTab === selectedCategory);
    guidePanel.setAttribute("aria-labelledby", selectedTab.id);
    guideLevel.textContent = `Nivel ${selectedTab.dataset.level} · ${selectedTab.dataset.duration} segundos`;
    guideResponsePhase.textContent = guideResponsePhases[selectedCategory];
    guideThreatTitle.textContent = selectedTab.textContent;
    guideHowWorks.textContent = guide.howWorks;
    guideHowAttacks.textContent = guide.howAttacks;
    guideConsequences.textContent = guide.consequences;
    guideSteps.replaceChildren();
    guide.steps.forEach(step => {
      const item = document.createElement("li");
      item.textContent = step;
      guideSteps.append(item);
    });
    if (moveFocus) selectedTab.focus();
  }

  function openGuide(selectedCategory = category) {
    selectGuideTab(selectedCategory);
    if (!guideDialog.open) guideDialog.showModal();
    guideTabs.find(tab => tab.dataset.guideTab === selectedCategory).focus();
  }

  guideOpenButton.addEventListener("click", () => openGuide());
  guideCloseButton.addEventListener("click", () => guideDialog.close());
  resultGuideButton.addEventListener("click", () => openGuide());
  guideTabs.forEach((tab, index) => {
    tab.addEventListener("click", () => selectGuideTab(tab.dataset.guideTab));
    tab.addEventListener("keydown", event => {
      let nextIndex = index;
      if (event.key === "ArrowRight") nextIndex = (index + 1) % guideTabs.length;
      else if (event.key === "ArrowLeft") nextIndex = (index - 1 + guideTabs.length) % guideTabs.length;
      else if (event.key === "Home") nextIndex = 0;
      else if (event.key === "End") nextIndex = guideTabs.length - 1;
      else return;
      event.preventDefault();
      selectGuideTab(guideTabs[nextIndex].dataset.guideTab, true);
    });
  });
  guideDialog.addEventListener("click", event => {
    if (event.target === guideDialog) guideDialog.close();
  });
  resultPanel.addEventListener("cancel", event => event.preventDefault());
  selectGuideTab(category);

  function showProcesses() {
    state.processesSeen = true;
    writeLine("PID     USUARIO   PROCESO (ENTORNO FICTICIO)", "terminal-muted");
    writeLine("1140    sim       navegador-de-practica [ACTIVO]");
    writeLine("2381    sim       visor-documentos-demo [ACTIVO]");
    writeLine("4012    sim       servicio-de-notificaciones [ACTIVO]");
    const showMacroChild = category !== "macro_program_virus" ||
      (state.macroResidualDetected && macroResidualKind === "process");
    const processIndicators = showMacroChild ? suspiciousPids : [];
    processIndicators.forEach((pid, index) => {
      const name = category === "spyware_adware"
        ? "sincronizador-de-actividad"
        : category === "worm"
          ? "servicio-de-distribucion"
          : category === "ransomware"
            ? "gestor-de-documentos"
            : category === "trojan"
              ? "actualizador-de-recursos"
              : category === "macro_program_virus"
                ? "proceso-hijo-documento"
            : category === "polymorphic"
              ? `variante-${String.fromCharCode(65 + index)}-${randomInteger(10, 99)}`
              : "proceso-sospechoso-simulado";
      const stopped = state.processStopped.has(pid);
      writeLine(
        `${pid}    sim       ${name} [${stopped ? "DETENIDO" : "ACTIVO"}]`,
        stopped ? "terminal-success" : ""
      );
    });
    writeLine("Correlaciona cada proceso con sus conexiones; todos los registros son de práctica.", "terminal-muted");
    checkContainment();
  }

  function showConnections() {
    state.connectionsSeen = true;
    writeLine("PROTO  DIRECCIÓN LOCAL       DIRECCIÓN REMOTA        ESTADO       PID", "terminal-muted");
    writeLine("TCP    127.0.0.1:5010        127.0.0.1:5010          ESTABLISHED  1140  LOCAL");
    writeLine("TCP    10.0.0.8:51020        10.0.0.12:443           ESTABLISHED  2381  RED-PRIVADA");
    const showMacroConnection = category !== "macro_program_virus" ||
      (state.macroResidualDetected && macroResidualKind === "connection");
    const connectionIndicators = showMacroConnection ? suspiciousIps : [];
    connectionIndicators.forEach((ip, index) => {
      const pid = suspiciousPids[index] || suspiciousPids[0];
      const blocked = state.connectionBlocked.has(ip);
      writeLine(
        `TCP    10.0.0.8:${suspiciousPorts[index]}        ${ip}:443    ${blocked ? "BLOCKED" : "ESTABLISHED"}  ${pid}  ${blocked ? "BLOQUEADA" : "REMOTA"}`,
        blocked ? "terminal-success" : ""
      );
    });
    checkContainment();
  }

  function showPropagation() {
    state.propagationSeen = true;
    writeLine("TRAZA DE PROPAGACIÓN (HOSTS FICTICIOS)", "terminal-muted");
    writeLine(`Origen simulado: ${suspiciousIps[0]} → segmento de práctica 10.20.4.0/24`, "terminal-alert");
    writeLine(`Nodos alcanzados: ${wormNodes.slice(0, state.wormSpreadCount).join(" → ")} (sin tráfico real).`);
    checkContainment();
  }

  function compareVariants() {
    if (!state.processesSeen || !state.connectionsSeen) {
      writeLine("Primero consulta ps -aux y netstat -ano para comparar los indicadores.", "terminal-alert");
      return;
    }
    state.variantsCompared = true;
    writeLine("Comparación completada: nombres y destinos varían, pero todas las variantes muestran actividad anómala equivalente.", "terminal-success");
    writeLine("Contén cada PID y cada IP listados en las dos salidas.", "terminal-muted");
    checkContainment();
  }

  function showActiveVectors() {
    if (category === "ransomware") {
      if (!state.processStopped.size) writeLine("Vector activo: cifrado progresivo de archivos ficticios.", "terminal-alert");
      if (!state.connectionBlocked.size) writeLine("Vector activo: destino externo simulado.", "terminal-alert");
      if (!state.filesRecovered) writeLine("Pendiente: recuperación de los archivos de prueba.", "terminal-alert");
      return;
    }
    if (category === "macro_program_virus") {
      if (!state.documentQuarantined) writeLine("Vector activo: documento ficticio fuera de cuarentena.", "terminal-alert");
      if (!state.activityVerified) writeLine("Pendiente: verificar que no quede actividad.", "terminal-alert");
      if (state.macroResidualDetected && macroResidualKind === "process" &&
          !state.processStopped.has(suspiciousPids[0])) {
        writeLine("Residuo: proceso hijo aún ACTIVO; revisa ps -aux.", "terminal-alert");
      }
      if (state.macroResidualDetected && macroResidualKind === "connection" &&
          !state.connectionBlocked.has(suspiciousIps[0])) {
        writeLine("Residuo: conexión aún ESTABLISHED; revisa netstat -ano.", "terminal-alert");
      }
      return;
    }
    const stoppedCount = state.processStopped.size;
    const blockedCount = state.connectionBlocked.size;
    if (stoppedCount < suspiciousPids.length) {
      writeLine(`Vector activo: ${suspiciousPids.length - stoppedCount} proceso(s) simulado(s).`, "terminal-alert");
    }
    if (blockedCount < suspiciousIps.length) {
      writeLine(`Vector activo: ${suspiciousIps.length - blockedCount} destino(s) ficticio(s).`, "terminal-alert");
    }
  }

  async function recordAttempt(success, elapsedSeconds) {
    if (recorded) return;
    recorded = true;
    try {
      const response = await fetch(`/api/emails/${encodeURIComponent(emailId)}/incident-attempt`, {
        method: "POST",
        credentials: "same-origin",
        keepalive: true,
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf
        },
        body: JSON.stringify({
          success,
          elapsed_seconds: elapsedSeconds,
          actions: attemptActions
        })
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || "No se pudo registrar el intento.");
      writeLine("Intento guardado en Ertpo External Attackers.", "terminal-success");
    } catch (error) {
      writeLine(`Error al guardar el intento: ${error.message}`, "terminal-alert");
      resultDescription.textContent = "El intento quedó en esta sesión, pero no se pudo guardar. Comprueba la conexión local y vuelve a Resultados y métricas.";
    }
  }

  function renderTacticalDebrief(won) {
    const countResult = result => attemptActions.filter(action => action.result === result).length;
    const firstValid = action => attemptActions.findIndex(
      item => item.action === action && item.result === "valid"
    );
    const firstContainment = attemptActions.findIndex(
      item => ["stop_process", "block_connection"].includes(item.action) &&
        item.result === "valid"
    );
    const syntaxErrors = countResult("syntax_error");
    const invalidCommands = countResult("invalid_command");
    const outOfOrder = countResult("out_of_order");
    const decoyActions = countResult("decoy_action");
    const commandErrors = syntaxErrors + invalidCommands;

    const good = [];
    if (won) good.push("Completaste todos los objetivos de contención del nivel.");
    if (category === "polymorphic" && firstValid("compare") >= 0 &&
        firstValid("compare") < firstContainment) {
      good.push("Comparaste las variantes antes de detener o bloquear indicadores.");
    } else if (category === "worm") {
      const traceIndex = firstValid("trace");
      const blockIndex = firstValid("block_connection");
      const stopIndex = firstValid("stop_process");
      if (traceIndex >= 0 && traceIndex < blockIndex && blockIndex < stopIndex) {
        good.push("Rastreaste el origen, aislaste la red y después detuviste el replicante.");
      }
    } else if (category === "macro_program_virus" &&
        state.macroInspected && state.documentQuarantined) {
      good.push(state.activityVerified
        ? "Inspeccionaste y aislaste el documento; verificaste la actividad residual."
        : "Inspeccionaste y pusiste en cuarentena el documento.");
    } else if (category === "ransomware" && state.filesRecovered) {
      good.push("Contuviste los indicadores antes de recuperar los archivos de prueba.");
    } else if (["trojan", "spyware_adware"].includes(category) &&
        state.processesSeen && state.connectionsSeen) {
      good.push("Consultaste procesos y conexiones para correlacionar los indicadores.");
    }
    const validContainment = attemptActions.some(
      action => ["stop_process", "block_connection"].includes(action.action) &&
        action.result === "valid"
    );
    if (validContainment && decoyActions === 0) {
      good.push("No se registraron acciones sobre señuelos legítimos.");
    }
    if (!good.length) good.push("Aún no hay una acción de contención válida que destacar.");

    const improvements = [];
    if (commandErrors || outOfOrder || decoyActions) {
      const issues = [];
      if (commandErrors) {
        issues.push(`${commandErrors} comando(s) fallido(s): ${syntaxErrors} de sintaxis y ${invalidCommands} inválido(s)`);
      }
      if (outOfOrder) issues.push(`${outOfOrder} acción(es) fuera de orden`);
      if (decoyActions) issues.push(`${decoyActions} acción(es) sobre señuelos legítimos`);
      improvements.push(issues.join(" · ") + ".");

      if (outOfOrder || decoyActions || commandErrors) {
        const orderSuggestions = {
          ransomware: "Detén el cifrador y bloquea el destino antes de recuperar.",
          worm: "Rastrea con trace, aísla la red y después detén el replicante.",
          macro_program_virus: "Inspecciona y pon en cuarentena antes de verificar; resuelve residuos antes de repetir verify.",
          polymorphic: "Ejecuta compare antes de detener o bloquear las variantes.",
        };
        improvements.push(
          outOfOrder && orderSuggestions[category]
            ? orderSuggestions[category]
            : decoyActions
              ? "Contrasta cada PID y destino con los indicadores para evitar señuelos."
              : "Revisa help y confirma el indicador antes de ejecutar la acción."
        );
      }
    } else if (won) {
      improvements.push("Sin errores tácticos detectados; conserva el orden seguido.");
    }

    if (!won) {
      const pending = profile.objectives
        .filter(([key]) => !goalIsComplete(key))
        .map(([, label]) => label);
      if (pending.length) {
        const shown = pending.slice(0, 2).join("; ");
        const remainder = pending.length > 2 ? `; y ${pending.length - 2} paso(s) más` : "";
        improvements.push(`Pendiente: ${shown}${remainder}.`);
      }
    }

    debriefGood.replaceChildren();
    good.slice(0, 3).forEach(item => {
      const bullet = document.createElement("li");
      bullet.textContent = item;
      debriefGood.append(bullet);
    });
    debriefImprove.replaceChildren();
    improvements.slice(0, 3).forEach(item => {
      const bullet = document.createElement("li");
      bullet.textContent = item;
      debriefImprove.append(bullet);
    });
    resultLesson.textContent = app.dataset.lesson;
  }

  function finish(won) {
    if (ended) return;
    ended = true;
    window.clearInterval(timer);
    input.disabled = true;
    submit.disabled = true;
    const elapsedSeconds = Math.min(durationSeconds, Math.floor((Date.now() - startedAt) / 1000));
    renderTacticalDebrief(won);

    if (won) {
      app.classList.add("incident-won");
      timerPanel.classList.remove("urgent");
      resultGuideButton.hidden = true;
      resultLabel.textContent = "VICTORIA · CONTENCIÓN COMPLETADA";
      resultTitle.textContent = "INCIDENTE CONTENIDO";
      resultDescription.textContent = `Nivel ${app.dataset.level} completado en ${elapsedSeconds} segundos.`;
      writeLine(`Nivel contenido en ${elapsedSeconds} segundos.`, "terminal-success");
      writeLine(`Lección: ${app.dataset.lesson}`, "terminal-success");
      resultPanel.showModal();
      recordAttempt(true, elapsedSeconds);
      return;
    }

    timerLabel.textContent = "00:00";
    timerPanel.classList.remove("urgent");
    app.classList.add("incident-lost");
    resultGuideButton.hidden = false;
    resultLabel.textContent = "TIEMPO AGOTADO";
    resultTitle.textContent = "HAS FALLADO";
    resultDescription.textContent = `Tiempo agotado en el nivel ${app.dataset.level}; revisa los pasos pendientes antes de reintentar.`;
    writeLine("BRECHA COMPLETADA Y DATOS EXFILTRADOS (RESULTADO SIMULADO).", "terminal-alert");
    writeLine("La entrada de comandos está bloqueada. Puedes volver a intentar el ejercicio.", "terminal-muted");
    resultPanel.showModal();
    recordAttempt(false, elapsedSeconds);
  }

  function checkContainment() {
    updateObjectives();
    if (profile.objectives.every(([key]) => goalIsComplete(key))) {
      finish(true);
      return;
    }
    showActiveVectors();
  }

  function stopProcess(pid) {
    if (!suspiciousPids.includes(pid)) {
      writeLine(`PID ${pid} no pertenece a un proceso sospechoso de esta sesión.`, "terminal-alert");
      return;
    }
    if (category === "macro_program_virus" &&
        (!state.macroResidualDetected || macroResidualKind !== "process")) {
      writeLine("No hay un proceso hijo confirmado para detener. Ejecuta verify después de la cuarentena.", "terminal-alert");
      return;
    }
    if (category === "worm" && !state.propagationSeen) {
      writeLine("Ejecuta trace para identificar el origen antes de contener el replicante.", "terminal-alert");
      return;
    }
    if (category === "worm" && !state.connectionBlocked.size) {
      writeLine("Orden de contención: aísla primero el origen con block o iptables; después detén el replicante.", "terminal-alert");
      return;
    }
    if (category === "polymorphic" && !state.variantsCompared) {
      writeLine("Compara primero ps -aux y netstat -ano con compare antes de contener variantes.", "terminal-alert");
      return;
    }
    state.processStopped.add(pid);
    writeLine(`Proceso ficticio ${pid} detenido.`, "terminal-success");
    checkContainment();
  }

  function blockConnection(ip) {
    if (!suspiciousIps.includes(ip)) {
      writeLine(`${ip} no coincide con un destino de este ejercicio.`, "terminal-alert");
      return;
    }
    if (category === "macro_program_virus" &&
        (!state.macroResidualDetected || macroResidualKind !== "connection")) {
      writeLine("No hay una conexión residual confirmada para bloquear. Ejecuta verify después de la cuarentena.", "terminal-alert");
      return;
    }
    if (category === "worm" && !state.propagationSeen) {
      writeLine("Ejecuta trace para identificar el origen de la propagación antes de aislarlo.", "terminal-alert");
      return;
    }
    if (category === "polymorphic" && !state.variantsCompared) {
      writeLine("Compara primero ps -aux y netstat -ano con compare antes de bloquear variantes.", "terminal-alert");
      return;
    }
    state.connectionBlocked.add(ip);
    writeLine(`Destino ficticio ${ip} bloqueado en el firewall simulado.`, "terminal-success");
    checkContainment();
  }

  function inspectMacro(command, quarantineMatch) {
    const inspectMatch = command.match(/^inspect\s+([a-z0-9-]+)$/i);
    if (inspectMatch) {
      if (inspectMatch[1].toUpperCase() !== documentId) {
        writeLine("Ese identificador no corresponde al documento de práctica.", "terminal-alert");
        return true;
      }
      state.macroInspected = true;
      writeLine(`${documentId}: macro ficticia detectada; la inspección no abre ni ejecuta ningún archivo.`, "terminal-success");
      checkContainment();
      return true;
    }
    if (quarantineMatch) {
      if (quarantineMatch[1].toUpperCase() !== documentId) {
        writeLine("Ese identificador no corresponde al documento de práctica.", "terminal-alert");
      } else if (!state.macroInspected) {
        writeLine(`Inspecciona primero el documento con inspect ${documentId}.`, "terminal-alert");
      } else {
        state.documentQuarantined = true;
        writeLine(`${documentId} puesto en cuarentena ficticia.`, "terminal-success");
        checkContainment();
      }
      return true;
    }
    return false;
  }

  function execute(rawCommand) {
    const command = rawCommand.trim().replace(/\s+/g, " ");
    const normalized = command.toLowerCase();
    if (!command || ended) return;
    trackCommand(normalized, Date.now() >= deadline);
    if (Date.now() >= deadline) {
      finish(false);
      return;
    }

    writeLine(`sim@ertpo-external-attackers:~$ ${command}`, "terminal-command");
    if (normalized === "help" || normalized === "?") {
      showHelp();
      return;
    }
    if (normalized === "clear" || normalized === "cls") {
      output.replaceChildren();
      return;
    }
    if (normalized === "ps" || normalized === "ps -aux" || normalized === "tasklist") {
      showProcesses();
      return;
    }
    if (normalized === "netstat" || normalized === "netstat -ano") {
      showConnections();
      return;
    }
    if (normalized === "trace" && category === "worm") {
      showPropagation();
      return;
    }
    if (normalized === "compare" && category === "polymorphic") {
      compareVariants();
      return;
    }
    if (category === "macro_program_virus") {
      const quarantineMatch = command.match(/^quarantine\s+([a-z0-9-]+)$/i);
      if (inspectMacro(command, quarantineMatch)) return;
      if (normalized === "verify") {
        if (!state.documentQuarantined) {
          writeLine("Pon primero el documento en cuarentena antes de verificar actividad.", "terminal-alert");
        } else if (macroHasResidual && !state.macroResidualDetected) {
          state.macroResidualDetected = true;
          const residualLabel = macroResidualKind === "process"
            ? "un proceso hijo"
            : "una conexión saliente";
          const residualObjective = macroResidualKind === "process"
            ? ["processStopped", "Detener el proceso hijo residual"]
            : ["connectionBlocked", "Bloquear la conexión residual"];
          const verifyObjectiveIndex = profile.objectives.findIndex(
            ([key]) => key === "activityVerified"
          );
          profile.objectives.splice(verifyObjectiveIndex, 0, residualObjective);
          writeLine(`Verificación inicial: se detectó ${residualLabel} residual.`, "terminal-alert");
          writeLine("Consulta ps -aux y netstat -ano para localizar el indicador; después vuelve a verificar.", "terminal-muted");
          updateObjectives();
        } else {
          const residualProcessPending = macroResidualKind === "process" &&
            !state.processStopped.has(suspiciousPids[0]);
          const residualConnectionPending = macroResidualKind === "connection" &&
            !state.connectionBlocked.has(suspiciousIps[0]);
          if (residualProcessPending || residualConnectionPending) {
            writeLine("La verificación encontró actividad residual todavía activa.", "terminal-alert");
            showActiveVectors();
          } else {
            state.activityVerified = true;
            writeLine("Verificación completada: no queda actividad ficticia asociada al documento.", "terminal-success");
            checkContainment();
          }
        }
        return;
      }
    }
    if (normalized === "recover" || normalized === "recover --test-files") {
      if (category !== "ransomware") {
        writeLine("La acción de recuperación no está habilitada en este nivel.", "terminal-muted");
        return;
      }
      if (!state.processStopped.size || !state.connectionBlocked.size) {
        writeLine("Detén el proceso y bloquea el destino antes de recuperar los archivos de prueba.", "terminal-alert");
        return;
      }
      state.filesRecovered = true;
      writeLine("Archivos ficticios de prueba recuperados desde la copia simulada.", "terminal-success");
      checkContainment();
      return;
    }

    const killMatch = normalized.match(/^kill(?:\s+-9)?\s+(\d+)$/);
    if (killMatch) {
      stopProcess(Number(killMatch[1]));
      return;
    }
    const blockAlias = normalized.match(/^block\s+([0-9.]+)$/);
    const firewallRule = normalized.match(/^iptables\s+-a\s+input\s+-s\s+([0-9.]+)\s+-j\s+drop$/);
    const requestedIp = blockAlias ? blockAlias[1] : firewallRule ? firewallRule[1] : null;
    if (requestedIp) {
      blockConnection(requestedIp);
      return;
    }

    if (/^kill(?:\s|$)/.test(normalized)) {
      writeLine("Sintaxis incompleta: kill requiere un PID numérico. Revisa la salida de procesos.", "terminal-alert");
      return;
    }
    if (/^block(?:\s|$)/.test(normalized)) {
      writeLine("Sintaxis incompleta: block requiere una dirección IP. Revisa la salida de conexiones.", "terminal-alert");
      return;
    }
    if (normalized === "iptables" || normalized.startsWith("iptables ")) {
      writeLine("Regla incompleta o inválida. Revisa la sintaxis de bloqueo mostrada en help.", "terminal-alert");
      return;
    }
    if (category === "macro_program_virus" && /^inspect(?:\s|$)/.test(normalized)) {
      writeLine("Sintaxis incompleta: inspect necesita el identificador visible del documento.", "terminal-alert");
      return;
    }
    if (category === "macro_program_virus" && /^quarantine(?:\s|$)/.test(normalized)) {
      writeLine("Sintaxis incompleta: quarantine necesita el identificador visible del documento.", "terminal-alert");
      return;
    }
    if (normalized.startsWith("recover ")) {
      writeLine("Sintaxis de recuperación no reconocida. Revisa los comandos disponibles en help.", "terminal-alert");
      return;
    }

    writeLine("Comando no reconocido por esta consola de práctica. Usa help para ver las opciones.", "terminal-muted");
  }

  input.addEventListener("paste", event => {
    event.preventDefault();
    writeLine("No se permite pegar comandos; escríbelos manualmente.", "terminal-muted");
  });
  input.addEventListener("drop", event => {
    event.preventDefault();
    writeLine("No se permite arrastrar comandos; escríbelos manualmente.", "terminal-muted");
  });
  output.addEventListener("selectstart", event => event.preventDefault());
  document.addEventListener("copy", event => {
    const selection = window.getSelection();
    if (selection && (output.contains(selection.anchorNode) || output.contains(selection.focusNode))) {
      event.preventDefault();
    }
  }, true);

  form.addEventListener("submit", event => {
    event.preventDefault();
    execute(input.value);
    input.value = "";
    if (!ended) input.focus();
  });
  window.addEventListener("pagehide", () => {
    if (!ended) {
      const elapsedSeconds = Math.min(
        durationSeconds, Math.floor((Date.now() - startedAt) / 1000)
      );
      recordAttempt(false, elapsedSeconds);
    }
  });
  retryButton.addEventListener("click", () => window.location.reload());

  updateObjectives();
  writeLine(`Ertpo External Attackers · Nivel ${app.dataset.level} · ${durationSeconds} segundos · entorno web simulado.`, "terminal-success");
  writeLine(profile.opening, "terminal-alert");
  if (category === "macro_program_virus") {
    writeLine(`Documento ficticio disponible para inspección: ${documentId}.`);
  } else {
    writeLine("Usa help para consultar el diagnóstico y las acciones disponibles.");
  }
  input.focus();
  updateTimer();
})();
