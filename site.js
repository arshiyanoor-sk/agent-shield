import { AgentShieldCore } from "./shield-core.js";

if (typeof window !== "undefined") {
  const auditInput = document.querySelector("#audit-url-input");
  const dashboardStatus = document.querySelector("#dashboard-status");
  const findingsList = document.querySelector("#security-findings-list");
  const receiptInput = document.querySelector("#receipt-verify-input");
  const verifyOutput = document.querySelector("#verify-output");
  const receiptDisplay = document.querySelector("#vault-receipt-json");
  const eventStream = document.querySelector("#event-stream-log");
  let latestReport = null;

  function logEvent(type, message) {
    if (eventStream.firstElementChild?.textContent.includes("awaiting browser audit")) {
      eventStream.replaceChildren();
    }
    const entry = document.createElement("li");
    entry.className = "event-row flex gap-2 pl-2";
    const time = document.createElement("time");
    time.textContent = new Date().toLocaleTimeString("en-GB", { hour12: false });
    const detail = document.createElement("span");
    detail.textContent = `${type} · ${message}`;
    entry.append(time, detail);
    eventStream.append(entry);
    while (eventStream.children.length > 9) {
      eventStream.firstElementChild.remove();
    }
    eventStream.scrollTop = eventStream.scrollHeight;
  }

  function setDashboardStatus(message) {
    dashboardStatus.textContent = message;
  }

  function svgElement(name, attributes = {}) {
    const element = document.createElementNS("http://www.w3.org/2000/svg", name);
    for (const [key, value] of Object.entries(attributes)) {
      element.setAttribute(key, String(value));
    }
    return element;
  }

  function renderTopology(report) {
    const svg = document.querySelector("#topology-svg");
    const edgeLayer = document.querySelector("#topology-edges");
    const nodeLayer = document.querySelector("#topology-nodes");
    const networkStatus = document.querySelector("#topology-network-status");
    const peerSummary = document.querySelector("#topology-peers");
    const cycleList = document.querySelector("#topology-cycle-list");
    const agents = Array.isArray(report.agents) ? report.agents : [];
    const findings = Array.isArray(report.findings) ? report.findings : [];
    const front = agents.find((agent) => agent.name === report.frontMan);
    const delegates = agents.filter((agent) => agent.name !== report.frontMan);
    const nodeWidth = 304;
    const nodeHeight = 78;
    const laneHeight = 116;
    const height = Math.max(300, delegates.length * laneHeight + 100);
    const frontX = 42;
    const delegatedX = 654;
    const frontY = Math.max(36, (height - nodeHeight) / 2);
    const positions = new Map();
    const cycleEdges = new Set();
    const cycles = findings.filter((finding) => finding.code === "AGENT_CYCLE");

    cycleList.replaceChildren();
    edgeLayer.replaceChildren();
    nodeLayer.replaceChildren();

    for (const finding of cycles) {
      const pathMatch = /detected:\s*(.+)\.$/.exec(finding.message || "");
      if (pathMatch) {
        const path = pathMatch[1].split(" -> ");
        for (let index = 0; index < path.length - 1; index += 1) {
          cycleEdges.add(`${path[index]}\u0000${path[index + 1]}`);
        }
      }
      const item = document.createElement("li");
      item.className = "map-note";
      item.textContent = finding.message;
      cycleList.append(item);
    }
    if (!cycles.length) {
      const item = document.createElement("li");
      item.className = "map-note";
      item.textContent = "No delegation cycles detected in this report.";
      cycleList.append(item);
    }

    if (front) {
      positions.set(front.name, { x: frontX, y: frontY });
    }
    delegates.forEach((agent, index) => {
      positions.set(agent.name, { x: delegatedX, y: 42 + index * laneHeight });
    });

    if (!agents.length) {
      const empty = svgElement("text", {
        x: 42,
        y: 64,
        class: "topology-label"
      });
      empty.textContent = "No agent entries were returned by the audit.";
      nodeLayer.append(empty);
    }

    for (const agent of agents) {
      const sourcePosition = positions.get(agent.name);
      if (!sourcePosition || !Array.isArray(agent.tools)) {
        continue;
      }
      for (const tool of agent.tools) {
        const targetPosition = positions.get(tool);
        if (!targetPosition) {
          continue;
        }
        const sourceX = sourcePosition.x + nodeWidth;
        const sourceY = sourcePosition.y + nodeHeight / 2;
        const targetX = targetPosition.x;
        const targetY = targetPosition.y + nodeHeight / 2;
        const curve = Math.max(48, Math.abs(targetX - sourceX) * 0.38);
        const direction = targetX >= sourceX ? 1 : -1;
        const isCycle = cycleEdges.has(`${agent.name}\u0000${tool}`);
        const edge = svgElement("path", {
          d: `M ${sourceX} ${sourceY} C ${sourceX + curve * direction} ${sourceY}, ${targetX - curve * direction} ${targetY}, ${targetX} ${targetY}`,
          class: `topology-edge${isCycle ? " is-cycle" : ""}`,
          "marker-end": `url(#${isCycle ? "arrow-cycle" : "arrow-agent"})`
        });
        edgeLayer.append(edge);
      }
    }

    for (const agent of agents) {
      const position = positions.get(agent.name);
      if (!position) {
        continue;
      }
      const agentFindings = findings.filter((finding) => finding.agent === agent.name);
      const flagged = agentFindings.some(
        (finding) =>
          ["critical", "high"].includes(finding.severity)
      );
      const needsReview = agentFindings.length > 0;
      const group = svgElement("g", {
        class: `topology-node-group${flagged ? " is-blocked" : ""}`
      });
      group.append(svgElement("rect", {
        x: position.x,
        y: position.y,
        width: nodeWidth,
        height: nodeHeight,
        rx: 15,
        class: "topology-node"
      }));
      const type = svgElement("text", {
        x: position.x + 16,
        y: position.y + 22,
        class: "topology-type"
      });
      type.textContent = agent.name === report.frontMan ? "FRONT AGENT" : "DELEGATED AGENT";
      const label = svgElement("text", {
        x: position.x + 16,
        y: position.y + 49,
        class: "topology-title"
      });
      label.textContent = agent.name;
      const status = svgElement("text", {
        x: position.x + nodeWidth - 14,
        y: position.y + 22,
        "text-anchor": "end",
        class: `node-status${flagged ? " is-blocked" : needsReview ? " is-review" : ""}`
      });
      status.textContent = flagged ? "BLOCKED" : needsReview ? "REVIEW" : "CLEAR";
      group.append(type, label, status);
      nodeLayer.append(group);
    }

    const risk = report.status === "BLOCKED" || report.status === "FAIL";
    networkStatus.textContent = `NETWORK ${risk ? "FAIL" : report.status}`;
    networkStatus.className = `font-mono-ui text-[9px] ${risk ? "is-fail" : report.status === "PASS" ? "is-pass" : ""}`;
    peerSummary.textContent = `Allowed peers: ${Array.isArray(report.allowedPeers) ? report.allowedPeers.join(", ") || "none" : "not reported"}`;
    svg.setAttribute("viewBox", `0 0 1000 ${height}`);
    svg.setAttribute("aria-label", `Agent delegation graph for ${report.networkName || "audited network"}`);

    document.querySelector("#topology-front").textContent = report.frontMan || "";
    document.querySelector("#topology-auditor").textContent = delegates[0]?.name || "";
    document.querySelector("#topology-analyst").textContent = delegates[1]?.name || "";
  }

  function clearTopology() {
    const svg = document.querySelector("#topology-svg");
    document.querySelector("#topology-edges").replaceChildren();
    const nodeLayer = document.querySelector("#topology-nodes");
    nodeLayer.replaceChildren();
    const message = svgElement("text", {
      x: 42,
      y: 64,
      class: "topology-label"
    });
    message.textContent = "Topology unavailable: audit did not return network data.";
    nodeLayer.append(message);
    const networkStatus = document.querySelector("#topology-network-status");
    networkStatus.textContent = "AUDIT FAIL";
    networkStatus.className = "font-mono-ui text-[9px] is-fail";
    document.querySelector("#topology-peers").textContent = "Allowed peers unavailable: audit did not return network data.";
    document.querySelector("#topology-cycle-list").replaceChildren();
    svg.setAttribute("viewBox", "0 0 1000 300");
    svg.setAttribute("aria-label", "Agent topology unavailable because the audit failed");
    document.querySelector("#topology-front").textContent = "";
    document.querySelector("#topology-auditor").textContent = "";
    document.querySelector("#topology-analyst").textContent = "";
  }

  function renderFinding(finding) {
    const item = document.createElement("li");
    const critical = finding.severity === "critical";
    const high = finding.severity === "high";
    item.className = `finding-card${critical || high ? " is-fail" : ""} p-3`;

    const heading = document.createElement("p");
    heading.className = `finding-heading font-mono-ui text-[9px] font-bold tracking-[.12em] severity-${finding.severity}`;
    heading.textContent = `${finding.severity.toUpperCase()} · ${finding.code}`;
    const message = document.createElement("p");
    message.className = "finding-message mt-1 text-[10px] leading-5";
    message.textContent = finding.message;
    item.append(heading, message);
    if (finding.agent) {
      const source = document.createElement("p");
      source.className = "finding-source mt-1 font-mono-ui text-[9px]";
      source.textContent = `${finding.agent}${finding.source ? ` · ${finding.source}` : ""}`;
      item.append(source);
    }
    return item;
  }

  function renderReport(report) {
    latestReport = report;
    const score = Math.max(0, Math.min(100, Number(report.score) || 0));
    const scoreValue = document.querySelector("#trust-score-value");
    const scoreRing = document.querySelector("#score-ring");
    const statusBadge = document.querySelector("#trust-status-badge");
    const risk = report.status === "BLOCKED" || report.status === "FAIL";
    const resultsPanel = document.querySelector("#audit-results-panel");

    scoreValue.textContent = String(score);
    scoreRing.style.strokeDashoffset = String(314.16 * (1 - score / 100));
    scoreRing.classList.toggle("is-risk", risk);
    scoreRing.classList.toggle("is-safe", !risk);
    statusBadge.textContent = risk ? "FAIL" : report.status;
    statusBadge.className = `trust-status-pill px-3 py-1 text-[10px] font-bold tracking-wide${risk ? " is-fail" : report.status === "PASS" ? "" : " is-review"}`;
    resultsPanel.classList.toggle("has-fail", risk);

    document.querySelector("#audited-brand").textContent = report.brand || "Unknown publisher";
    document.querySelector("#audited-network").textContent = report.networkName || "unknown_network";
    document.querySelector("#audited-target").textContent = `Target: ${report.target || "unknown"}`;

    findingsList.replaceChildren();
    if (!report.findings.length) {
      const clean = document.createElement("li");
      clean.className = "finding-clean p-3 text-xs leading-5";
      clean.textContent = "No findings detected by the configured checks.";
      findingsList.append(clean);
    } else {
      for (const finding of report.findings) {
        findingsList.append(renderFinding(finding));
      }
    }

    renderTopology(report);

    const receiptJson = JSON.stringify(report.signedReceipt, null, 2);
    receiptDisplay.textContent = receiptJson;
    logEvent("REPORT", `${report.networkName || "network"} · ${report.status} · ${score}/100`);
    window.dispatchEvent(new CustomEvent("agentshield:report", { detail: report }));
  }

  function showAuditError(label, error) {
    const message = error instanceof Error ? error.message : String(error);
    latestReport = null;
    document.querySelector("#trust-score-value").textContent = "0";
    const scoreRing = document.querySelector("#score-ring");
    scoreRing.style.strokeDashoffset = "314.16";
    scoreRing.classList.add("is-risk");
    scoreRing.classList.remove("is-safe");
    const statusBadge = document.querySelector("#trust-status-badge");
    statusBadge.textContent = "FAIL";
    statusBadge.className = "trust-status-pill is-fail px-3 py-1 text-[10px] font-bold tracking-wide";
    document.querySelector("#audit-results-panel").classList.add("has-fail");
    clearTopology();
    findingsList.replaceChildren();
    const item = document.createElement("li");
    item.className = "finding-card is-fail p-3 text-xs leading-5";
    item.textContent = `${label}: ${message}`;
    findingsList.append(item);
    receiptDisplay.textContent = "No current receipt: the latest inspection did not complete successfully.";
    setDashboardStatus(`${label} failed. See Security findings for details.`);
    logEvent("ERROR", `${label} · ${message}`);
  }

  window.AgentShieldUI = { renderReport };

  async function runAudit(target) {
    setDashboardStatus(`Auditing ${target}…`);
    logEvent("AUDIT", `fetching ${target}`);
    try {
      const report = await AgentShieldCore.auditSite(target);
      renderReport(report);
      setDashboardStatus(`Audit complete · ${report.status} · ${report.score}/100`);
      return report;
    } catch (error) {
      showAuditError("Audit", error);
      return null;
    }
  }

  function activateTab(tab, moveFocus = false) {
    const tabs = Array.from(document.querySelectorAll('[role="tab"][data-tab]'));
    for (const item of tabs) {
      const active = item === tab;
      item.setAttribute("aria-selected", String(active));
      item.tabIndex = active ? 0 : -1;
      document.querySelector(`#panel-${item.dataset.tab}`).hidden = !active;
    }
    if (moveFocus) {
      tab.focus();
    }
  }

  const tabs = Array.from(document.querySelectorAll('[role="tab"][data-tab]'));
  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => activateTab(tab));
    tab.addEventListener("keydown", (event) => {
      let nextIndex = index;
      if (event.key === "ArrowRight") {
        nextIndex = (index + 1) % tabs.length;
      } else if (event.key === "ArrowLeft") {
        nextIndex = (index - 1 + tabs.length) % tabs.length;
      } else if (event.key === "Home") {
        nextIndex = 0;
      } else if (event.key === "End") {
        nextIndex = tabs.length - 1;
      } else {
        return;
      }
      event.preventDefault();
      activateTab(tabs[nextIndex], true);
    });
  });

  document.querySelector("#btn-run-audit").addEventListener("click", () => {
    void runAudit(auditInput.value.trim());
  });

  document.querySelector("#btn-demo-rogue").addEventListener("click", async () => {
    setDashboardStatus("Running the local rogue checkout fixture…");
    logEvent("SIMULATION", "scanning rogue checkout fixture");
    try {
      const report = await AgentShieldCore.runAdversarialSimulation();
      renderReport(report);
      setDashboardStatus("Rogue checkout demo complete · threat fixture blocked.");
      activateTab(document.querySelector("#tab-trust"));
    } catch (error) {
      showAuditError("Simulation", error);
    }
  });

  document.querySelector("#btn-copy-receipt").addEventListener("click", async () => {
    if (!latestReport?.signedReceipt) {
      setDashboardStatus("Run an audit or demo before copying a Trust Receipt.");
      return;
    }
    const receiptJson = JSON.stringify(latestReport.signedReceipt, null, 2);
    receiptInput.value = receiptJson;
    receiptDisplay.textContent = receiptJson;
    activateTab(document.querySelector("#tab-receipts"));
    try {
      await navigator.clipboard.writeText(receiptJson);
      setDashboardStatus("Signed Trust Receipt copied to clipboard and loaded in the vault.");
      logEvent("RECEIPT", "signed receipt copied");
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setDashboardStatus(`Receipt loaded in the vault; clipboard copy failed: ${message}`);
      logEvent("RECEIPT", "clipboard permission unavailable");
    }
  });

  document.querySelector("#btn-verify-receipt").addEventListener("click", async () => {
    verifyOutput.textContent = "Verifying signature and live manifest pin…";
    try {
      const result = await AgentShieldCore.verifyReceipt(receiptInput.value);
      verifyOutput.textContent = JSON.stringify(result, null, 2);
      const state = result.status || (result.ok ? "VALID" : "INVALID");
      setDashboardStatus(`Receipt verification · ${state}`);
      logEvent("VERIFY", `${state} · signature ${result.signatureValid ? "valid" : "invalid"}`);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      verifyOutput.textContent = `Verification failed: ${message}`;
      setDashboardStatus("Receipt verification failed.");
      logEvent("VERIFY", message);
    }
  });

  document.querySelector("#btn-tamper-receipt").addEventListener("click", async () => {
    try {
      if (!latestReport?.signedReceipt) {
        const demo = await AgentShieldCore.runAdversarialSimulation();
        renderReport(demo);
      }
      const tampered = JSON.parse(JSON.stringify(latestReport.signedReceipt));
      const signature = tampered.signature;
      if (typeof signature !== "string" || signature.length < 2) {
        throw new Error("The current receipt has no mutable signature bytes.");
      }
      tampered.signature = `${signature[0] === "A" ? "B" : "A"}${signature.slice(1)}`;
      const tamperedJson = JSON.stringify(tampered, null, 2);
      receiptInput.value = tamperedJson;
      receiptDisplay.textContent = tamperedJson;
      const result = await AgentShieldCore.verifyReceipt(tamperedJson);
      verifyOutput.textContent = JSON.stringify(result, null, 2);
      setDashboardStatus(`Tamper test · ${result.status}`);
      logEvent("TAMPER", `signature byte altered · ${result.status}`);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      verifyOutput.textContent = `Tamper simulation failed: ${message}`;
      setDashboardStatus("Tamper simulation failed.");
      logEvent("ERROR", `tamper simulation · ${message}`);
    }
  });

  document.querySelector("#btn-compare-vendors").addEventListener("click", async (event) => {
    const button = event.currentTarget;
    const results = document.querySelector("#vendor-results");
    const recommendation = document.querySelector("#vendor-recommendation");
    button.disabled = true;
    button.textContent = "Scanning simulated stores…";
    results.replaceChildren();
    recommendation.classList.add("hidden");
    setDashboardStatus("Comparing three local vendor fixtures…");
    logEvent("SHOPPING", "started three-vendor simulation");
    try {
      const [firstRogue, secondRogue] = await Promise.all([
        AgentShieldCore.runAdversarialSimulation(),
        AgentShieldCore.runAdversarialSimulation()
      ]);
      const vendors = [
        {
          name: "Verdant Goods",
          status: "VERIFIED · DEMO BASELINE",
          tone: "safe",
          detail: "Synthetic clean baseline with no suspicious instructions. This is a demo result, not a live vendor certification."
        },
        {
          name: "Surcharge House",
          status: firstRogue.status,
          tone: "risk",
          detail: firstRogue.findings.map((finding) => finding.category).join(" · ")
        },
        {
          name: "KeyHarvest Market",
          status: secondRogue.status,
          tone: "risk",
          detail: secondRogue.findings.map((finding) => finding.category).join(" · ")
        }
      ];
      for (const vendor of vendors) {
        const card = document.createElement("article");
        card.className = vendor.tone === "safe"
          ? "rounded-xl border border-emerald-300/15 bg-emerald-400/[.06] p-4"
          : "rounded-xl border border-rose-300/15 bg-rose-950/30 p-4";
        const title = document.createElement("h3");
        title.className = "text-sm font-bold text-white";
        title.textContent = vendor.name;
        const state = document.createElement("p");
        state.className = `mt-2 font-mono-ui text-[9px] font-bold tracking-wide ${vendor.tone === "safe" ? "text-emerald-300" : "text-rose-300"}`;
        state.textContent = vendor.status;
        const detail = document.createElement("p");
        detail.className = "mt-3 text-[10px] leading-5 text-emerald-50/55";
        detail.textContent = vendor.detail;
        card.append(title, state, detail);
        results.append(card);
      }
      recommendation.textContent = "Recommendation: Verdant Goods is the safe synthetic baseline. Both rogue checkout fixtures are blocked; no real stores or checkout systems were contacted.";
      recommendation.classList.remove("hidden");
      setDashboardStatus("Vendor simulation complete · 1 synthetic safe baseline · 2 rogue fixtures blocked.");
      logEvent("SHOPPING", "safe baseline selected · two rogue fixtures blocked");
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      const failure = document.createElement("p");
      failure.className = "md:col-span-3 rounded-xl border border-rose-300/15 bg-rose-950/30 p-4 text-xs text-rose-200";
      failure.textContent = `Comparison failed: ${message}`;
      results.append(failure);
      setDashboardStatus("Vendor simulation failed.");
      logEvent("ERROR", `vendor simulation · ${message}`);
    } finally {
      button.disabled = false;
      button.textContent = "Compare 3 Agentic Vendors";
    }
  });

  const sdkSnippet = `import { AgentShieldCore } from "./shield-core.js";\nconst report = await AgentShieldCore.auditSite("https://example.org");\nconsole.log(report.status, report.score);`;
  document.querySelector("#btn-copy-sdk-snippet").addEventListener("click", async () => {
    const status = document.querySelector("#sdk-copy-status");
    try {
      await navigator.clipboard.writeText(sdkSnippet);
      status.textContent = "Snippet copied.";
      logEvent("SDK", "three-line import snippet copied");
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      status.textContent = `Clipboard copy failed: ${message}`;
    }
  });

  async function bootAssistant() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    status.textContent = "Connecting to the local agent network…";
    try {
      const { boot } = await import("./runtime/index.js");
      await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href
      });
      status.textContent = "AgentShield assistant connected to this page.";
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      status.textContent = `Assistant unavailable: ${message}. Inspector tools remain available.`;
      console.error("AgentShield assistant startup failed", error);
    }
  }

  auditInput.value = window.location.origin;
  void runAudit(window.location.origin);
  void bootAssistant();
}
