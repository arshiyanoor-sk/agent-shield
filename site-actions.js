import { AgentShieldCore } from "./shield-core.js";

function renderReport(report) {
  if (typeof window !== "undefined") {
    window.AgentShieldUI?.renderReport(report);
  }
  return report;
}

export function registerActions(actions) {
  actions.register({
    name: "audit_agent_site",
    description: "Audit an agentic website's published manifest and network for conformance, unsafe agent instructions, delegation cycles and open peer policies.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["url"],
      properties: {
        url: {
          type: "string",
          description: "The site's base URL, its agent-manifest.json URL, or a base URL followed by a network name."
        }
      }
    },
    execute: async (args) => renderReport(await AgentShieldCore.auditSite(args.url))
  });

  actions.register({
    name: "run_adversarial_demo",
    description: "Run AgentShield's local rogue checkout fixture through the adversarial trust scanner.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {}
    },
    execute: async () => renderReport(await AgentShieldCore.runAdversarialSimulation())
  });

  actions.register({
    name: "verify_trust_receipt",
    description: "Verify a signed AgentShield trust receipt and check whether its pinned live manifest is unchanged.",
    effect: "write",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["receiptJson"],
      properties: {
        receiptJson: {
          type: "string",
          description: "The complete Trust Receipt JSON to verify."
        }
      }
    },
    execute: (args) => AgentShieldCore.verifyReceipt(args.receiptJson)
  });
}
