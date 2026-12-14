# AgentShield

AgentShield is a browser-native auditor for published agentic websites. It addresses
the MVP Profile 0.3 Section 5 requirement to treat peer-network instructions as
untrusted input by scanning agent instructions and descriptions for policy overrides,
private-data exfiltration, router or model hijacking, and coerced payments or hidden
fees. It also checks declared networks, front agents, and delegation cycles.

For Section 7's versioning-integrity and re-consent concerns, audits pin the manifest
and network JSON with SHA-256 hashes. A signed Trust Receipt uses an ephemeral ECDSA
P-256 key; verification checks its signature and re-fetches the manifest to detect a
changed pin. The embedded ephemeral key proves receipt integrity, not publisher
identity.

## Import the core

`shield-core.js` has no package dependencies and uses browser `fetch` and Web Crypto:

```js
import { AgentShieldCore } from "./shield-core.js";
const report = await AgentShieldCore.auditSite("https://example.org");
console.log(report.status, report.score);
```

## Run locally

From the repository root, start the AgentShield static server:

```powershell
node skills\agentify-website\scripts\serve_site.mjs agent-shield --port 8084
```

Open `http://localhost:8084/`. The build step generates the published network and
discovery files before serving. To check AgentShield's published network as a caller,
run this in another terminal from the repository root:

```powershell
node skills\agentify-website\scripts\check_partner.mjs http://localhost:8084/agent_shield
```

AgentShield's configured HTTPS partner is the
[RungLab Trust Peer](https://agentic.runglab.dev/runglab_trust_peer), which offers
independent MVP 0.3 manifest, MCP, and security-header checks. Local development
does not require a separate partner server.
