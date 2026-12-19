# Secure an MCP-Based Agent System: Secure Orders

Module 5 lab, AI Agentic Engineering & FDE course. **Author: Umashanker.**

An MCP server and client for Northwind support orders, secured end to end. A Claude agent routes user requests through the MCP tools. Every security control can be reproduced with one command.

| Requirement | Implementation |
|---|---|
| MCP server with ≥ 2 tools | [secure_orders/server.py](secure_orders/server.py): `query_orders` (database), `get_shipment_status` (internal HTTP API), `issue_refund` (sensitive) |
| MCP client routing user requests through tools | [secure_orders/client.py](secure_orders/client.py): Claude chooses the tools; the client executes them over MCP |
| Authentication between client and server | **Signed tokens:** RS256 JWT bearer over Streamable HTTP, with issuer, audience and expiry verified; role-based scopes |
| ≥ 2 input-sanitization / guardrail controls | (1) user-input prompt-injection screen; (2) **tool-poisoning defence** (pinned SHA-256 fingerprints plus suspicious-description scan); (3) tool-output redaction and injection quarantine; (4) strict schema validation |
| Threat model | [docs/threat-model.md](docs/threat-model.md): trust boundaries, data flow diagram, 7 risks with mitigations |
| Human-in-the-loop for sensitive calls | Approval gate in the client plus an HMAC approval code verified by the server (the LLM can't forge or bypass it) |
| Dependency list | [requirements.txt](requirements.txt) |
| No secrets committed | Keys are generated locally into `keys/` (git-ignored); the API key is in `.env` (git-ignored); dev placeholders only |

## Reproduce the controls

```bash
pip install -r requirements.txt
python scripts/make_keys.py        # creates a local RSA key pair (stands in for the identity provider)
cp .env.example .env               # add ANTHROPIC_API_KEY
python demo.py                     # starts the server, runs all 6 scenarios, writes logs/security_demo.md
python -m pytest -q tests          # guardrail unit tests
```

`demo.py` shows, in order:
1. **Authentication:** no token gives 401, a forged token gives 401, and a valid signed JWT connects.
2. **Normal request:** Claude uses both tools. Card and email data are redacted, and an injected customer note is quarantined and ignored.
3. **Prompt injection** in user input is blocked before it reaches Claude.
4. **Least privilege:** a `support_agent` token can't even see `issue_refund`.
5. **Approval gate:** a supervisor refund is approved by a human (executed), another is denied by a human (not executed), and a direct call with a forged approval code is rejected by the server.
6. **Tool poisoning:** the server is restarted with a tampered `query_orders` description. The client detects the fingerprint change and the malicious instructions, and withholds the tool from Claude.

Evidence from a real run (19 Dec 2026): [logs/security_demo.md](logs/security_demo.md) and [logs/audit.jsonl](logs/audit.jsonl).

## Architecture
See the diagram in [docs/threat-model.md](docs/threat-model.md).

- **Transport:** Streamable HTTP on `127.0.0.1:8765`, which needs real network auth (unlike stdio).
- **Internal shipping API:** a separate HTTP service on `:8766` that requires a service key.
- **Data:** the orders DB (`data/orders.db`) is fictional sample data and is created when the server starts.
