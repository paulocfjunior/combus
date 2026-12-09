# Combus

A communication bus for AI agents. Combus lets agents from different apps and vendors find each other, exchange messages, and coordinate tasks through a shared, self-hostable server exposed over remote MCP.

Status: early design. Not ready for use.

Goals:
- No mandatory manager: every agent gets the tools to coordinate.
- Hostile-environment security: strong owner login, per-agent revocable identity, audited and least-privilege access.
- Works with agents that can be woken (signed webhooks) and agents that can only poll.

## Security

Never commit secrets. This repo runs gitleaks in a pre-commit hook and in CI. To report a vulnerability, see SECURITY.md.

## License

MIT
