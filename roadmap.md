# rustyMind roadmap

## Future: coding-agent integration in the web UI

**Status:** Early evaluation; no implementation is approved yet.

**Focus:** OpenCode.

### Candidates

- **OpenCode** — primary candidate. Evaluate the self-hosted server, web UI,
  and API or embedding options. Source: https://github.com/anomalyco/opencode
  Its current source is MIT licensed; retain notices and check dependencies.
- **Pi Coding Agent** — evaluate as a minimal, extensible agent harness with
  SDK and RPC options. Source: https://github.com/earendil-works/pi
- **Vercel Labs fx** — evaluate as a small native coding agent with an
  embeddable JavaScript library (`libfx`). Source: https://github.com/vercel-labs/fx

### Evaluation criteria

- Integration and embedding effort
- Authentication, tenant isolation, and sandboxing
- Execution quotas, logging, and audit
- Model/provider support and credential handling
- License and dependency notices
- Security and operational fit

### Next step

Evaluate OpenCode first, then compare Pi and fx. Implementation requires
owner approval.
