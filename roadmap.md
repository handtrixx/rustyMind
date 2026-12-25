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

## Future: browser-based Linux sandbox

**Status:** Early evaluation; no implementation is approved yet.

Evaluate a browser-based virtual Linux sandbox for the web UI. Candidate
references:

- **Unkernel** — a real Linux kernel compiled to WebAssembly, with browser
  and Node/TypeScript support. https://github.com/pithings/unkernel
- **linux-wasm** — WebAssembly architecture support for the Linux kernel.
  https://github.com/joelseverin/linux-wasm

Before implementation, evaluate guest isolation, filesystem/network access,
resource limits, persistence, browser compatibility, and licensing.
