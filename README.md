# codechisel

> **Single-Pass AST Firewall & Context Distiller for AI Coding Agents.**  
> Built in **Rust** with **Tree-sitter**, exportable to **CLI**, **MCP Server**, and **NPM (WASM / N-API)**.

---

## Why `codechisel`?

Modern AI coding agents suffer from three simultaneous bottlenecks at the **file-system boundary**:

1. **Token Bloat (Input):** Agents burn thousands of tokens reading full files and irrelevant method bodies (*method-level selection noise*, as documented in *CodePromptZip* & *SWEzze*).
2. **AI Slop Comments (Output):** Agents inject noisy, redundant inline comments that narrate obvious lines of code.
3. **Hardcoded Secrets (Output):** Agents accidentally write API keys, tokens, or private endpoints directly into source files before `git commit` hooks ever run.

Instead of running three separate tools that re-parse your codebase three times, **`codechisel` parses the file into a Tree-sitter AST once (Single-Pass)** and enforces all three rules in sub-millisecond time.

---

## Core Capabilities (Planned)

- **AST Context Distiller (`codechisel pack`)**  
  Strips irrelevant function bodies while preserving type signatures, imports, exports, and call graphs—cutting codebase context tokens by up to 60–75% without breaking syntax.
- **Anti-Slop Comment Hygiene (`codechisel clean`)**  
  Detects and strips low-signal, redundant AI-generated inline comments while preserving docstrings, JSDoc/Rustdoc, `TODO`/`FIXME`, and license headers.
- **AST-Aware Secret Guard (`codechisel guard`)**  
  Scans AST string literals and assignments for leaked API keys, high-entropy tokens, and hardcoded credentials—avoiding false positives in test mocks or comments.
- **Deterministic & Zero-LLM**  
  100% offline, deterministic, and sub-5ms per file. No external API calls, no LLM inference tax.

---

## Ecosystem Targets

- **Rust Crate:** `codechisel` (`crates.io`)
- **NPM Package:** `codechisel` (`npmjs.com` via `napi-rs` / `wasm-pack`)
- **MCP Server:** Drop-in pre-read & pre-write gatekeeper for AI coding agents

---

## Quick Start (Development)

```bash
# Clone & enter workspace
git clone https://github.com/codesbykhairannoor/codechisel.git
cd codechisel
```

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the technical blueprint and implementation roadmap.

---

## License

MIT
