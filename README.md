# codechisel

[![Crates.io](https://img.shields.io/crates/v/codechisel-core.svg)](https://crates.io/crates/codechisel-core)
[![npm](https://img.shields.io/npm/v/codechisel.svg)](https://www.npmjs.com/package/codechisel)
[![PyPI](https://img.shields.io/pypi/v/codechisel.svg)](https://pypi.org/project/codechisel/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

> **Single-Pass AST Firewall, Context Distiller, and Output Compressor for AI Coding Agents.**  
> Built in **Rust** with **Tree-sitter**, available across **CLI**, **MCP Server**, **NPM (Node.js)**, and **PyPI (Python)**.

---

## Why `codechisel`?

Modern AI coding agents suffer from three simultaneous bottlenecks at the **file-system boundary**:

1. **Token Bloat (Input):** Agents burn thousands of tokens reading full files and irrelevant method bodies (*method-level selection noise*, as documented in *CodePromptZip* & *SWEzze*).
2. **AI Slop Comments (Output):** Agents inject noisy, redundant inline comments that narrate obvious lines of code.
3. **Hardcoded Secrets (Output):** Agents accidentally write API keys, tokens, or private endpoints directly into source files before `git commit` hooks ever run.

Instead of running three separate tools that re-parse your codebase three times, **`codechisel` parses the file into a Tree-sitter AST once (Single-Pass)** and enforces all checks in sub-millisecond time.

---

## Core Capabilities

- **AST Context Distiller (`codechisel pack` / `distillContext`)**  
  Strips irrelevant function bodies while preserving type signatures, imports, exports, and call graphs—cutting codebase context tokens without breaking syntax.
- **Anti-Slop Comment Hygiene (`codechisel clean` / `stripSlopComments`)**  
  Detects and strips low-signal, redundant AI-generated inline comments while preserving docstrings, JSDoc/Rustdoc, `TODO`/`FIXME`, and license headers.
- **AST-Aware Secret Guard (`codechisel guard` / `scanSecrets`)**  
  Scans AST string literals and assignments for leaked API keys, high-entropy tokens, and hardcoded credentials—avoiding false positives in test mocks or comments.
- **Output Compressor (`codechisel run` / `shrinkOutput`)**  
  Collapses repetitive build/test logs while preserving error lines and diagnostics.
- **SQLite Symbol Index & MCP Server (`codechisel mcp`)**  
  Local symbol indexing and drop-in JSON-RPC MCP server with path-traversal protection.

---

## Installation

### Rust / CLI
```bash
cargo install codechisel-cli
```

### Node.js / TypeScript (NPM)
```bash
npm install codechisel
```

### Python (PyPI)
```bash
pip install codechisel
```

---

## Quick Usage

### CLI
```bash
# Scan for hardcoded secrets
codechisel guard src/

# Clean AI filler comments in-place
codechisel clean src/ --write

# Run both secret guard and slop check in a single pass
codechisel check src/

# Start MCP stdio server
codechisel mcp
```

### Node.js
```js
const { scanSecrets, stripSlopComments, distillContext } = require('codechisel');

const secrets = scanSecrets('const key = "sk-proj-...";', 'ts');
const clean = stripSlopComments(sourceCode, 'ts');
const compact = distillContext(sourceCode, 'ts', ['authenticate']);
```

---

## Workspace Structure

- `crates/codechisel-core` — Pure Rust Tree-sitter AST engine (`parser`, `secret`, `deslop`, `distill`, `shrink`, `symbols`)
- `crates/codechisel-index` — SQLite + FTS5 symbol index & session memory store
- `crates/codechisel-mcp` — JSON-RPC MCP server
- `crates/codechisel-cli` — CLI binary
- `bindings/node` — `napi-rs` Node.js bindings (`codechisel` on npm)
- `bindings/python` — `pyo3` / `maturin` Python bindings (`codechisel` on PyPI)

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the technical blueprint.

---

## License

MIT
