# codechisel

[![Crates.io](https://img.shields.io/crates/v/codechisel-core.svg)](https://crates.io/crates/codechisel-core)
[![npm](https://img.shields.io/npm/v/codechisel.svg)](https://www.npmjs.com/package/codechisel)
[![PyPI](https://img.shields.io/pypi/v/codechisel.svg)](https://pypi.org/project/codechisel/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

> **Single-Pass AST Firewall, Context Distiller, Symbol Index & Persistent Memory for AI Coding Agents.**  
> Built in **Rust** with **Tree-sitter**, available across **CLI**, **MCP Server**, **NPM (Node.js)**, and **PyPI (Python)**.

---

## Why `codechisel`?

Modern AI coding agents suffer from three simultaneous bottlenecks at the **file-system boundary**:

1. **Token Bloat (Input):** Agents burn thousands of tokens reading full files and irrelevant method bodies (*method-level selection noise*, as documented in *CodePromptZip* & *SWEzze*).
2. **AI Slop Comments (Output):** Agents inject noisy, redundant inline comments that narrate obvious lines of code.
3. **Hardcoded Secrets (Output):** Agents accidentally write API keys, tokens, or private endpoints directly into source files before `git commit` hooks ever run.

Instead of running three separate tools that re-parse your codebase three times, **`codechisel` parses each file into a Tree-sitter AST once (Single-Pass)** across **TypeScript, TSX, JavaScript, Rust, Python, and Go**.

---

## Core Capabilities

- **AST-Aware Secret Guard (`guard` / `scanSecrets` / `scan_secrets`)**  
  Scans AST string literals, template strings, raw strings, and assignments for leaked provider prefixes (`sk-proj-`, `ghp_`, PEM, JWT, DB URLs) and high-entropy tokens—ignoring comments and test fixtures.
- **Anti-Slop Comment Hygiene (`clean` / `stripSlopComments` / `strip_slop_comments`)**  
  Strips low-signal AI-generated narration, dividers, and commented-out code while preserving docstrings (`///`, `/** */`, `"""..."""`), `TODO`/`FIXME`, and linter directives.
- **AST Context Distiller (`pack` / `distillContext` / `distill_context`)**  
  Folds irrelevant function bodies while preserving signatures, imports, exports, and optional call-graph neighborhoods (`--focus`, `--depth`), reporting exact token savings.
- **Terminal Output Compressor (`shrink` / `run` / `shrinkOutput` / `shrink_output`)**  
  Collapses repetitive compiler/test noise while preserving error lines and diagnostics.
- **SQLite FTS5 Symbol Index & Session Memory (`index`, `query`, `memory`)**  
  Stores indexed symbols and persistent session observations in `.codechisel/index.db` (WAL mode) so agents don't re-read entire files across turns.
- **MCP Stdio Server (`codechisel mcp`)**  
  JSON-RPC 2.0 MCP server exposing `chisel_read_symbol`, `chisel_check_secrets`, and AST/shrink tools with workspace-root path-traversal protection.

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

## Usage Examples

### CLI
```bash
# Scan a directory for hardcoded secrets (exits 1 if found)
codechisel guard src/

# Strip AI filler comments in-place while keeping docstrings & TODOs
codechisel clean src/ --write

# Single-pass check for both secrets and slop comments
codechisel check src/

# Distill a file keeping only `authenticate` and 1-hop call-graph neighbors
codechisel pack src/auth.ts --focus authenticate --depth 1

# Run a noisy build command and compress stdout/stderr
codechisel run -- cargo test

# Index codebase symbols & query without reading full files
codechisel index .
codechisel query authenticate

# Save & recall persistent session memory
codechisel memory save security "No hardcoded keys" "Always load API keys from env."
codechisel memory recall hardcoded

# Start the MCP stdio server
codechisel mcp
```

### Node.js / TypeScript
```ts
import {
  scanSecrets,
  stripSlopComments,
  distillContext,
  extractSymbols,
  shrinkOutput,
} from 'codechisel';

const secrets = scanSecrets('const key = "sk-proj-1234567890abcdef";', 'ts');
const deslop = stripSlopComments('// Here we add a and b\nconst x = a + b;', 'ts');
const distilled = distillContext(sourceCode, 'ts', ['authenticate'], 1);
const symbols = extractSymbols(sourceCode, 'ts', 'src/auth.ts');
const compacted = shrinkOutput(noisyBuildLog, 80);
```

### Python
```python
from codechisel import (
    scan_secrets,
    strip_slop_comments,
    distill_context,
    extract_symbols,
    shrink_output,
)

secrets = scan_secrets('api_key = "sk-proj-1234567890abcdef"', "python")
deslop = strip_slop_comments("# Here we compute the sum\nx = a + b", "python")
distilled = distill_context(source_code, "python", focus_symbols=["authenticate"], neighborhood_depth=1)
```

---

## Workspace Structure

- `crates/codechisel-core` — Pure Rust Tree-sitter AST engine (`parser`, `secret`, `deslop`, `distill`, `shrink`, `symbols`, `pipeline`)
- `crates/codechisel-index` — SQLite + FTS5 symbol index & persistent session memory store
- `crates/codechisel-mcp` — JSON-RPC MCP stdio server
- `crates/codechisel-cli` — CLI binary (`codechisel`)
- `bindings/node` — `napi-rs` Node.js bindings (`codechisel` on npm)
- `bindings/python` — `pyo3` / `maturin` Python bindings (`codechisel` on PyPI)

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the technical blueprint.

---

## License

MIT — Copyright (c) 2026 Khairan Noor Fadhlillah
