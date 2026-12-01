# Architecture & Implementation Blueprint

## 1. Design Principle: Single-Pass AST Pipeline

Tools like `Biome` and `Ruff` outperform legacy toolchains because they parse source code into an Abstract Syntax Tree (AST) **once**, then run multiple passes/visitors over that shared tree.

`codechisel` applies the exact same principle at the **AI Agent <-> Codebase boundary**:

```text
                  ┌───────────────────────────────────┐
                  │      Raw Source File (.ts/.rs/.py) │
                  └─────────────────┬─────────────────┘
                                    │
                                    ▼
                  ┌───────────────────────────────────┐
                  │   Tree-sitter Single-Pass Parser  │
                  └─────────────────┬─────────────────┘
                                    │
          ┌─────────────────────────┼─────────────────────────┐
          ▼                         ▼                         ▼
┌───────────────────┐     ┌───────────────────┐     ┌───────────────────┐
│  Context Distiller│     │   Slop Stripper   │     │   Secret Guard    │
│  (Signatures Only)│     │ (Prune Redundant) │     │ (String Literals) │
└───────────────────┘     └───────────────────┘     └───────────────────┘
          │                         │                         │
          ▼                         └────────────┬────────────┘
   AI Read Context                               ▼
   (60-75% fewer tokens)                Safe, Clean Write to Disk
```

---

## 2. Recommended Cargo Workspace Structure

Keep the core pure and modular so it compiles cleanly to **Native CLI**, **WASM**, and **Node.js N-API**:

```text
codechisel/
├── Cargo.toml                  # Workspace root
├── crates/
│   ├── codechisel-core/        # Pure Rust AST visitors (no filesystem I/O)
│   │   ├── src/
│   │   │   ├── lib.rs
│   │   │   ├── parser.rs       # Tree-sitter language registry (TS/JS, Rust, Python)
│   │   │   ├── distill.rs      # Function body folding & signature extraction
│   │   │   ├── deslop.rs       # Comment classification & redundancy heuristics
│   │   │   └── secret.rs       # Shannon entropy + provider prefix rules on AST strings
│   ├── codechisel-cli/         # CLI binary (`codechisel pack/clean/guard`)
│   └── codechisel-mcp/         # MCP stdio/HTTP interceptor server (Phase 3)
├── packages/
│   └── codechisel-npm/         # napi-rs / wasm-pack wrapper for `npx codechisel`
├── README.md
└── ARCHITECTURE.md
```

---

## 3. Feature Specifications

### A. Secret Guard (`secret.rs`)
Instead of naive regex over raw text (which triggers false positives on documentation/comments):
1. Visit only AST `string_literal`, `template_string`, and `assignment_expression` nodes.
2. Check known secret prefixes (`sk-`, `ghp_`, `AKIA`, `AIza`, `xoxb-`, `Bearer `).
3. Calculate **Shannon Entropy** ($H$) on candidate tokens; flag high-entropy strings ($H > 4.5$) assigned to sensitive identifier names (`apiKey`, `secret`, `token`, `password`).
4. Skip known test/mock fixtures (`*.test.*`, `*.spec.*`, `example`, `placeholder`).

### B. Anti-Slop Comment Stripper (`deslop.rs`)
1. Visit AST `comment` nodes.
2. **Always Keep:**
   - Docstrings (`///`, `//!`, `/** ... */`, Python `"""..."""`)
   - Actionable tags (`TODO:`, `FIXME:`, `SAFETY:`, `NOTE:`, `HACK:`)
   - Directives (`eslint-disable`, `@ts-expect-error`, `#[allow(...)]`, `SPDX-License-Identifier`)
3. **Flag / Strip:**
   - Inline comments whose lemmatized tokens overlap >60% with the immediately following AST statement (e.g., `// Increment counter` above `counter += 1;`).
   - Conversational AI filler (`// Here we...`, `// This function handles...` inside body).

### C. AST Context Distiller (`distill.rs`)
1. Visit AST top-level declarations (`function_declaration`, `class_declaration`, `struct_item`, `impl_item`, `interface_declaration`).
2. Keep full signatures, type annotations, exports, and docstrings.
3. Replace irrelevant function bodies with `/* ... (N lines) */` unless the symbol matches the target query or call-graph neighborhood.

---

## 4. Phased Roadmap (Avoid Over-Engineering)

- **v0.1 (MVP):** `codechisel-core` + `codechisel-cli` with `guard` (secrets) + `clean` (slop comments) for TypeScript/JavaScript & Rust.
- **v0.2:** Add `pack` (AST context distiller) with token count benchmark vs raw files.
- **v0.3:** Publish `codechisel` to **Crates.io** and **NPM** (`napi-rs` / WASM).
- **v0.4:** Add `codechisel-mcp` wrapper so agents can use it directly as an MCP tool/middleware.
