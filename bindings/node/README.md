# codechisel (Node.js)

Native Node.js bindings for `codechisel-core` (built with Rust, Tree-sitter, and napi-rs).

- `scanSecrets(source, language, filePath?)`
- `stripSlopComments(source, language)`
- `distillContext(source, language, focusSymbols?, neighborhoodDepth?)`
- `shrinkOutput(output, maxLines?)`
- `extractSymbols(source, language, filePath?)`
