# codechisel (Python)

Python native bindings for `codechisel-core` (built with Rust, Tree-sitter, and PyO3).

- `scan_secrets(source, language, file_path=None)`
- `strip_slop_comments(source, language)`
- `distill_context(source, language, focus_symbols=[], neighborhood_depth=0)`
- `shrink_output(output, max_lines=80)`
- `extract_symbols(source, language, file_path="<memory>")`
