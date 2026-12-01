use serde::{Deserialize, Serialize};

/// Command-aware profile for terminal output compression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShrinkProfile {
    #[default]
    Auto,
    Cargo,
    GitDiff,
    Pytest,
    Generic,
}

/// Output of compressing noisy terminal/CLI output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShrinkResult {
    pub compacted: String,
    pub original_lines: usize,
    pub compacted_lines: usize,
    pub profile_used: ShrinkProfile,
}

/// Compress noisy terminal output using auto-detected or explicit [`ShrinkProfile`].
pub fn shrink_terminal_output(input: &str, max_lines: usize) -> ShrinkResult {
    shrink_with_profile(input, max_lines, ShrinkProfile::Auto)
}

/// Compress noisy terminal output with an explicit [`ShrinkProfile`].
pub fn shrink_with_profile(input: &str, max_lines: usize, profile: ShrinkProfile) -> ShrinkResult {
    let cleaned = strip_ansi(input);
    let raw_lines: Vec<&str> = cleaned.lines().collect();
    let original_lines = raw_lines.len();

    let resolved = match profile {
        ShrinkProfile::Auto => detect_profile(&raw_lines),
        other => other,
    };

    let prefiltered = apply_profile_filter(&raw_lines, resolved);
    let deduped = deduplicate_lines(&prefiltered);

    let final_lines = if max_lines > 0 && deduped.len() > max_lines {
        truncate_preserving_errors(&deduped, max_lines)
    } else {
        deduped
    };

    let compacted_lines = final_lines.len();
    ShrinkResult {
        compacted: final_lines.join("\n"),
        original_lines,
        compacted_lines,
        profile_used: resolved,
    }
}

fn detect_profile(lines: &[&str]) -> ShrinkProfile {
    for line in lines.iter().take(40) {
        let t = line.trim_start();
        if t.starts_with("diff --git ") || t.starts_with("@@ ") {
            return ShrinkProfile::GitDiff;
        }
        if t.starts_with("Compiling ")
            || t.starts_with("Checking ")
            || t.starts_with("Running unittests")
            || t.starts_with("Finished `")
        {
            return ShrinkProfile::Cargo;
        }
        if t.contains("test session starts") || t.starts_with("collected ") {
            return ShrinkProfile::Pytest;
        }
    }
    ShrinkProfile::Generic
}

fn apply_profile_filter(lines: &[&str], profile: ShrinkProfile) -> Vec<String> {
    match profile {
        ShrinkProfile::Cargo => filter_cargo(lines),
        ShrinkProfile::GitDiff => filter_git_diff(lines),
        ShrinkProfile::Pytest => filter_pytest(lines),
        ShrinkProfile::Auto | ShrinkProfile::Generic => {
            lines.iter().map(|l| l.trim_end().to_string()).collect()
        }
    }
}

fn filter_cargo(lines: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut compiled_count = 0usize;
    let mut passed_tests = 0usize;

    for &line in lines {
        let t = line.trim_start();
        if t.starts_with("Compiling ")
            || t.starts_with("Checking ")
            || t.starts_with("Downloading ")
            || t.starts_with("Downloaded ")
        {
            compiled_count += 1;
            continue;
        }
        if t.starts_with("test ") && t.ends_with(" ... ok") {
            passed_tests += 1;
            continue;
        }
        if compiled_count > 0 {
            out.push(format!(
                "[cargo] compiled/checked {compiled_count} crate(s)"
            ));
            compiled_count = 0;
        }
        if passed_tests > 0 {
            out.push(format!("[cargo] {passed_tests} passing test(s) collapsed"));
            passed_tests = 0;
        }
        out.push(line.trim_end().to_string());
    }
    if compiled_count > 0 {
        out.push(format!(
            "[cargo] compiled/checked {compiled_count} crate(s)"
        ));
    }
    if passed_tests > 0 {
        out.push(format!("[cargo] {passed_tests} passing test(s) collapsed"));
    }
    out
}

fn filter_git_diff(lines: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut unchanged_run = 0usize;
    for &line in lines {
        let is_meta = line.starts_with("diff --git")
            || line.starts_with("index ")
            || line.starts_with("--- ")
            || line.starts_with("+++ ")
            || line.starts_with("@@ ")
            || line.starts_with('+')
            || line.starts_with('-');
        if is_meta {
            if unchanged_run > 0 {
                out.push(format!("  ... ({unchanged_run} unchanged context lines)"));
                unchanged_run = 0;
            }
            out.push(line.trim_end().to_string());
        } else {
            unchanged_run += 1;
        }
    }
    if unchanged_run > 0 {
        out.push(format!("  ... ({unchanged_run} unchanged context lines)"));
    }
    out
}

fn filter_pytest(lines: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut passed_count = 0usize;
    for &line in lines {
        let t = line.trim();
        if t.ends_with(" PASSED") || t.contains(" PASSED [") {
            passed_count += 1;
            continue;
        }
        if passed_count > 0 {
            out.push(format!("[pytest] {passed_count} PASSED test(s) collapsed"));
            passed_count = 0;
        }
        out.push(line.trim_end().to_string());
    }
    if passed_count > 0 {
        out.push(format!("[pytest] {passed_count} PASSED test(s) collapsed"));
    }
    out
}

fn deduplicate_lines(lines: &[String]) -> Vec<String> {
    let mut deduped: Vec<String> = Vec::with_capacity(lines.len());
    let mut prev: Option<&str> = None;
    let mut repeat_count: usize = 0;

    for line in lines {
        let trimmed_end = line.trim_end();
        if prev == Some(trimmed_end) {
            repeat_count += 1;
            continue;
        }
        if repeat_count > 0 {
            deduped.push(format!(
                "... (previous line repeated {repeat_count} more times)"
            ));
            repeat_count = 0;
        }
        deduped.push(trimmed_end.to_string());
        prev = Some(trimmed_end);
    }
    if repeat_count > 0 {
        deduped.push(format!(
            "... (previous line repeated {repeat_count} more times)"
        ));
    }
    deduped
}

fn truncate_preserving_errors(lines: &[String], max_lines: usize) -> Vec<String> {
    if max_lines <= 4 {
        return lines.iter().take(max_lines).cloned().collect();
    }

    let head_count = (max_lines / 4).max(1);
    let tail_count = (max_lines / 2).max(1);
    let mid_budget = max_lines.saturating_sub(head_count + tail_count + 1);

    let mut result = Vec::with_capacity(max_lines);
    result.extend_from_slice(&lines[..head_count]);

    let mid_slice = &lines[head_count..lines.len() - tail_count];
    let mut mid_kept = Vec::new();
    for line in mid_slice {
        let lower = line.to_ascii_lowercase();
        if lower.contains("error")
            || lower.contains("failed")
            || lower.contains("panic")
            || lower.contains("warning")
        {
            mid_kept.push(line.clone());
            if mid_kept.len() >= mid_budget {
                break;
            }
        }
    }

    let omitted = mid_slice.len().saturating_sub(mid_kept.len());
    if omitted > 0 {
        result.push(format!("... ({omitted} lines omitted) ..."));
    }
    result.extend(mid_kept);
    result.extend_from_slice(&lines[lines.len() - tail_count..]);
    result
}

/// Remove ANSI CSI escape sequences from terminal text.
pub fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && matches!(chars.peek(), Some('[')) {
            chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collapses_cargo_compile_and_passing_tests() {
        let raw = "\
   Compiling serde v1.0.229
   Compiling syn v2.0.1
   Compiling codechisel v0.1.0
    Finished `test` profile
test alpha ... ok
test beta ... ok
test gamma ... FAILED
test result: FAILED. 2 passed; 1 failed";
        let res = shrink_terminal_output(raw, 100);
        assert_eq!(res.profile_used, ShrinkProfile::Cargo);
        assert!(res.compacted.contains("compiled/checked 3 crate(s)"));
        assert!(res.compacted.contains("2 passing test(s) collapsed"));
        assert!(res.compacted.contains("test gamma ... FAILED"));
    }

    #[test]
    fn preserves_error_lines_when_truncating() {
        let mut lines = Vec::new();
        for i in 0..50 {
            if i == 25 {
                lines.push("error[E0308]: mismatched types".to_string());
            } else {
                lines.push(format!("log line {i}"));
            }
        }
        let raw = lines.join("\n");
        let res = shrink_terminal_output(&raw, 12);
        assert!(res.compacted_lines <= 13);
        assert!(res.compacted.contains("error[E0308]: mismatched types"));
    }
}
