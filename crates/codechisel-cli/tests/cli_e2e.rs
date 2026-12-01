use std::io::Write;
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_codechisel")
}

fn unique_temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_end_to_end_workflow() {
    let dir = unique_temp_dir("codechisel_cli_e2e");

    let leaky_file = dir.join("auth.ts");
    std::fs::write(
        &leaky_file,
        r#"
/// Authenticates incoming request.
export function authenticate(token: string) {
    // Here we check the token
    const key = "sk-proj-1234567890abcdef1234567890abcdef";
    // TODO: validate signature
    return token === key;
}
"#,
    )
    .unwrap();

    // 1. guard must exit non-zero on hardcoded secret
    let guard_out = Command::new(bin())
        .args(["guard", leaky_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(guard_out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&guard_out.stdout).contains("openai-project-key"));

    // 2. guard on nonexistent path must fail with exit code 2
    let missing_out = Command::new(bin())
        .args(["guard", dir.join("missing.ts").to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(missing_out.status.code(), Some(2));

    // 3. guard on .env file catches leaked API key
    let env_file = dir.join(".env");
    std::fs::write(
        &env_file,
        "OPENAI_API_KEY=sk-proj-1234567890abcdef1234567890abcdef\n",
    )
    .unwrap();
    let env_guard = Command::new(bin())
        .args(["guard", env_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(env_guard.status.code(), Some(1));

    // 4. check command catches both secret and slop in single pass
    let check_out = Command::new(bin())
        .args(["check", leaky_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(check_out.status.code(), Some(1));
    let check_stdout = String::from_utf8_lossy(&check_out.stdout);
    assert!(check_stdout.contains("[SECRET]"));
    assert!(check_stdout.contains("[SLOP]"));

    // 5. clean --write strips AI filler but keeps docstring & TODO
    let clean_out = Command::new(bin())
        .args(["clean", leaky_file.to_str().unwrap(), "--write"])
        .output()
        .unwrap();
    assert!(clean_out.status.success());
    let cleaned = std::fs::read_to_string(&leaky_file).unwrap();
    assert!(!cleaned.contains("Here we check the token"));
    assert!(cleaned.contains("Authenticates incoming request."));
    assert!(cleaned.contains("TODO: validate signature"));

    // 6. index + query
    let index_out = Command::new(bin())
        .args(["index", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(index_out.status.success());

    let query_out = Command::new(bin())
        .current_dir(&dir)
        .args(["query", "authenticate"])
        .output()
        .unwrap();
    assert!(query_out.status.success());
    assert!(String::from_utf8_lossy(&query_out.stdout).contains("authenticate"));

    // 7. memory save + recall
    let save_out = Command::new(bin())
        .current_dir(&dir)
        .args([
            "memory",
            "save",
            "security",
            "No hardcoded keys",
            "Always load API keys from env.",
        ])
        .output()
        .unwrap();
    assert!(save_out.status.success());

    let recall_out = Command::new(bin())
        .current_dir(&dir)
        .args(["memory", "recall", "hardcoded"])
        .output()
        .unwrap();
    assert!(recall_out.status.success());
    assert!(String::from_utf8_lossy(&recall_out.stdout).contains("No hardcoded keys"));

    // 8. run command compression
    let run_out = Command::new(bin())
        .args(["run", "--", "echo", "hello_from_chisel"])
        .output()
        .unwrap();
    assert!(run_out.status.success());
    assert!(String::from_utf8_lossy(&run_out.stdout).contains("hello_from_chisel"));

    // 9. mcp stdio JSON-RPC round-trip + path traversal rejection
    let mut child = Command::new(bin())
        .current_dir(&dir)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"chisel_read_symbol","arguments":{{"query":"authenticate","root":"."}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"chisel_check_secrets","arguments":{{"path":"/etc/passwd"}}}}}}"#
        )
        .unwrap();
    }
    let mcp_out = child.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let mcp_stdout = String::from_utf8_lossy(&mcp_out.stdout);
    assert!(mcp_stdout.contains("codechisel-mcp"));
    assert!(mcp_stdout.contains("export function authenticate"));
    assert!(mcp_stdout.contains("escapes workspace root"));

    let _ = std::fs::remove_dir_all(&dir);
}
