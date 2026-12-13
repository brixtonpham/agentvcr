#![forbid(unsafe_code)]

use std::fs;
use std::process::Command;

use agentvcr::diff;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_agentvcr")
}

#[test]
fn html_diff_escapes_xss_in_labels_args_errors_and_paths() {
    let dir = std::env::temp_dir().join(format!("agentvcr-html-xss-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // Windows-safe filenames containing HTML-special characters (`&`, `'`)
    let base_path = dir.join("base.jsonl");
    let head_path = dir.join("head_&'evil'.jsonl");
    let html_path = dir.join("reports/diff.html");

    let base_jsonl = concat!(
        r#"{"seq":1,"ts_ms":0,"dir":"c2s","msg":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"q":"safe"}}},"redacted":false}"#,
        "\n",
        r#"{"seq":2,"ts_ms":10,"dir":"s2c","latency_ms":10,"msg":{"jsonrpc":"2.0","id":1,"result":{"ok":true}},"redacted":false}"#,
        "\n"
    );
    let head_jsonl = concat!(
        r#"{"seq":1,"ts_ms":0,"dir":"c2s","msg":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"q":"<script>alert('xss')</script><img src=x onerror=alert(1)>"}}},"redacted":false}"#,
        "\n",
        r#"{"seq":2,"ts_ms":20,"dir":"s2c","latency_ms":20,"msg":{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"<svg/onload=alert(2)>"}},"redacted":false}"#,
        "\n",
        r#"{"seq":3,"ts_ms":25,"dir":"c2s","msg":{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"<script>badtool</script>","arguments":{}}},"redacted":false}"#,
        "\n",
        r#"{"seq":4,"ts_ms":30,"dir":"s2c","latency_ms":5,"msg":{"jsonrpc":"2.0","id":2,"result":{"ok":true}},"redacted":false}"#,
        "\n"
    );

    fs::write(&base_path, base_jsonl).unwrap();
    fs::write(&head_path, head_jsonl).unwrap();

    // 1. --html writes file AND returns exit code 1 on regression
    let out = Command::new(bin())
        .args([
            "diff",
            base_path.to_str().unwrap(),
            head_path.to_str().unwrap(),
            "--html",
            html_path.to_str().unwrap(),
        ])
        .output()
        .expect("run agentvcr diff --html");

    assert_eq!(out.status.code(), Some(1));
    let html = fs::read_to_string(&html_path).expect("read generated html");

    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains(
        "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';"
    ));
    assert!(html.contains("REGRESSION DETECTED"));
    // Zero raw script/img/svg tags from untrusted cassette data
    assert!(!html.contains("<script>"));
    assert!(!html.contains("<img src=x"));
    assert!(!html.contains("<svg/onload"));
    // Escaped entities present
    assert!(html.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"));
    assert!(html.contains("&lt;svg/onload=alert(2)&gt;"));
    assert!(html.contains("&lt;script&gt;badtool&lt;/script&gt;"));
    assert!(html.contains("head_&amp;&#39;evil&#39;.jsonl"));

    // 2. --format html writes equivalent report to stdout with exit code 0
    let out_eq = Command::new(bin())
        .args([
            "diff",
            base_path.to_str().unwrap(),
            base_path.to_str().unwrap(),
            "--format",
            "html",
        ])
        .output()
        .expect("run agentvcr diff --format html");
    assert_eq!(out_eq.status.code(), Some(0));
    let stdout_html = String::from_utf8(out_eq.stdout).unwrap();
    assert!(stdout_html.contains("EQUIVALENT"));
    assert!(stdout_html.contains("No structural changes"));

    // 3. Direct format_html check with `<`/`>` in base/head path labels (cross-platform)
    let report = diff::run(&base_path, &head_path, None).unwrap();
    let direct_html = diff::format_html(&report, "base_<x>.jsonl", "head_<b>evil</b>.jsonl");
    assert!(!direct_html.contains("<b>evil</b>"));
    assert!(direct_html.contains("base_&lt;x&gt;.jsonl"));
    assert!(direct_html.contains("head_&lt;b&gt;evil&lt;/b&gt;.jsonl"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn escape_html_handles_all_special_chars_and_nul() {
    assert_eq!(
        diff::escape_html("<script>\"'&\0</script>"),
        "&lt;script&gt;&quot;&#39;&amp;\u{FFFD}&lt;/script&gt;"
    );
}
