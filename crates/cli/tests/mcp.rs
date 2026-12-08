//! MCP integration tests (phase 5): a simulated client drives the
//! real binary over stdin, exactly the way an assistant does. No
//! network: the only egress exercised is a connection-refused
//! probe on loopback, which is the host route's error path.
//!
//! Exit criteria covered here:
//! - a complete exchange (initialize, list, both tools on a file
//!   and a directory) passes;
//! - a scan outside the project is refused, including through a
//!   symlink;
//! - no secret value leaves, including in `full` mode;
//! - `crypto_export_cbom` returns a path and a summary, never an
//!   inline CBOM.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_scancipher-rs");
const PROTOCOL_VERSION: &str = "2025-11-25";
/// The proven secret literal of the labeled corpus (phase 3): it
/// triggers SECRET-KEY-LITERAL, and its bytes must appear in none
/// of the produced surfaces.
const SECRET_VALUE: &str = "Xk9mVk3qPz7bN2wRs8tYc1uJh4Gd6Ae";

/// A simulated MCP client around the real binary. Every line the
/// server writes (stdout and stderr) is kept, so the
/// non-disclosure test can search the whole transcript.
struct McpClient {
    _child: Child,
    stdin: Option<ChildStdin>,
    responses: mpsc::Receiver<Value>,
    transcript: Arc<Mutex<Vec<String>>>,
}

impl McpClient {
    /// Start the server with the given working directory (the
    /// project root of the path policy) and extra environment
    /// variables (the allow list under test).
    fn start(project: &Path, env: &[(&str, &str)]) -> Self {
        let mut command = Command::new(BIN);
        command
            .arg("mcp")
            .current_dir(project)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in env {
            command.env(key, value);
        }
        let mut child = command.spawn().expect("the binary starts");
        let stdin = Some(child.stdin.take().expect("stdin is piped"));
        let stdout = child.stdout.take().expect("stdout is piped");
        let stderr = child.stderr.take().expect("stderr is piped");

        let transcript = Arc::new(Mutex::new(Vec::new()));
        let (tx, rx) = mpsc::channel();

        let stdout_lines = Arc::clone(&transcript);
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                // The transcript is written BEFORE the message
                // reaches the channel: request() returns as soon as
                // the response is received, and the caller must be
                // able to trust that the transcript already holds
                // the line it just answered (the order was the
                // other way around once, and the CI runner lost
                // the race on the very test that searches it).
                stdout_lines.lock().unwrap().push(line.clone());
                if let Ok(message) = serde_json::from_str::<Value>(&line) {
                    let _ = tx.send(message);
                }
            }
        });
        let stderr_lines = Arc::clone(&transcript);
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                stderr_lines.lock().unwrap().push(line);
            }
        });

        McpClient {
            _child: child,
            stdin,
            responses: rx,
            transcript,
        }
    }

    /// Send a request and wait for the response with the same id.
    fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        let message = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        self.send(&message);
        let deadline = Duration::from_secs(60);
        loop {
            let response = self
                .responses
                .recv_timeout(deadline)
                .expect("the server answers within the deadline");
            if response.get("id") == Some(&json!(id)) {
                return response;
            }
            // A notification or an unrelated response: skip it.
        }
    }

    /// Send a notification; no response is expected.
    fn notify(&mut self, method: &str) {
        self.send(&json!({ "jsonrpc": "2.0", "method": method }));
    }

    fn send(&mut self, message: &Value) {
        let line = serde_json::to_string(message).expect("the message serializes");
        let stdin = self.stdin.as_mut().expect("stdin is still open");
        writeln!(stdin, "{line}").expect("the message is sent");
        stdin.flush().expect("stdin flushes");
    }

    /// The initialize handshake: request, then the initialized
    /// notification. Returns the initialize result.
    fn initialize(&mut self) -> Value {
        let response = self.request(
            1,
            "initialize",
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "simulated-test-client", "version": "0.0.1" }
            }),
        );
        self.notify("notifications/initialized");
        response
            .get("result")
            .cloned()
            .expect("initialize succeeds")
    }

    /// Call a tool and return the raw response object: `result` on
    /// success, `error` for a refusal (rmcp surfaces invalid
    /// parameters as a JSON-RPC error, a legitimate MCP form).
    fn call_tool(&mut self, id: u64, name: &str, arguments: Value) -> Value {
        self.request(
            id,
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )
    }

    /// The message of a refused tool call, or the isError text of a
    /// failed result; empty when the call succeeded.
    fn refusal(response: &Value) -> String {
        if let Some(error) = response.get("error") {
            return error["message"].as_str().unwrap_or_default().to_string();
        }
        if let Some(result) = response.get("result")
            && result.get("isError") == Some(&json!(true))
        {
            return result["content"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .to_string();
        }
        String::new()
    }

    /// Assert the call succeeded and return its structured content.
    fn success(response: &Value) -> Value {
        assert!(
            response.get("result").is_some(),
            "the tool call was refused: {}",
            McpClient::refusal(response)
        );
        let result = response.get("result").unwrap();
        assert_ne!(
            result.get("isError"),
            Some(&json!(true)),
            "the tool call failed: {}",
            McpClient::refusal(response)
        );
        McpClient::structured(result)
    }

    /// The structured content of a tool result.
    fn structured(result: &Value) -> Value {
        result
            .get("structuredContent")
            .cloned()
            .expect("the tool result carries structured content")
    }

    /// Every line the server wrote, stdout and stderr.
    fn transcript(&self) -> Vec<String> {
        self.transcript.lock().unwrap().clone()
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        // Closing stdin ends the server loop before the wait.
        self.stdin = None;
        let _ = self._child.wait();
    }
}

/// A scratch project the server accepts to scan.
fn project(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("scancipher-mcp-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Write the standard fixtures: one file with a secret and an md5
/// call, one subdirectory with a second weak file.
fn write_fixtures(dir: &Path) {
    std::fs::write(
        dir.join("weak.py"),
        format!("import hashlib\npassword = \"{SECRET_VALUE}\"\nh = hashlib.md5(b\"x\")\n"),
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("pkg")).unwrap();
    std::fs::write(
        dir.join("pkg").join("legacy.py"),
        "import hashlib\nh = hashlib.md5(b\"y\")\n",
    )
    .unwrap();
}

/// A file with `count` md5 calls on distinct lines.
fn write_many(dir: &Path, name: &str, count: usize) -> PathBuf {
    let body: String = (0..count)
        .map(|index| format!("h{index} = hashlib.md5(b\"{index}\")\n"))
        .collect();
    let file = dir.join(name);
    std::fs::write(&file, format!("import hashlib\n{body}")).unwrap();
    file
}

/// Every window of 6 characters of the secret: if any substring of
/// 6 or more characters leaked, one of these windows did (the
/// phase 3 non-disclosure convention).
fn secret_windows() -> Vec<String> {
    SECRET_VALUE
        .as_bytes()
        .windows(6)
        .map(|window| String::from_utf8_lossy(window).into_owned())
        .collect()
}

/// The complete exchange of the exit criteria: initialize, list,
/// then both tools on a file and a directory.
#[test]
fn complete_exchange_over_stdio() {
    let dir = project("exchange");
    write_fixtures(&dir);
    let mut client = McpClient::start(&dir, &[]);

    let init = client.initialize();
    assert_eq!(
        init["serverInfo"]["name"], "scancipher-rs",
        "the server identifies itself as scancipher-rs"
    );
    assert!(
        !init["serverInfo"]["version"]
            .as_str()
            .unwrap_or("")
            .is_empty(),
        "the server advertises a version"
    );

    let list = client.request(2, "tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().expect("tools listed");
    let mut names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    names.sort();
    assert_eq!(names, ["crypto_export_cbom", "crypto_scan"]);
    let descriptions: Vec<&str> = tools
        .iter()
        .map(|t| t["description"].as_str().unwrap_or(""))
        .collect();
    assert!(
        descriptions.iter().all(|d| !d.is_empty()),
        "every tool has a description"
    );
    assert_ne!(
        descriptions[0], descriptions[1],
        "descriptions are disjoint"
    );
    assert!(
        descriptions
            .iter()
            .any(|d| d.contains("local") && d.to_lowercase().contains("network")),
        "the code scan is documented as local and network-free"
    );

    // crypto_scan on a file (summary, the default).
    let file_scan = McpClient::success(&client.call_tool(
        3,
        "crypto_scan",
        json!({ "target": dir.join("weak.py").display().to_string() }),
    ));
    assert!(
        file_scan["total_findings"].as_u64().unwrap_or(0) >= 2,
        "the secret and the md5 call are counted: {file_scan}"
    );
    assert_eq!(file_scan["returned_findings"], file_scan["total_findings"]);
    assert_eq!(
        file_scan["scanner"]["reference_version"],
        scancipher_core::REFERENCE_VERSION
    );
    assert_eq!(file_scan["truncated"], false);
    assert!(file_scan["files_scanned"] == 1, "one file was scanned");

    // crypto_scan on a directory (full).
    let dir_scan = McpClient::success(&client.call_tool(
        4,
        "crypto_scan",
        json!({
            "target": dir.display().to_string(),
            "format": "full",
        }),
    ));
    assert!(
        dir_scan["files_scanned"].as_u64().unwrap_or(0) >= 2,
        "the directory scan covers the fixtures"
    );
    assert!(
        dir_scan["quantum"]["exposure"].is_string(),
        "the quantum block is present"
    );
    assert!(
        dir_scan["summary"]["critical"].as_u64().unwrap_or(0) >= 1,
        "the secret finding is critical"
    );
    // No code excerpt and no secret on the wire.
    let transcript = client.transcript().join("\n");
    assert!(
        !transcript.contains("md5(b"),
        "no code excerpt travels over MCP"
    );
    for window in secret_windows() {
        assert!(
            !transcript.contains(&window),
            "the secret substring {window} never leaves the machine"
        );
    }

    // crypto_export_cbom on the directory.
    let export = McpClient::success(&client.call_tool(
        5,
        "crypto_export_cbom",
        json!({ "target": dir.display().to_string() }),
    ));
    let cbom_path = PathBuf::from(export["cbom_path"].as_str().expect("the path is returned"));
    assert_eq!(
        cbom_path,
        dir.join("scancipher-cbom.json"),
        "the CBOM lands under the scanned root"
    );
    let cbom: Value =
        serde_json::from_str(&std::fs::read_to_string(&cbom_path).expect("the CBOM file exists"))
            .expect("the CBOM file is valid JSON");
    assert_eq!(cbom["bomFormat"], "CycloneDX");
    assert_eq!(cbom["specVersion"], "1.6");
    assert!(export["components"].as_u64().unwrap_or(0) >= 1);
    // The CBOM itself never comes back inline.
    let export_raw = serde_json::to_string(&export).unwrap();
    assert!(
        !export_raw.contains("cryptoProperties") && !export_raw.contains("bomFormat"),
        "crypto_export_cbom returns a path and a summary, not the CBOM"
    );
}

/// `summary` stops at 20 findings, `full` at 100, both with an
/// explicit truncated flag and the honest total.
#[test]
fn findings_are_capped_with_an_explicit_truncated_flag() {
    let dir = project("caps");
    write_many(&dir, "lots.py", 150);
    let mut client = McpClient::start(&dir, &[]);
    client.initialize();

    let summary = McpClient::success(&client.call_tool(
        2,
        "crypto_scan",
        json!({ "target": dir.display().to_string() }),
    ));
    assert_eq!(summary["total_findings"], 150);
    assert_eq!(summary["returned_findings"], 20);
    assert_eq!(summary["truncated"], true);

    let full = McpClient::success(&client.call_tool(
        3,
        "crypto_scan",
        json!({
            "target": dir.display().to_string(),
            "format": "full",
        }),
    ));
    assert_eq!(full["returned_findings"], 100);
    assert_eq!(full["total_findings"], 150);
    assert_eq!(full["truncated"], true);
}

/// A scan outside the project is refused, and a symlink inside the
/// project pointing outside is refused the same way: the check
/// happens after canonicalization (specification 9).
#[test]
fn targets_outside_the_project_are_refused() {
    let dir = project("refused");
    write_fixtures(&dir);
    let outside = project("refused-outside");
    std::fs::write(
        outside.join("weak.py"),
        "import hashlib\nh = hashlib.md5(b\"x\")\n",
    )
    .unwrap();
    let mut client = McpClient::start(&dir, &[]);
    client.initialize();

    let outside_call = client.call_tool(
        2,
        "crypto_scan",
        json!({ "target": outside.display().to_string() }),
    );
    assert!(
        outside_call.get("result").is_some(),
        "a policy refusal surfaces as a tool result the assistant displays, not a protocol error"
    );
    let refusal = McpClient::refusal(&outside_call);
    assert!(
        refusal.contains("outside the allowed roots"),
        "the outside scan is refused with the policy in the message: {refusal}"
    );

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.join("weak.py"), dir.join("innocent.py")).unwrap();
        let through_link = McpClient::refusal(&client.call_tool(
            3,
            "crypto_scan",
            json!({ "target": dir.join("innocent.py").display().to_string() }),
        ));
        assert!(
            through_link.contains("outside the allowed roots"),
            "a symlink escaping the project is refused: {through_link}"
        );
    }
}

/// An allow list that is set but contains no real root - an
/// unresolved variable, a lone separator - refuses to start, and
/// says so: reading it as "allow everything" would silently
/// disable all confinement (phase 5 review, blocker B1).
#[test]
fn empty_allow_lists_refuse_to_start() {
    for value in ["", ":", "::", "  ", " : "] {
        let dir = project("allow-refused");
        write_fixtures(&dir);
        let mut command = Command::new(BIN);
        command
            .arg("mcp")
            .current_dir(&dir)
            .env("SCANCIPHER_MCP_ALLOW", value)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = command
            .spawn()
            .expect("the binary starts")
            .wait_with_output()
            .expect("the server exits");
        assert_eq!(
            output.status.code(),
            Some(3),
            "an empty allow list (value {value:?}) must refuse to start"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("SCANCIPHER_MCP_ALLOW"),
            "the refusal names the variable (value {value:?}): {stderr}"
        );
    }
}

/// A real allow list with a trailing separator still works: the
/// empty entry is ignored with a warning and the listed root
/// becomes scannable - the fix must not break the feature (review
/// B1).
#[test]
fn allow_list_with_trailing_separator_extends_the_project() {
    let dir = project("allow-trailing");
    write_fixtures(&dir);
    let outside = project("allow-trailing-outside");
    std::fs::write(
        outside.join("weak.py"),
        "import hashlib\nh = hashlib.md5(b\"x\")\n",
    )
    .unwrap();
    let allow = format!("{}:", outside.display());
    let mut client = McpClient::start(&dir, &[("SCANCIPHER_MCP_ALLOW", allow.as_str())]);
    client.initialize();
    let scan = McpClient::success(&client.call_tool(
        2,
        "crypto_scan",
        json!({ "target": outside.display().to_string() }),
    ));
    assert!(
        scan["total_findings"].as_u64().unwrap_or(0) >= 1,
        "the allowed root scans despite the trailing separator"
    );
    let transcript = client.transcript().join("\n");
    assert!(
        transcript.contains("ignoring 1 empty or whitespace-only entry"),
        "the ignored empty entry is announced: {transcript}"
    );
}

/// A file target in a subdirectory is governed by the project
/// root's `.scancipher.toml`, exactly as the CLI's scan of the
/// project would be (phase 5 review, finding I1).
#[test]
fn file_scan_follows_the_project_configuration() {
    let dir = project("governed");
    write_fixtures(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("src").join("weak.py"),
        "import hashlib\nh = hashlib.md5(b\"x\")\n",
    )
    .unwrap();
    std::fs::write(
        dir.join(".scancipher.toml"),
        "[[suppress]]\nrule = \"MD5-CALL\"\nuntil = \"2030-01-01\"\nreason = \"legacy module\"\n",
    )
    .unwrap();
    let mut client = McpClient::start(&dir, &[]);
    client.initialize();
    let scan = McpClient::success(&client.call_tool(
        2,
        "crypto_scan",
        json!({ "target": dir.join("src").join("weak.py").display().to_string() }),
    ));
    assert_eq!(
        scan["summary"]["suppressed"], 1,
        "the project-level suppression applies to the subdirectory file"
    );
    assert_eq!(scan["total_findings"], 0, "the finding was suppressed");
}

/// No secret value leaves in full mode: the whole transcript
/// (stdout and stderr, every line) is searched, secret bytes and
/// every window of 6 characters or more.
#[test]
fn no_secret_value_leaves_even_in_full_mode() {
    let dir = project("secret");
    write_fixtures(&dir);
    let mut client = McpClient::start(&dir, &[]);
    client.initialize();

    let full = McpClient::success(&client.call_tool(
        2,
        "crypto_scan",
        json!({
            "target": dir.display().to_string(),
            "format": "full",
        }),
    ));
    let secrets = full["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["evidence"]["kind"] == "secret")
        .count();
    assert!(
        secrets >= 1,
        "the secret finding keeps its redacted evidence"
    );

    let transcript = client.transcript().join("\n");
    assert!(!transcript.contains(SECRET_VALUE));
    for window in secret_windows() {
        assert!(
            !transcript.contains(&window),
            "the secret substring {window} leaked over MCP"
        );
    }
    // The redacted form is what travels: type and length, no excerpt.
    assert!(
        transcript.contains("symmetric-key"),
        "the redacted secret evidence is present"
    );
}

/// A missing path with a separator is a refused path, never a host
/// name; a host with a closed port on loopback is the host route's
/// honest error. The test stays offline: loopback only.
#[test]
fn missing_paths_are_paths_and_hosts_report_unreachable() {
    let dir = project("targets");
    let mut client = McpClient::start(&dir, &[]);
    client.initialize();

    let inside = dir.join("not/here.py");
    let missing =
        McpClient::refusal(&client.call_tool(2, "crypto_scan", json!({ "target": inside })));
    assert!(
        missing.contains("does not exist"),
        "a missing path with a separator is refused as a path: {missing}"
    );

    // Outside the roots the policy speaks, not the disk.
    for (id, target) in [(4, "/definitely/not/here.py"), (5, "../../../etc/passwd")] {
        let refused =
            McpClient::refusal(&client.call_tool(id, "crypto_scan", json!({ "target": target })));
        assert!(
            refused.contains("outside the allowed roots"),
            "a path outside the roots gets the policy refusal: {refused}"
        );
    }

    let host =
        McpClient::refusal(&client.call_tool(3, "crypto_scan", json!({ "target": "127.0.0.1:9" })));
    assert!(
        host.contains("unreachable"),
        "the host route reports its failure honestly: {host}"
    );
}

/// crypto_export_cbom on a single file scans that file and writes
/// the CBOM next to it.
#[test]
fn export_cbom_accepts_a_single_file() {
    let dir = project("export-file");
    write_fixtures(&dir);
    let mut client = McpClient::start(&dir, &[]);
    client.initialize();

    let export = McpClient::success(&client.call_tool(
        2,
        "crypto_export_cbom",
        json!({ "target": dir.join("weak.py").display().to_string() }),
    ));
    let cbom_path = PathBuf::from(export["cbom_path"].as_str().unwrap());
    assert_eq!(
        cbom_path,
        dir.join("scancipher-cbom.json"),
        "a single file exports next to itself"
    );
    assert!(cbom_path.is_file(), "the CBOM file is written");
    assert!(export["total_findings"].as_u64().unwrap_or(0) >= 2);
}

/// A symlink at the CBOM destination is refused, and the file it
/// points at is untouched: the write must not follow symlinks, or
/// a repository holding `scancipher-cbom.json -> ~/.bashrc` gets
/// the victim overwritten by one tool call.
#[cfg(unix)]
#[test]
fn export_cbom_refuses_a_symlink_destination() {
    let dir = project("export-symlink");
    write_fixtures(&dir);
    let victim_dir = project("export-symlink-victim");
    let victim = victim_dir.join("bashrc");
    std::fs::write(&victim, "original bytes\n").unwrap();
    std::os::unix::fs::symlink(&victim, dir.join("scancipher-cbom.json")).unwrap();
    let mut client = McpClient::start(&dir, &[]);
    client.initialize();

    let refusal = McpClient::refusal(&client.call_tool(
        2,
        "crypto_export_cbom",
        json!({ "target": dir.display().to_string() }),
    ));
    assert!(
        refusal.contains("symlink"),
        "the refusal names the symlink at the destination: {refusal}"
    );
    assert_eq!(
        std::fs::read_to_string(&victim).unwrap(),
        "original bytes\n",
        "the file the symlink points at is unchanged"
    );
    let meta = std::fs::symlink_metadata(dir.join("scancipher-cbom.json")).unwrap();
    assert!(
        meta.file_type().is_symlink(),
        "the symlink entry itself is left in place, not replaced"
    );
}

/// The refusal is for symlinks only: a regular existing CBOM file
/// is replaced by the export.
#[cfg(unix)]
#[test]
fn export_cbom_replaces_a_regular_existing_file() {
    let dir = project("export-replace");
    write_fixtures(&dir);
    std::fs::write(dir.join("scancipher-cbom.json"), "stale\n").unwrap();
    let mut client = McpClient::start(&dir, &[]);
    client.initialize();

    let export = McpClient::success(&client.call_tool(
        2,
        "crypto_export_cbom",
        json!({ "target": dir.display().to_string() }),
    ));
    assert_eq!(
        export["cbom_path"],
        dir.join("scancipher-cbom.json").display().to_string(),
        "the export still reports the destination path"
    );
    let cbom: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("scancipher-cbom.json")).unwrap())
            .unwrap();
    assert_eq!(
        cbom["bomFormat"], "CycloneDX",
        "the stale file was replaced with a valid CBOM"
    );
}

/// Allowing only a single file does not allow writing next to it:
/// with `SCANCIPHER_MCP_ALLOW` naming only `/p/weak.py`, the scan
/// of that file passes but its export is refused - the CBOM
/// destination directory satisfies the same containment check
/// as the target.
#[test]
fn export_cbom_refuses_a_destination_outside_the_allowed_roots() {
    let dir = project("export-confine");
    write_fixtures(&dir);
    let outside = project("export-confine-outside");
    let file = outside.join("weak.py");
    std::fs::write(&file, "import hashlib\nh = hashlib.md5(b\"x\")\n").unwrap();
    let allow = file.display().to_string();
    let mut client = McpClient::start(&dir, &[("SCANCIPHER_MCP_ALLOW", allow.as_str())]);
    client.initialize();

    // The file itself stays scannable: the refusal is about
    // writing next to it, not about scanning it.
    let scan = McpClient::success(&client.call_tool(
        2,
        "crypto_scan",
        json!({ "target": file.display().to_string() }),
    ));
    assert!(scan["total_findings"].as_u64().unwrap_or(0) >= 1);

    let refusal = McpClient::refusal(&client.call_tool(
        3,
        "crypto_export_cbom",
        json!({ "target": file.display().to_string() }),
    ));
    assert!(
        refusal.contains("outside the allowed roots"),
        "the export of a file whose directory is not allowed is refused: {refusal}"
    );
    assert!(
        !outside.join("scancipher-cbom.json").exists(),
        "no CBOM was written next to the allowed file"
    );
}

/// A bare target that is not on disk is a host only in an
/// explicit form: a typo like `config.py` is refused without a
/// DNS lookup, and a broken symlink is refused as a path, never
/// read as a host name. The server runs in the project, so bare
/// names resolve against it.
#[test]
fn bare_targets_are_hosts_only_in_explicit_forms() {
    let dir = project("explicit-hosts");
    write_fixtures(&dir);
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.join("nope.py"), dir.join("dangling.py")).unwrap();
    let mut client = McpClient::start(&dir, &[]);
    client.initialize();

    let typo =
        McpClient::refusal(&client.call_tool(2, "crypto_scan", json!({ "target": "config.py" })));
    assert!(
        typo.contains("no such file") && typo.contains("not an explicit host"),
        "a typo like config.py is refused naming both readings, without a DNS lookup: {typo}"
    );

    #[cfg(unix)]
    {
        let broken = McpClient::refusal(&client.call_tool(
            3,
            "crypto_scan",
            json!({ "target": "dangling.py" }),
        ));
        assert!(
            broken.contains("does not exist"),
            "a broken symlink is refused as a path: {broken}"
        );
    }
}
