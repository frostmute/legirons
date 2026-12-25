use std::process::Command;

#[test]
fn isolate_fails_closed_when_bwrap_unavailable() {
    if legiron::wrappers::discover_real_binary("bwrap").is_some() {
        return;
    }
    let output = Command::new(env!("CARGO_BIN_EXE_legiron"))
        .args(["run", "--isolate", "sh", "-c", "echo SHOULD_NOT_RUN"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stdout.contains("SHOULD_NOT_RUN"),
        "child ran despite missing bwrap: {stdout}"
    );
    assert!(stderr.contains("bwrap"), "expected bwrap error: {stderr}");
}
