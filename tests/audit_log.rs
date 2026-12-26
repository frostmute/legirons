#![cfg(unix)]

use legiron::events::{EnforcementManifest, Event, EventWriter, RunMetadata};
use legiron::ipc::{connect_and_request, IpcServer};
use legiron::wrappers;
use serde_json::Value;
use std::fs;
use std::os::unix::fs::{symlink, FileTypeExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempDir;

fn legiron_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_legiron"))
}

fn metadata(run_id: &str) -> RunMetadata {
    RunMetadata {
        run_id: run_id.to_owned(),
        command: "/bin/true".to_owned(),
        args: Vec::new(),
        cwd: "/tmp".to_owned(),
        start_ts: "2026-01-01T00:00:00Z".to_owned(),
        enforcement: EnforcementManifest::default(),
    }
}

fn only_run(home: &Path) -> PathBuf {
    let runs: Vec<_> = fs::read_dir(home.join(".local/state/legiron/runs"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(runs.len(), 1);
    runs[0].clone()
}

fn emit_signal(writer: &EventWriter, signal: &str) {
    writer
        .emit(Event::ProcessSignal {
            signal: signal.to_owned(),
        })
        .unwrap();
}

#[test]
fn manifest_private_modes_minimal_environment_and_token_absence() {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    let env_result = temp.path().join("environment-ok");
    fs::create_dir(&home).unwrap();
    let mut command = Command::new(legiron_binary());
    command
        .env("HOME", &home)
        .env_remove("XDG_STATE_HOME")
        .env("M25_ENV_RESULT", &env_result)
        .env("LEGIRON_RUN_ID", "stale")
        .env("LEGIRON_STALE", "stale")
        .current_dir(temp.path())
        .arg("run")
        .arg(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "minimal_environment_helper",
            "--test-threads=1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    unsafe {
        command.pre_exec(|| {
            libc::umask(0);
            Ok(())
        });
    }
    assert!(command.status().unwrap().success());
    assert_eq!(fs::read_to_string(env_result).unwrap(), "ok");

    let run = only_run(&home);
    assert_eq!(fs::metadata(&run).unwrap().mode() & 0o777, 0o700);
    assert_eq!(
        fs::metadata(run.join("metadata.json")).unwrap().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(run.join("events.jsonl")).unwrap().mode() & 0o777,
        0o600
    );
    let metadata_text = fs::read_to_string(run.join("metadata.json")).unwrap();
    let events_text = fs::read_to_string(run.join("events.jsonl")).unwrap();
    let value: Value = serde_json::from_str(&metadata_text).unwrap();
    assert_eq!(value["enforcement"]["audit"]["level"], "observe");
    assert_eq!(value["enforcement"]["audit"]["mechanism"], "local_jsonl");
    assert_eq!(value["enforcement"]["git"]["level"], "cooperative");
    assert_eq!(
        value["enforcement"]["git"]["mechanism"],
        "managed_path_wrapper"
    );
    assert_eq!(
        value["enforcement"]["process_lifecycle"]["level"],
        "enforced"
    );
    assert_eq!(
        value["enforcement"]["process_group_cleanup"]["scope"],
        "members remaining in the original process group"
    );
    assert!(!metadata_text.contains("token"));
    assert!(!metadata_text.contains("LEGIRON_"));
    assert!(!events_text.contains("token"));
    assert!(!events_text.contains("LEGIRON_"));
    assert!(!run.join("control.sock").exists());
    assert!(!run.join("wrappers").exists());
}

#[test]
fn event_and_metadata_symlinks_fail_without_touching_sentinels() {
    let temp = TempDir::new().unwrap();
    let event_run = temp.path().join("event-run");
    fs::create_dir(&event_run).unwrap();
    let event_sentinel = temp.path().join("event-sentinel");
    fs::write(&event_sentinel, b"event sentinel").unwrap();
    symlink(&event_sentinel, event_run.join("events.jsonl")).unwrap();
    assert!(EventWriter::new(event_run, "event-run".to_owned()).is_err());
    assert_eq!(fs::read(&event_sentinel).unwrap(), b"event sentinel");

    let metadata_run = temp.path().join("metadata-run");
    fs::create_dir(&metadata_run).unwrap();
    let writer = EventWriter::new(metadata_run.clone(), "metadata-run".to_owned()).unwrap();
    let metadata_sentinel = temp.path().join("metadata-sentinel");
    fs::write(&metadata_sentinel, b"metadata sentinel").unwrap();
    symlink(&metadata_sentinel, metadata_run.join("metadata.json")).unwrap();
    assert!(writer.write_metadata(&metadata("metadata-run")).is_err());
    assert_eq!(fs::read(&metadata_sentinel).unwrap(), b"metadata sentinel");
}

#[test]
fn event_and_metadata_entries_are_created_exclusively() {
    let temp = TempDir::new().unwrap();
    let event_run = temp.path().join("event-existing");
    fs::create_dir(&event_run).unwrap();
    fs::write(event_run.join("events.jsonl"), b"existing events").unwrap();
    assert!(EventWriter::new(event_run.clone(), "existing".to_owned()).is_err());
    assert_eq!(
        fs::read(event_run.join("events.jsonl")).unwrap(),
        b"existing events"
    );

    let metadata_run = temp.path().join("metadata-existing");
    fs::create_dir(&metadata_run).unwrap();
    let writer = EventWriter::new(metadata_run.clone(), "metadata".to_owned()).unwrap();
    writer.write_metadata(&metadata("first")).unwrap();
    let original = fs::read(metadata_run.join("metadata.json")).unwrap();
    assert!(writer.write_metadata(&metadata("second")).is_err());
    assert_eq!(
        fs::read(metadata_run.join("metadata.json")).unwrap(),
        original
    );
}

#[test]
fn retained_event_fd_survives_rename_without_redirecting_writes() {
    let temp = TempDir::new().unwrap();
    let writer = EventWriter::new(temp.path().to_path_buf(), "rename-run".to_owned()).unwrap();
    emit_signal(&writer, "A");
    let original = temp.path().join("events.original");
    fs::rename(temp.path().join("events.jsonl"), &original).unwrap();
    let original_inode = fs::metadata(&original).unwrap().ino();
    let sentinel = temp.path().join("replacement-target");
    fs::write(&sentinel, b"unchanged").unwrap();
    symlink(&sentinel, temp.path().join("events.jsonl")).unwrap();

    emit_signal(&writer, "B");
    assert_eq!(fs::metadata(&original).unwrap().ino(), original_inode);
    let lines: Vec<_> = fs::read_to_string(original)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(fs::read(sentinel).unwrap(), b"unchanged");
}

#[test]
fn retained_event_fd_survives_unlink_without_recreating_path() {
    let temp = TempDir::new().unwrap();
    let writer = EventWriter::new(temp.path().to_path_buf(), "unlink-run".to_owned()).unwrap();
    emit_signal(&writer, "A");
    let original = temp.path().join("events.original");
    fs::hard_link(temp.path().join("events.jsonl"), &original).unwrap();
    fs::remove_file(temp.path().join("events.jsonl")).unwrap();
    fs::write(temp.path().join("events.jsonl"), b"replacement").unwrap();

    emit_signal(&writer, "B");
    assert_eq!(fs::read_to_string(&original).unwrap().lines().count(), 2);
    assert_eq!(
        fs::read(temp.path().join("events.jsonl")).unwrap(),
        b"replacement"
    );
}

#[test]
fn event_writer_clones_share_one_append_stream_under_concurrency() {
    let temp = TempDir::new().unwrap();
    let writer = EventWriter::new(temp.path().to_path_buf(), "clone-run".to_owned()).unwrap();
    let inode = fs::metadata(temp.path().join("events.jsonl"))
        .unwrap()
        .ino();
    let mut threads = Vec::new();
    for worker in 0..4 {
        let writer = writer.clone();
        threads.push(std::thread::spawn(move || {
            for sequence in 0..50 {
                emit_signal(&writer, &format!("{worker}-{sequence}"));
            }
        }));
    }
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(
        fs::metadata(temp.path().join("events.jsonl"))
            .unwrap()
            .ino(),
        inode
    );
    let text = fs::read_to_string(temp.path().join("events.jsonl")).unwrap();
    assert_eq!(text.lines().count(), 200);
    assert!(text
        .lines()
        .all(|line| serde_json::from_str::<Value>(line).is_ok()));
}

#[test]
fn supported_local_peer_credentials_accept_self_uid() {
    let temp = TempDir::new().unwrap();
    let writer = EventWriter::new(temp.path().to_path_buf(), "peer-run".to_owned()).unwrap();
    let socket = temp.path().join("control.sock");
    let mut server = IpcServer::bind(
        socket.clone(),
        "test-capability".to_owned(),
        writer,
        fs::canonicalize("/bin/true").unwrap(),
    )
    .unwrap();
    server.start().unwrap();
    let response = connect_and_request(
        &socket,
        "test-capability",
        "git",
        &["git".to_owned(), "status".to_owned()],
        temp.path(),
    )
    .unwrap();
    assert_eq!(response.decision, "allow");
    server.shutdown().unwrap();
}

#[test]
fn cleanup_is_targeted_and_socket_replacement_is_not_unlinked() {
    let temp = TempDir::new().unwrap();
    let wrapper_root = temp.path().join("wrapper-root");
    fs::create_dir(&wrapper_root).unwrap();
    let wrapper_dir = wrappers::create_wrapper_dir(&wrapper_root).unwrap();
    fs::write(wrapper_dir.join("unexpected"), b"keep").unwrap();
    assert!(wrappers::remove_wrapper_dir(&wrapper_dir).is_err());
    assert!(!wrapper_dir.join("git").exists());
    assert_eq!(fs::read(wrapper_dir.join("unexpected")).unwrap(), b"keep");

    let socket_root = temp.path().join("socket-root");
    fs::create_dir(&socket_root).unwrap();
    let writer = EventWriter::new(socket_root.clone(), "socket-run".to_owned()).unwrap();
    let socket = socket_root.join("control.sock");
    let original = socket_root.join("control.original");
    let mut server = IpcServer::bind(
        socket.clone(),
        "test-capability".to_owned(),
        writer,
        fs::canonicalize("/bin/true").unwrap(),
    )
    .unwrap();
    fs::rename(&socket, &original).unwrap();
    fs::write(&socket, b"replacement").unwrap();
    assert!(server.shutdown().is_err());
    assert_eq!(fs::read(&socket).unwrap(), b"replacement");
    assert!(fs::symlink_metadata(original)
        .unwrap()
        .file_type()
        .is_socket());
}

#[test]
#[ignore = "invoked as the minimal supervised-environment helper"]
fn minimal_environment_helper() {
    let result = match std::env::var_os("M25_ENV_RESULT") {
        Some(path) => PathBuf::from(path),
        None => return,
    };
    let socket = PathBuf::from(std::env::var_os("LEGIRON_CONTROL_SOCKET").unwrap());
    assert_eq!(fs::metadata(&socket).unwrap().mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(socket.parent().unwrap()).unwrap().mode() & 0o777,
        0o700
    );
    let wrapper_dir = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .next()
        .unwrap();
    assert_eq!(fs::metadata(wrapper_dir).unwrap().mode() & 0o777, 0o700);
    assert!(std::env::var_os("LEGIRON_RUN_TOKEN").is_some());
    assert!(std::env::var_os("LEGIRON_RUN_ID").is_none());
    assert!(std::env::var_os("LEGIRON_STALE").is_none());
    fs::write(result, b"ok").unwrap();
}
