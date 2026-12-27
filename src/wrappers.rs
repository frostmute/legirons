use std::fs;
use std::path::{Path, PathBuf};

use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

pub fn discover_real_binary(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let current_exe = canonical_current_exe().ok();
    discover_real_binary_in_path(name, &path, current_exe.as_deref())
}

pub fn discover_real_binary_in_path(
    name: &str,
    path: &std::ffi::OsStr,
    excluded: Option<&Path>,
) -> Option<PathBuf> {
    let excluded_metadata = excluded.and_then(|path| fs::metadata(path).ok());
    for directory in std::env::split_paths(path) {
        let candidate = directory.join(name);
        let Ok(metadata) = fs::metadata(&candidate) else {
            continue;
        };
        if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
            continue;
        }
        let Ok(canonical) = fs::canonicalize(candidate) else {
            continue;
        };
        if excluded.is_some_and(|path| path == canonical)
            || excluded_metadata
                .as_ref()
                .is_some_and(|excluded| same_file(&metadata, excluded))
        {
            continue;
        }
        return Some(canonical);
    }
    None
}

fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}

pub fn canonical_current_exe() -> std::io::Result<PathBuf> {
    fs::canonicalize(std::env::current_exe()?)
}

pub fn create_wrapper_dir(run_dir: &Path) -> std::io::Result<PathBuf> {
    create_wrapper_dir_for_tools(run_dir, &["git".to_owned()])
}

pub fn create_wrapper_dir_for_tools(run_dir: &Path, tools: &[String]) -> std::io::Result<PathBuf> {
    let legiron_binary = canonical_current_exe()?;
    let wrapper_dir = run_dir.join("wrappers");
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(&wrapper_dir)?;
    let mut created: Vec<&str> = Vec::with_capacity(tools.len());
    let setup_result = fs::set_permissions(&wrapper_dir, fs::Permissions::from_mode(0o700))
        .and_then(|()| {
            for tool in tools {
                let link = wrapper_dir.join(tool);
                std::os::unix::fs::symlink(&legiron_binary, &link)?;
                created.push(tool.as_str());
            }
            Ok(())
        });
    if let Err(error) = setup_result {
        for tool in created {
            let _ = fs::remove_file(wrapper_dir.join(tool));
        }
        let _ = fs::remove_dir(&wrapper_dir);
        return Err(error);
    }
    Ok(wrapper_dir)
}

pub fn remove_wrapper_dir(wrapper_dir: &Path) -> std::io::Result<()> {
    remove_wrapper_dir_for_tools(wrapper_dir, &["git".to_owned()])
}

pub fn remove_wrapper_dir_for_tools(wrapper_dir: &Path, tools: &[String]) -> std::io::Result<()> {
    let mut first_error = None;
    for tool in tools {
        let entry = wrapper_dir.join(tool);
        let result = match fs::symlink_metadata(&entry) {
            Ok(_) => fs::remove_file(&entry),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    let directory_result = match fs::remove_dir(wrapper_dir) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    };
    first_error.map_or(directory_result, Err)
}

pub fn wrapper_path(
    wrapper_dir: &Path,
    original_path: &std::ffi::OsStr,
) -> std::io::Result<std::ffi::OsString> {
    let mut paths = vec![wrapper_dir.to_path_buf()];
    paths.extend(std::env::split_paths(original_path));
    std::env::join_paths(paths)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))
}

pub fn detect_wrapper_mode() -> bool {
    detect_wrapper_tool().is_some()
}

pub fn detect_wrapper_tool() -> Option<String> {
    let name = std::env::args_os()
        .next()
        .as_deref()
        .and_then(|argument| Path::new(argument).file_name())
        .and_then(|name| name.to_str())?
        .to_owned();
    if crate::policy::BUILTIN_CLI_TOOLS.contains(&name.as_str()) {
        return Some(name);
    }
    if let Ok(wrapped) = std::env::var("LEGIRON_WRAPPED_TOOLS") {
        if wrapped.split(',').any(|tool| tool == name) {
            return Some(name);
        }
    }
    None
}
