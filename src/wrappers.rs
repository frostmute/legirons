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
    let legiron_binary = canonical_current_exe()?;
    let wrapper_dir = run_dir.join("wrappers");
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(&wrapper_dir)?;
    let setup_result = fs::set_permissions(&wrapper_dir, fs::Permissions::from_mode(0o700))
        .and_then(|()| std::os::unix::fs::symlink(legiron_binary, wrapper_dir.join("git")));
    if let Err(error) = setup_result {
        let _ = fs::remove_file(wrapper_dir.join("git"));
        let _ = fs::remove_dir(&wrapper_dir);
        return Err(error);
    }
    Ok(wrapper_dir)
}

pub fn remove_wrapper_dir(wrapper_dir: &Path) -> std::io::Result<()> {
    let git = wrapper_dir.join("git");
    let git_result = match fs::symlink_metadata(&git) {
        Ok(_) => fs::remove_file(&git),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    };
    let directory_result = match fs::remove_dir(wrapper_dir) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    };
    git_result.and(directory_result)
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
    std::env::args_os()
        .next()
        .as_deref()
        .and_then(|argument| Path::new(argument).file_name())
        .is_some_and(|name| name == "git")
}
