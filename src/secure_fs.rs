use std::fs::{self, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Verifies that the state directory exists with secure 0700 permissions
pub fn ensure_state_dir(dir: &Path) -> Result<(), String> {
    if let Err(e) = fs::symlink_metadata(dir) {
        if e.kind() == std::io::ErrorKind::NotFound {
            fs::create_dir_all(dir)
                .map_err(|err| format!("Failed to create state dir: {}", err))?;
        } else {
            return Err(format!("Failed to read metadata for state dir: {}", e));
        }
    }

    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("Failed to read metadata for state dir: {}", e))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Security violation: State directory is a symlink: {:?}",
            dir
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(format!(
            "Security violation: State directory is not a directory: {:?}",
            dir
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: getuid() is a standard POSIX libc call with no preconditions.
        let uid = unsafe { libc::getuid() };
        if meta.uid() != uid {
            return Err(format!(
                "Security violation: State directory is not owned by the current user: {:?}",
                dir
            ));
        }

        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o700 {
            fs::set_permissions(dir, Permissions::from_mode(0o700))
                .map_err(|e| format!("Failed to set 0700 permissions on state dir: {}", e))?;
        }
    }

    Ok(())
}

/// Verifies that a target file is safe:
/// - Not a symlink (including dangling symlinks)
/// - Regular file
/// - Owned by current user
pub fn verify_secure_file(path: &Path) -> Result<(), String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("Failed to read metadata: {}", e)),
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Security violation: Target is a symlink: {:?}",
            path
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "Security violation: Target is not a regular file: {:?}",
            path
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: getuid() is a standard POSIX libc call with no preconditions.
        let uid = unsafe { libc::getuid() };
        if meta.uid() != uid {
            return Err(format!(
                "Security violation: {:?} is not owned by the current user",
                path
            ));
        }
    }

    Ok(())
}

/// Atomically writes data to a secure file with mode 0600:
/// 1. Verifies target is not a symlink.
/// 2. Creates a temporary staging file `.tmp_state_*` in the same directory with mode 0600 and O_NOFOLLOW.
/// 3. Writes all bytes.
/// 4. Dispatches sync_all() to guarantee persistence to disk.
/// 5. Performs atomic rename to destination.
pub fn atomic_write_secure(path: &Path, data: &[u8]) -> Result<(), String> {
    verify_secure_file(path)?;

    let parent = path
        .parent()
        .ok_or_else(|| "Target path has no parent directory".to_string())?;
    ensure_state_dir(parent)?;

    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    // SAFETY: getpid() is a standard POSIX libc call with no preconditions.
    let pid = unsafe { libc::getpid() };
    let tmp_name = format!(".tmp_state_{}_{}", pid, now_nanos);
    let tmp_path = parent.join(tmp_name);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp_path)
        .map_err(|e| format!("Failed to create temporary state file: {}", e))?;

    let write_res = (|| -> Result<(), String> {
        file.set_permissions(Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to set 0600 on temporary file: {}", e))?;
        file.write_all(data)
            .map_err(|e| format!("Failed to write data to temporary file: {}", e))?;
        file.sync_all()
            .map_err(|e| format!("Failed to sync file to disk: {}", e))?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = verify_secure_file(path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "Failed to atomically rename temporary file to destination: {}",
            e
        )
    })?;

    Ok(())
}

/// Reads a secure file ensuring bounded memory consumption, no symlinks, regular file type, and correct ownership
pub fn read_secure_file_bounded(path: &Path, max_bytes: usize) -> Result<String, String> {
    verify_secure_file(path)?;

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("Failed to open file safely with O_NOFOLLOW: {}", e))?;

    let fd_meta = file
        .metadata()
        .map_err(|e| format!("Failed to read descriptor metadata: {}", e))?;
    if !fd_meta.is_file() {
        return Err(format!(
            "Security violation: Descriptor is not a regular file: {:?}",
            path
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: getuid() is standard POSIX syscall.
        let uid = unsafe { libc::getuid() };
        if fd_meta.uid() != uid {
            return Err(format!(
                "Security violation: Descriptor for {:?} is not owned by the current user",
                path
            ));
        }
    }

    let mut buf = String::with_capacity(fd_meta.len().min(max_bytes as u64) as usize);
    let mut handle = (&mut file).take((max_bytes.saturating_add(1)) as u64);
    handle
        .read_to_string(&mut buf)
        .map_err(|e| format!("Failed to read file contents: {}", e))?;

    if buf.len() > max_bytes {
        return Err(format!(
            "Security violation: File {:?} exceeds maximum allowed limit of {} bytes",
            path, max_bytes
        ));
    }

    Ok(buf)
}

/// Reads a secure file with default 1 MiB ceiling
pub fn read_secure_file(path: &Path) -> Result<String, String> {
    read_secure_file_bounded(path, 1024 * 1024)
}

/// XDG state base directory: $XDG_STATE_HOME when set and absolute, else $HOME/.local/state.
pub fn state_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME") {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return p;
        }
    }
    home_dir().join(".local/state")
}

/// Home directory of the current user: $HOME when set and absolute, otherwise the
/// passwd entry for the real uid (pkexec and systemd units may run without HOME).
pub fn home_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME") {
        let p = PathBuf::from(home);
        if p.is_absolute() {
            return p;
        }
    }
    // SAFETY: getpwuid_r writes into the caller-provided buffers only; the returned
    // pw_dir points into `buf`, which outlives its use below.
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let mut buf = vec![0 as libc::c_char; 4096];
        let rc = libc::getpwuid_r(
            libc::getuid(),
            &mut pwd,
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        );
        if rc == 0 && !result.is_null() && !pwd.pw_dir.is_null() {
            let dir = std::ffi::CStr::from_ptr(pwd.pw_dir);
            use std::os::unix::ffi::OsStrExt;
            return PathBuf::from(std::ffi::OsStr::from_bytes(dir.to_bytes()));
        }
    }
    PathBuf::from("/nonexistent")
}

/// XDG runtime directory for OmaBlock IPC/bridge files:
/// absolute `$XDG_RUNTIME_DIR/omablock`, falling back to `$XDG_STATE_HOME/omarchy/omablock/runtime`
/// or `$HOME/.local/state/omarchy/omablock/runtime`.
pub fn runtime_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(xdg);
        if p.is_absolute() && !p.as_os_str().is_empty() {
            return p.join("omablock");
        }
    }
    state_dir().join("omarchy/omablock/runtime")
}

/// Ensures `dir` exists as a non-symlink directory owned by `geteuid()` with mode `0700`.
pub fn ensure_runtime_dir(dir: &Path) -> Result<(), String> {
    if let Err(e) = fs::symlink_metadata(dir) {
        if e.kind() == std::io::ErrorKind::NotFound {
            fs::create_dir_all(dir)
                .map_err(|err| format!("Failed to create runtime dir: {}", err))?;
        } else {
            return Err(format!("Failed to read metadata for runtime dir: {}", e));
        }
    }

    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("Failed to read metadata for runtime dir: {}", e))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Security violation: Runtime directory is a symlink: {:?}",
            dir
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(format!(
            "Security violation: Runtime directory is not a directory: {:?}",
            dir
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid() is a standard POSIX call with no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(format!(
                "Security violation: Runtime directory is not owned by effective uid: {:?}",
                dir
            ));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o700 {
            fs::set_permissions(dir, Permissions::from_mode(0o700))
                .map_err(|e| format!("Failed to set 0700 permissions on runtime dir: {}", e))?;
        }
    }

    Ok(())
}

/// Verifies a runtime file target is not a symlink, is a regular file (if present), and is owned by `geteuid()`.
pub fn verify_runtime_file(path: &Path) -> Result<(), String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("Failed to read metadata: {}", e)),
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Security violation: Target is a symlink: {:?}",
            path
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "Security violation: Target is not a regular file: {:?}",
            path
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid() is a standard POSIX call with no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(format!(
                "Security violation: {:?} is not owned by effective uid",
                path
            ));
        }
    }
    Ok(())
}

/// Atomically writes a runtime file with mode `0600` and `O_NOFOLLOW`, enforcing `0700` on its parent dir.
pub fn atomic_write_runtime_file(path: &Path, data: &[u8]) -> Result<(), String> {
    verify_runtime_file(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| "Target path has no parent directory".to_string())?;
    ensure_runtime_dir(parent)?;

    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    // SAFETY: getpid() is a standard POSIX call with no preconditions.
    let pid = unsafe { libc::getpid() };
    let tmp_path = parent.join(format!(".tmp_rt_{}_{}", pid, now_nanos));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp_path)
        .map_err(|e| format!("Failed to create temporary runtime file: {}", e))?;

    let write_res = (|| -> Result<(), String> {
        file.set_permissions(Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to set 0600 on runtime file: {}", e))?;
        file.write_all(data)
            .map_err(|e| format!("Failed to write runtime file: {}", e))?;
        file.sync_all()
            .map_err(|e| format!("Failed to sync runtime file: {}", e))?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = verify_runtime_file(path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Failed to rename runtime file: {}", e)
    })?;
    Ok(())
}

/// Reads a bounded runtime file with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, owned by `geteuid()`.
pub fn read_runtime_file_bounded(path: &Path, max_bytes: usize) -> Result<String, String> {
    verify_runtime_file(path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("Failed to open runtime file safely: {}", e))?;

    let fd_meta = file
        .metadata()
        .map_err(|e| format!("Failed to stat runtime file descriptor: {}", e))?;
    if !fd_meta.is_file() {
        return Err(format!(
            "Security violation: Runtime descriptor is not a regular file: {:?}",
            path
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid() is a standard POSIX call with no preconditions.
        let euid = unsafe { libc::geteuid() };
        if fd_meta.uid() != euid {
            return Err(format!(
                "Security violation: Runtime file {:?} is not owned by effective uid",
                path
            ));
        }
    }

    let mut buf = String::with_capacity(fd_meta.len().min(max_bytes as u64) as usize);
    let mut handle = (&mut file).take((max_bytes.saturating_add(1)) as u64);
    handle
        .read_to_string(&mut buf)
        .map_err(|e| format!("Failed to read runtime file: {}", e))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "Security violation: Runtime file {:?} exceeds {} bytes",
            path, max_bytes
        ));
    }
    Ok(buf)
}

/// Acquires an exclusive non-blocking `flock` lock on a `0600` `O_NOFOLLOW` runtime lock file.
pub fn acquire_runtime_lock(path: &Path) -> Result<fs::File, String> {
    use std::os::unix::io::AsRawFd;
    let parent = path
        .parent()
        .ok_or_else(|| "Lock path has no parent directory".to_string())?;
    ensure_runtime_dir(parent)?;
    verify_runtime_file(path)?;

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("Failed to open lock file: {}", e))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to stat lock file: {}", e))?;
    if !meta.is_file() {
        return Err("Security violation: lock target is not a regular file".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid() is a standard POSIX call with no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err("Security violation: lock file not owned by effective uid".to_string());
        }
    }
    // SAFETY: flock on a valid, owned file descriptor.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        Ok(file)
    } else {
        Err("Another OmaBlock DNS daemon instance holds dns.lock".to_string())
    }
}

/// Requests SIGTERM when the spawning parent process dies (Linux `PR_SET_PDEATHSIG`).
pub fn set_parent_death_signal() -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_SET_PDEATHSIG with SIGTERM is a standard Linux prctl call with no pointer args.
        let rc = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0) };
        rc == 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_atomic_write_secure_and_permissions() {
        let dir = std::env::temp_dir().join("omablock_sec_test_dir");
        let _ = fs::remove_dir_all(&dir);
        ensure_state_dir(&dir).expect("ensure_state_dir failed");

        let file_path = dir.join("test.txt");
        atomic_write_secure(&file_path, b"hello omablock").expect("atomic write failed");

        let content = read_secure_file(&file_path).expect("read failed");
        assert_eq!(content, "hello omablock");

        let meta = fs::symlink_metadata(&file_path).expect("meta failed");
        assert!(!meta.file_type().is_symlink());
        assert!(meta.file_type().is_file());
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_symlink_rejection() {
        let dir = std::env::temp_dir().join("omablock_symlink_test_dir");
        let _ = fs::remove_dir_all(&dir);
        ensure_state_dir(&dir).expect("ensure_state_dir failed");

        let target_file = dir.join("real.txt");
        atomic_write_secure(&target_file, b"real").expect("write real failed");

        let link_file = dir.join("link.txt");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target_file, &link_file).expect("symlink failed");

        assert!(verify_secure_file(&link_file).is_err());
        assert!(read_secure_file(&link_file).is_err());
        assert!(atomic_write_secure(&link_file, b"overwritten").is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_bounded_reads() {
        let dir = std::env::temp_dir().join("omablock_bounded_read_test");
        let _ = fs::remove_dir_all(&dir);
        ensure_state_dir(&dir).expect("ensure_state_dir failed");

        let file_path = dir.join("bounded.txt");
        let payload = "A".repeat(100);
        atomic_write_secure(&file_path, payload.as_bytes()).expect("write failed");

        // Reading with enough capacity succeeds
        let res_ok = read_secure_file_bounded(&file_path, 150);
        assert!(res_ok.is_ok());
        assert_eq!(res_ok.unwrap().len(), 100);

        // Reading with lower ceiling fails safely
        let res_err = read_secure_file_bounded(&file_path, 50);
        assert!(res_err.is_err());
        assert!(res_err
            .unwrap_err()
            .contains("exceeds maximum allowed limit"));

        let _ = fs::remove_dir_all(&dir);
    }
}
