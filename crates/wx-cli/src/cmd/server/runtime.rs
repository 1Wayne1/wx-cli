use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::Serialize;
use wx_paths::AppPaths;

use super::types::{ServerHealthPayload, ServerLaunchConfig, ServerRuntimeState};

pub struct ManagementLockGuard {
    lock_file: PathBuf,
}

impl Drop for ManagementLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_file);
    }
}

pub fn acquire_management_lock(
    ap: &AppPaths,
) -> Result<ManagementLockGuard, Box<dyn std::error::Error>> {
    ap.ensure_server_dirs()?;
    let lock_file = ap.server_lock_file();

    loop {
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&lock_file)
        {
            Ok(mut file) => {
                writeln!(file, "{}", std::process::id())?;
                return Ok(ManagementLockGuard { lock_file });
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                let owner = fs::read_to_string(&lock_file)
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok());
                if owner.is_some_and(pid_is_running) {
                    return Err("another server management operation is in progress".into());
                }
                fs::remove_file(&lock_file)?;
            }
            Err(err) => return Err(err.into()),
        }
    }
}

pub fn save_json<T: Serialize>(path: &Path, value: &T) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("state.json");
    let temp = path.with_file_name(format!("{file_name}.tmp.{}", std::process::id()));
    fs::write(&temp, serde_json::to_vec_pretty(value)?)?;
    fs::rename(temp, path)?;
    Ok(())
}

pub fn load_json<T: DeserializeOwned>(
    path: &Path,
) -> Result<Option<T>, Box<dyn std::error::Error>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

pub fn load_runtime_state(
    ap: &AppPaths,
) -> Result<Option<ServerRuntimeState>, Box<dyn std::error::Error>> {
    load_json(&ap.server_state_file())
}

pub fn save_runtime_state(
    ap: &AppPaths,
    state: &ServerRuntimeState,
) -> Result<(), Box<dyn std::error::Error>> {
    save_json(&ap.server_state_file(), state)
}

pub fn load_launch_config(
    ap: &AppPaths,
) -> Result<Option<ServerLaunchConfig>, Box<dyn std::error::Error>> {
    load_json(&ap.server_config_file())
}

pub fn save_launch_config(
    ap: &AppPaths,
    config: &ServerLaunchConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    save_json(&ap.server_config_file(), config)
}

pub fn remove_runtime_state(ap: &AppPaths) -> Result<(), Box<dyn std::error::Error>> {
    match fs::remove_file(ap.server_state_file()) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

#[cfg(unix)]
pub fn pid_is_running(pid: u32) -> bool {
    let result = unsafe { libc::kill(pid as i32, 0) };
    if result == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(target_os = "windows")]
pub fn pid_is_running(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut exit_code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        CloseHandle(handle);
        ok != 0 && exit_code == STILL_ACTIVE as u32
    }
}

#[cfg(not(any(unix, target_os = "windows")))]
pub fn pid_is_running(_pid: u32) -> bool {
    false
}

#[cfg(unix)]
pub fn pid_matches_managed_worker(pid: u32, worker_id: &str) -> bool {
    process_command_line(pid)
        .map(|command| command.contains("server _worker") && command.contains(worker_id))
        .unwrap_or(false)
}

#[cfg(target_os = "windows")]
pub fn pid_matches_managed_worker(pid: u32, _worker_id: &str) -> bool {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let Ok(current_exe) = std::env::current_exe() else {
        return false;
    };

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 || len == 0 {
            return false;
        }
        let exe_path = PathBuf::from(OsString::from_wide(&buf[..len as usize]));
        exe_path == current_exe
            || exe_path
                .file_name()
                .zip(current_exe.file_name())
                .is_some_and(|(a, b)| {
                    a.to_string_lossy()
                        .eq_ignore_ascii_case(&b.to_string_lossy())
                })
    }
}

#[cfg(not(any(unix, target_os = "windows")))]
pub fn pid_matches_managed_worker(_pid: u32, _worker_id: &str) -> bool {
    false
}

#[cfg(unix)]
pub fn terminate_pid(pid: u32) -> Result<(), Box<dyn std::error::Error>> {
    let result = unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().into())
    }
}

#[cfg(target_os = "windows")]
pub fn terminate_pid(pid: u32) -> Result<(), Box<dyn std::error::Error>> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }
        let ok = TerminateProcess(handle, 0);
        let err = std::io::Error::last_os_error();
        CloseHandle(handle);
        if ok != 0 {
            Ok(())
        } else {
            Err(err.into())
        }
    }
}

#[cfg(not(any(unix, target_os = "windows")))]
pub fn terminate_pid(_pid: u32) -> Result<(), Box<dyn std::error::Error>> {
    Err("process termination is not supported on this platform".into())
}

#[cfg(unix)]
fn process_command_line(pid: u32) -> Option<String> {
    let output = Command::new("ps")
        .args(["-o", "command=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let command = String::from_utf8(output.stdout).ok()?;
    let trimmed = command.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn wait_for_pid_exit(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !pid_is_running(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    !pid_is_running(pid)
}

pub fn base_url(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("http://[{host}]:{port}")
    } else {
        format!("http://{host}:{port}")
    }
}

pub fn probe_health(
    base_url: &str,
    token: Option<&str>,
) -> Result<ServerHealthPayload, Box<dyn std::error::Error>> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_millis(250))
        .timeout_read(Duration::from_millis(750))
        .build();
    let url = format!("{}/api/v1/health", base_url.trim_end_matches('/'));
    let mut request = agent.get(&url);
    if let Some(token) = token {
        request = request.set("Authorization", &format!("Bearer {token}"));
    }
    let response = request.call()?;
    Ok(response.into_json::<ServerHealthPayload>()?)
}

#[derive(Clone, Debug)]
pub struct RuntimeReporter {
    ap: AppPaths,
}

impl RuntimeReporter {
    pub fn new(ap: AppPaths, _config: ServerLaunchConfig) -> Self {
        Self { ap }
    }

    pub fn write_state(&self, state: ServerRuntimeState) -> Result<(), Box<dyn std::error::Error>> {
        save_runtime_state(&self.ap, &state)
    }

    pub fn clear_state(&self) -> Result<(), Box<dyn std::error::Error>> {
        remove_runtime_state(&self.ap)
    }

    pub fn ap(&self) -> &AppPaths {
        &self.ap
    }
}
