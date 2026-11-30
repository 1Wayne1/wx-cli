//! Windows-specific WeChat 4.x process, version, and data-directory detection.
//!
//! Strictly read-only: reads Windows Registry (`KEY_READ`), ToolHelp snapshots,
//! and config files under `%APPDATA%\Tencent\xwechat\config`.

use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD,
    REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};

use crate::error::KeychainError;
use crate::process::{
    decode_windows_wechat_version, ensure_supported_wechat_version,
    extract_path_from_xwechat_config,
};

const WEIXIN_EXE_NAME: &str = "weixin.exe";
const REG_WEIXIN_SUBKEY: &str = "Software\\Tencent\\Weixin";

/// Enumerate all running `Weixin.exe` PIDs, sorted by working set size descending.
pub fn find_wechat_pids() -> Result<Vec<u32>, KeychainError> {
    let mut pids: Vec<(u32, usize)> = Vec::new();

    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(KeychainError::Other(format!(
                "CreateToolhelp32Snapshot failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe_name = String::from_utf16_lossy(&entry.szExeFile[..end]);
                if exe_name.eq_ignore_ascii_case(WEIXIN_EXE_NAME) {
                    let pid = entry.th32ProcessID;
                    let mem = process_working_set(pid).unwrap_or(0);
                    pids.push((pid, mem));
                }

                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }

        CloseHandle(snapshot);
    }

    if pids.is_empty() {
        return Err(KeychainError::WeChatNotRunning);
    }

    pids.sort_by(|a, b| b.1.cmp(&a.1));
    Ok(pids.into_iter().map(|(pid, _)| pid).collect())
}

fn process_working_set(pid: u32) -> Option<usize> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut pmc: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let ok = K32GetProcessMemoryInfo(handle, &mut pmc, pmc.cb);
        CloseHandle(handle);
        if ok != 0 {
            Some(pmc.WorkingSetSize)
        } else {
            None
        }
    }
}

/// Find the primary running `Weixin.exe` PID and validate the installed WeChat version.
pub fn find_wechat_pid() -> Result<(u32, String), KeychainError> {
    let pids = find_wechat_pids()?;
    let version = ensure_supported_wechat_version()?;
    Ok((pids[0], version))
}

/// Check whether `Weixin.exe` is currently running.
pub fn is_wechat_running() -> bool {
    find_wechat_pids().is_ok()
}

/// Verify read-only `OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION)` access
/// against the running `Weixin.exe` process.
pub fn check_vm_read_access() -> (bool, String) {
    let pids = match find_wechat_pids() {
        Ok(pids) => pids,
        Err(_) => return (false, "Weixin.exe is not running".into()),
    };

    for pid in pids {
        unsafe {
            let handle = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid);
            if !handle.is_null() {
                CloseHandle(handle);
                return (
                    true,
                    format!("OpenProcess(PROCESS_VM_READ) succeeded for Weixin.exe (pid {pid})"),
                );
            }
        }
    }

    let err = std::io::Error::last_os_error();
    (
        false,
        format!("cannot open Weixin.exe with PROCESS_VM_READ ({err})"),
    )
}

/// Read WeChat 4.x version from `HKCU\Software\Tencent\Weixin\Version`.
pub fn get_wechat_version() -> Result<String, KeychainError> {
    if let Some(raw) = query_reg_dword(REG_WEIXIN_SUBKEY, "Version") {
        if let Some(ver) = decode_windows_wechat_version(raw) {
            return Ok(ver);
        }
    }

    Err(KeychainError::Other(
        "failed to read WeChat 4.x version from HKCU\\Software\\Tencent\\Weixin\\Version".into(),
    ))
}

/// Locate Windows WeChat 4.x `xwechat_files` root directory.
///
/// Detection order:
/// 1. `%APPDATA%\Tencent\xwechat\config\*` and `%LOCALAPPDATA%\Tencent\xwechat\config\*`
/// 2. Registry `HKCU\Software\Tencent\Weixin` (`FileSavePath`)
/// 3. `%USERPROFILE%\Documents\xwechat_files` (fallback)
pub fn default_xwechat_files_base() -> Result<PathBuf, KeychainError> {
    // 1. WeChat 4.x config files under %APPDATA% / %LOCALAPPDATA%
    for env_key in ["APPDATA", "LOCALAPPDATA"] {
        if let Ok(base) = std::env::var(env_key) {
            let cfg_dir = PathBuf::from(base)
                .join("Tencent")
                .join("xwechat")
                .join("config");
            if let Ok(entries) = std::fs::read_dir(&cfg_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_file() {
                        continue;
                    }
                    let Ok(bytes) = std::fs::read(&path) else {
                        continue;
                    };
                    let text = String::from_utf8_lossy(&bytes);
                    if let Some(candidate) = extract_path_from_xwechat_config(&text) {
                        if let Some(root) = normalize_xwechat_root(&candidate) {
                            return Ok(root);
                        }
                    }
                }
            }
        }
    }

    // 2. Registry FileSavePath (HKCU\Software\Tencent\Weixin)
    if let Some(reg_path) = query_reg_string(REG_WEIXIN_SUBKEY, "FileSavePath") {
        let trimmed = reg_path.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("MyDocument:") {
            if let Some(root) = normalize_xwechat_root(Path::new(trimmed)) {
                return Ok(root);
            }
        }
    }

    // 3. Default Documents\xwechat_files
    if let Some(docs) = dirs::document_dir() {
        let candidate = docs.join("xwechat_files");
        if candidate.is_dir() {
            return Ok(candidate);
        }
    }

    let ap = wx_paths::AppPaths::new().map_err(|e| KeychainError::Other(e.to_string()))?;
    Ok(ap.home().join("Documents").join("xwechat_files"))
}

fn normalize_xwechat_root(path: &Path) -> Option<PathBuf> {
    if path.file_name().and_then(|n| n.to_str()) == Some("xwechat_files") && path.is_dir() {
        return Some(path.to_path_buf());
    }
    let nested = path.join("xwechat_files");
    if nested.is_dir() {
        return Some(nested);
    }
    if path.join("all_users").is_dir() {
        return Some(path.to_path_buf());
    }
    None
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn query_reg_dword(subkey: &str, value_name: &str) -> Option<u32> {
    unsafe {
        let subkey_w = to_wide_null(subkey);
        let value_w = to_wide_null(value_name);
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey)
            != ERROR_SUCCESS
        {
            return None;
        }

        let mut val_type: REG_VALUE_TYPE = 0;
        let mut data: u32 = 0;
        let mut data_size: u32 = std::mem::size_of::<u32>() as u32;
        let status = RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            std::ptr::null(),
            &mut val_type,
            (&mut data as *mut u32).cast::<u8>(),
            &mut data_size,
        );
        RegCloseKey(hkey);

        if status == ERROR_SUCCESS && val_type == REG_DWORD {
            Some(data)
        } else {
            None
        }
    }
}

fn query_reg_string(subkey: &str, value_name: &str) -> Option<String> {
    unsafe {
        let subkey_w = to_wide_null(subkey);
        let value_w = to_wide_null(value_name);
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey)
            != ERROR_SUCCESS
        {
            return None;
        }

        let mut val_type: REG_VALUE_TYPE = 0;
        let mut data_size: u32 = 0;
        let status = RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            std::ptr::null(),
            &mut val_type,
            std::ptr::null_mut(),
            &mut data_size,
        );
        if status != ERROR_SUCCESS
            || data_size == 0
            || (val_type != REG_SZ && val_type != REG_EXPAND_SZ)
        {
            RegCloseKey(hkey);
            return None;
        }

        let mut buf = vec![0u8; data_size as usize];
        let status = RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            std::ptr::null(),
            &mut val_type,
            buf.as_mut_ptr(),
            &mut data_size,
        );
        RegCloseKey(hkey);

        if status != ERROR_SUCCESS {
            return None;
        }

        let u16_slice = std::slice::from_raw_parts(buf.as_ptr().cast::<u16>(), buf.len() / 2);
        let len = u16_slice
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(u16_slice.len());
        Some(String::from_utf16_lossy(&u16_slice[..len]))
    }
}
