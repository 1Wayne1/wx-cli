//! Read-only Windows process memory reader (`OpenProcess` + `VirtualQueryEx` + `ReadProcessMemory`).
//!
//! Strictly read-only: never opens `PROCESS_VM_WRITE`, never modifies `Weixin.exe` memory or binaries.
//! This module is Windows-only (`#[cfg(target_os = "windows")]`).

use std::ffi::c_void;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY,
    PAGE_READWRITE, PAGE_WRITECOPY,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

use crate::error::KeychainError;
use crate::mach_vm::reader::{MemRegion, MemoryReader};

/// Skip abnormally huge committed mappings (>= 500 MiB) to keep scanning fast and bounded.
const MAX_REGION_SIZE: usize = 500 * 1024 * 1024;
/// Upper user-space virtual address bound on 64-bit Windows.
const MAX_USER_ADDR: usize = 0x7FFF_FFFF_FFFF;

pub struct WinVmReader {
    handle: HANDLE,
}

impl WinVmReader {
    /// Open the target WeChat process with strictly read-only permissions
    /// (`PROCESS_VM_READ | PROCESS_QUERY_INFORMATION`).
    pub fn attach(pid: u32) -> Result<Self, KeychainError> {
        let handle = unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid) };
        if handle.is_null() {
            let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
            return Err(KeychainError::OpenProcessFailed { pid, code });
        }
        Ok(Self { handle })
    }
}

impl Drop for WinVmReader {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

fn is_readable_protect(protect: u32) -> bool {
    if (protect & PAGE_GUARD) != 0 || (protect & PAGE_NOACCESS) != 0 {
        return false;
    }
    let base = protect & 0xFF;
    matches!(
        base,
        PAGE_READONLY
            | PAGE_READWRITE
            | PAGE_WRITECOPY
            | PAGE_EXECUTE_READ
            | PAGE_EXECUTE_READWRITE
            | PAGE_EXECUTE_WRITECOPY
    )
}

impl MemoryReader for WinVmReader {
    fn rw_regions(&self) -> Result<Vec<MemRegion>, KeychainError> {
        let mut regions = Vec::new();
        let mut addr: usize = 0;

        while addr < MAX_USER_ADDR {
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            let ret = unsafe {
                VirtualQueryEx(
                    self.handle,
                    addr as *const c_void,
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if ret == 0 {
                break;
            }

            let base = mbi.BaseAddress as usize;
            let size = mbi.RegionSize;

            if mbi.State == MEM_COMMIT
                && is_readable_protect(mbi.Protect)
                && size > 0
                && size < MAX_REGION_SIZE
            {
                let start = base as u64;
                if let Some(end) = start.checked_add(size as u64) {
                    regions.push(MemRegion { start, end });
                }
            }

            let next = base.saturating_add(size);
            if next <= addr {
                break;
            }
            addr = next;
        }

        Ok(regions)
    }

    fn read_bytes(&self, addr: u64, len: usize) -> Result<Vec<u8>, KeychainError> {
        if len == 0 {
            return Ok(Vec::new());
        }

        let mut buf = vec![0u8; len];
        let mut bytes_read: usize = 0;
        let ok = unsafe {
            ReadProcessMemory(
                self.handle,
                addr as usize as *const c_void,
                buf.as_mut_ptr() as *mut c_void,
                len,
                &mut bytes_read,
            )
        };

        if ok == 0 || bytes_read == 0 {
            return Err(KeychainError::Other(format!(
                "ReadProcessMemory failed at {addr:#x} (len={len}): {}",
                std::io::Error::last_os_error()
            )));
        }

        buf.truncate(bytes_read);
        Ok(buf)
    }
}
