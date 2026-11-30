pub mod pattern;
pub mod reader;
pub mod scanner;
pub mod wcdb_cipher;

#[cfg(target_os = "macos")]
pub mod mach_reader;

#[cfg(target_os = "windows")]
pub mod win_reader;

pub use pattern::{scan_chunk, FoundKey};
pub use reader::{MemRegion, MemoryReader};
pub use scanner::{MemoryScanner, ScanResult};

#[cfg(target_os = "macos")]
pub use mach_reader::MachVmReader;

#[cfg(target_os = "windows")]
pub use win_reader::WinVmReader;

use crate::error::KeychainError;
use crate::process::AccountDirInfo;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use wx_decrypt::{EncKeyPair, KeyMaterial};

/// Result of a successful memory key capture for one account.
#[derive(Debug, Clone)]
pub struct MachCaptureResult {
    pub key_material: KeyMaterial,
    pub matched_account: AccountDirInfo,
}

/// Recursively find all `.db` files under a directory.
fn find_db_files(dir: &Path) -> Vec<PathBuf> {
    let mut result = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return result,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            result.extend(find_db_files(&path));
        } else if path.extension().is_some_and(|e| e == "db") {
            result.push(path);
        }
    }
    result
}

/// Collect `(salt, db_path)` pairs for all encrypted `.db` files across all accounts.
pub(crate) fn collect_db_salts(accounts: &[AccountDirInfo]) -> Vec<([u8; 16], PathBuf)> {
    let mut db_salts: Vec<([u8; 16], PathBuf)> = Vec::new();
    for account in accounts {
        let db_storage = account.data_dir.join("db_storage");
        if !db_storage.exists() {
            continue;
        }

        for db_path in find_db_files(&db_storage) {
            if let Ok(salt) = wx_decrypt::read_db_salt(&db_path) {
                db_salts.push((salt, db_path));
            }
        }
    }
    db_salts
}

/// Aggregate raw scan hits by account, deduplicating `(salt, key)` pairs.
pub(crate) fn aggregate_scan_results(
    accounts: &[AccountDirInfo],
    scan_results: Vec<ScanResult>,
) -> Result<Vec<MachCaptureResult>, KeychainError> {
    if scan_results.is_empty() {
        return Err(KeychainError::NoKeysFound);
    }

    let mut account_pairs: HashMap<String, (AccountDirInfo, Vec<EncKeyPair>)> = HashMap::new();
    for sr in scan_results {
        if let Some(account) = accounts.iter().find(|a| {
            let db_storage = a.data_dir.join("db_storage");
            sr.db_path.starts_with(&db_storage)
        }) {
            let entry = account_pairs
                .entry(account.account_id.clone())
                .or_insert_with(|| (account.clone(), Vec::new()));
            entry.1.push(EncKeyPair {
                key: sr.enc_key,
                salt: sr.salt,
            });
        }
    }

    if account_pairs.is_empty() {
        return Err(KeychainError::NoKeysFound);
    }

    let mut results: Vec<MachCaptureResult> = Vec::new();
    for (_account_id, (account, mut pairs)) in account_pairs {
        pairs.sort_by(|a, b| a.salt.cmp(&b.salt).then_with(|| a.key.cmp(&b.key)));
        pairs.dedup();

        if pairs.is_empty() {
            continue;
        }

        results.push(MachCaptureResult {
            key_material: KeyMaterial::EncKeys(pairs),
            matched_account: account,
        });
    }

    if results.is_empty() {
        return Err(KeychainError::NoKeysFound);
    }

    results.sort_by(|a, b| {
        a.matched_account
            .account_id
            .cmp(&b.matched_account.account_id)
    });

    Ok(results)
}

/// Scan a single reader using Strategy 1 (direct `x'<...>'` hex literal scan)
/// followed by Strategy 2 (WCDB `com.Tencent.WCDB.Config.Cipher` XOR scan)
/// for any unmatched salts.
pub fn scan_dual_strategy<R: MemoryReader>(
    reader: &R,
    db_salts: &[([u8; 16], &Path)],
    params: &wx_decrypt::CryptoParams,
) -> Result<Vec<ScanResult>, KeychainError> {
    let mut all_results: Vec<ScanResult> = Vec::new();
    let mut matched_salts: HashSet<[u8; 16]> = HashSet::new();

    // Strategy 1: direct SQLCipher hex literal scan (`x'<64..192 hex>'`)
    let scanner = MemoryScanner::new(reader);
    if let Ok(direct_hits) = scanner.scan(db_salts, params) {
        for hit in direct_hits {
            matched_salts.insert(hit.salt);
            all_results.push(hit);
        }
    }

    // Strategy 2: WCDB Config.Cipher XOR-obfuscated object scan (Windows 4.1.15+/4.2.x)
    let remaining: Vec<([u8; 16], &Path)> = db_salts
        .iter()
        .filter(|(salt, _)| !matched_salts.contains(salt))
        .copied()
        .collect();

    if !remaining.is_empty() {
        if let Ok(regions) = reader.rw_regions() {
            if let Ok(wcdb_hits) =
                wcdb_cipher::scan_wcdb_cipher_configs(reader, &regions, &remaining, params)
            {
                for hit in wcdb_hits {
                    if matched_salts.insert(hit.salt) {
                        all_results.push(hit);
                    }
                }
            }
        }
    }

    Ok(all_results)
}

/// Scan WeChat process memory for pre-derived encryption keys on macOS.
///
/// Attaches to the process via `task_for_pid`, enumerates RW regions, scans for
/// `x'<enc_key><salt>'` patterns, matches each candidate's salt against the
/// provided account DBs, and HMAC-validates before returning.
#[cfg(target_os = "macos")]
pub fn capture_key_mach(
    pid: u32,
    accounts: &[AccountDirInfo],
    params: &wx_decrypt::CryptoParams,
) -> Result<Vec<MachCaptureResult>, KeychainError> {
    let reader = MachVmReader::attach(pid)?;
    let db_salts = collect_db_salts(accounts);
    if db_salts.is_empty() {
        return Err(KeychainError::NoKeysFound);
    }

    let scanner = MemoryScanner::new(reader);
    let db_salt_refs: Vec<([u8; 16], &Path)> = db_salts
        .iter()
        .map(|(salt, path)| (*salt, path.as_path()))
        .collect();
    let scan_results = scanner.scan(&db_salt_refs, params)?;

    aggregate_scan_results(accounts, scan_results)
}

/// Scan running `Weixin.exe` process memory on Windows with strictly read-only
/// `OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION)` + `ReadProcessMemory`.
///
/// Uses dual strategy:
/// 1. Direct `x'<64..192 hex>'` hex literal scanning (`MemoryScanner`).
/// 2. WCDB `com.Tencent.WCDB.Config.Cipher` XOR-decoded scanning for newer 4.1.15+/4.2.x builds.
#[cfg(target_os = "windows")]
pub fn capture_key_windows(
    pids: &[u32],
    accounts: &[AccountDirInfo],
    params: &wx_decrypt::CryptoParams,
) -> Result<Vec<MachCaptureResult>, KeychainError> {
    let db_salts = collect_db_salts(accounts);
    if db_salts.is_empty() {
        return Err(KeychainError::NoKeysFound);
    }

    let mut all_results: Vec<ScanResult> = Vec::new();
    let mut matched_salts: HashSet<[u8; 16]> = HashSet::new();
    let mut last_open_err: Option<KeychainError> = None;
    let mut opened_any = false;

    for &pid in pids {
        let remaining: Vec<([u8; 16], &Path)> = db_salts
            .iter()
            .filter(|(salt, _)| !matched_salts.contains(salt))
            .map(|(salt, path)| (*salt, path.as_path()))
            .collect();
        if remaining.is_empty() {
            break;
        }

        let reader = match WinVmReader::attach(pid) {
            Ok(r) => {
                opened_any = true;
                r
            }
            Err(err) => {
                last_open_err = Some(err);
                continue;
            }
        };

        if let Ok(hits) = scan_dual_strategy(&reader, &remaining, params) {
            for hit in hits {
                if matched_salts.insert(hit.salt) {
                    all_results.push(hit);
                }
            }
        }
    }

    if !opened_any {
        if let Some(err) = last_open_err {
            return Err(err);
        }
    }

    // Final cross-validation across any still-unmatched salts using keys found across PIDs.
    if !all_results.is_empty() {
        let known_keys: HashSet<[u8; 32]> = all_results.iter().map(|r| r.enc_key).collect();
        for (salt, db_path) in &db_salts {
            if matched_salts.contains(salt) {
                continue;
            }
            let Ok(data) = std::fs::read(db_path) else {
                continue;
            };
            if data.len() < params.page_size {
                continue;
            }
            let first_page = &data[..params.page_size];
            for enc_key in &known_keys {
                if wx_decrypt::validate_enc_key(first_page, enc_key, salt, params) {
                    matched_salts.insert(*salt);
                    all_results.push(ScanResult {
                        enc_key: *enc_key,
                        salt: *salt,
                        db_path: db_path.clone(),
                    });
                    break;
                }
            }
        }
    }

    aggregate_scan_results(accounts, all_results)
}
