//! Read-only scanner for WeChat 4.1.15+/4.2.x WCDB cipher config objects.
//!
//! Newer Windows WeChat 4.x builds store SQLCipher hex literals XOR-obfuscated
//! inside `com.Tencent.WCDB.Config.Cipher` config objects rather than plaintext
//! `x'<...>'` strings on the heap. This scanner locates those objects strictly
//! via [`MemoryReader`] (read-only), XOR-decodes their payload, and validates
//! candidate keys against local database page-0 HMAC-SHA512.

use std::collections::HashSet;
use std::path::Path;

use crate::error::KeychainError;
use crate::mach_vm::pattern::{scan_chunk, FoundKey};
use crate::mach_vm::reader::{MemRegion, MemoryReader};
use crate::mach_vm::scanner::ScanResult;

const CONFIG_CIPHER_NAME: &[u8] = b"com.Tencent.WCDB.Config.Cipher";
const CONFIG_XOR_MASK: [u8; 32] = [
    0xd2, 0xc7, 0x44, 0x24, 0x58, 0x02, 0x00, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x50, 0x48, 0x8b,
    0x45, 0x00, 0x48, 0x84, 0x4c, 0x24, 0x48, 0x48, 0x89, 0x44, 0x25, 0x40, 0x48, 0x58, 0x4c, 0x24,
];

const CHUNK_SIZE: usize = 2 * 1024 * 1024; // 2 MiB
const MIN_USER_PTR: u64 = 0x10000;
const MAX_USER_PTR: u64 = 0x8000_0000_0000;
const MAX_CONFIG_BLOB_LEN: usize = 1024;

/// Scan process memory for XOR-obfuscated WCDB `Config.Cipher` key literals
/// and validate matches against `db_salts`.
pub fn scan_wcdb_cipher_configs<R: MemoryReader>(
    reader: &R,
    regions: &[MemRegion],
    db_salts: &[([u8; 16], &Path)],
    params: &wx_decrypt::CryptoParams,
) -> Result<Vec<ScanResult>, KeychainError> {
    let candidates = collect_wcdb_cipher_candidates(reader, regions)?;
    if candidates.is_empty() {
        return Ok(Vec::new());
    }

    let mut results = Vec::new();
    let mut seen = HashSet::new();

    for found in &candidates {
        match found.salt {
            Some(salt_hint) => {
                for (salt, db_path) in db_salts {
                    if *salt != salt_hint {
                        continue;
                    }
                    if validate_key_for_db(&found.enc_key, salt, db_path, params)
                        && seen.insert((found.enc_key, *salt))
                    {
                        results.push(ScanResult {
                            enc_key: found.enc_key,
                            salt: *salt,
                            db_path: db_path.to_path_buf(),
                        });
                    }
                    break;
                }
            }
            None => {
                for (salt, db_path) in db_salts {
                    if validate_key_for_db(&found.enc_key, salt, db_path, params)
                        && seen.insert((found.enc_key, *salt))
                    {
                        results.push(ScanResult {
                            enc_key: found.enc_key,
                            salt: *salt,
                            db_path: db_path.to_path_buf(),
                        });
                    }
                }
            }
        }
    }

    // Cross-validate discovered keys against remaining unmatched DBs.
    if !results.is_empty() {
        let matched_salts: HashSet<[u8; 16]> = results.iter().map(|r| r.salt).collect();
        let known_keys: HashSet<[u8; 32]> = results.iter().map(|r| r.enc_key).collect();

        for (salt, db_path) in db_salts {
            if matched_salts.contains(salt) {
                continue;
            }
            for enc_key in &known_keys {
                if validate_key_for_db(enc_key, salt, db_path, params)
                    && seen.insert((*enc_key, *salt))
                {
                    results.push(ScanResult {
                        enc_key: *enc_key,
                        salt: *salt,
                        db_path: db_path.to_path_buf(),
                    });
                    break;
                }
            }
        }
    }

    Ok(results)
}

/// Extract candidate keys from `com.Tencent.WCDB.Config.Cipher` objects.
pub fn collect_wcdb_cipher_candidates<R: MemoryReader>(
    reader: &R,
    regions: &[MemRegion],
) -> Result<Vec<FoundKey>, KeychainError> {
    let needle_addrs = find_bytes_in_regions(reader, regions, CONFIG_CIPHER_NAME);
    if needle_addrs.is_empty() {
        return Ok(Vec::new());
    }

    let needle_set: HashSet<u64> = needle_addrs.iter().copied().collect();
    let name_len = CONFIG_CIPHER_NAME.len() as u64;

    let mut seen = HashSet::new();
    let mut candidates = Vec::new();

    for &needle_addr in &needle_addrs {
        let mut pair = [0u8; 16];
        pair[..8].copy_from_slice(&needle_addr.to_le_bytes());
        pair[8..16].copy_from_slice(&name_len.to_le_bytes());

        let ref_addrs = find_bytes_in_regions(reader, regions, &pair);
        for qaddr in ref_addrs {
            if qaddr < 0x10 {
                continue;
            }
            let Ok(node) = reader.read_bytes(qaddr - 0x10, 0x50) else {
                continue;
            };
            if node.len() < 0x40 {
                continue;
            }

            let str_ptr = read_u64_le(&node, 0x10);
            let str_len = read_u64_le(&node, 0x18);
            if !needle_set.contains(&str_ptr) || str_len != name_len {
                continue;
            }

            let config_ptr = read_u64_le(&node, 0x28);
            if !(MIN_USER_PTR..MAX_USER_PTR).contains(&config_ptr) {
                continue;
            }

            let Ok(obj) = reader.read_bytes(config_ptr + 0x88, 0x28) else {
                continue;
            };
            if obj.len() < 0x18 {
                continue;
            }

            let data_ptr = read_u64_le(&obj, 0x08);
            let data_len = read_u64_le(&obj, 0x10) as usize;
            if data_len == 0
                || data_len > MAX_CONFIG_BLOB_LEN
                || !(MIN_USER_PTR..MAX_USER_PTR).contains(&data_ptr)
            {
                continue;
            }

            let Ok(blob) = reader.read_bytes(data_ptr, data_len) else {
                continue;
            };
            if blob.len() != data_len {
                continue;
            }

            let decoded: Vec<u8> = blob
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ CONFIG_XOR_MASK[i % CONFIG_XOR_MASK.len()])
                .collect();

            for found in scan_chunk(&decoded) {
                if seen.insert(found.clone()) {
                    candidates.push(found);
                }
            }
        }
    }

    Ok(candidates)
}

fn find_bytes_in_regions<R: MemoryReader>(
    reader: &R,
    regions: &[MemRegion],
    needle: &[u8],
) -> Vec<u64> {
    let mut hits = Vec::new();
    if needle.is_empty() {
        return hits;
    }

    let overlap = needle.len().saturating_sub(1);

    for region in regions {
        let region_len = region.end.saturating_sub(region.start) as usize;
        if region_len < needle.len() {
            continue;
        }

        let mut offset: u64 = 0;
        let mut carry: Vec<u8> = Vec::new();

        while (offset as usize) < region_len {
            let read_len = CHUNK_SIZE.min(region_len - offset as usize);
            let chunk = match reader.read_bytes(region.start + offset, read_len) {
                Ok(data) if !data.is_empty() => data,
                _ => {
                    offset += read_len as u64;
                    carry.clear();
                    continue;
                }
            };

            let (scan_buf, buf_base_addr) = if carry.is_empty() {
                (chunk.clone(), region.start + offset)
            } else {
                let base = (region.start + offset).saturating_sub(carry.len() as u64);
                let mut buf = carry.clone();
                buf.extend_from_slice(&chunk);
                (buf, base)
            };

            let mut pos = 0;
            while pos + needle.len() <= scan_buf.len() {
                if let Some(rel) = find_subslice(&scan_buf[pos..], needle) {
                    let abs = buf_base_addr + (pos + rel) as u64;
                    if hits.last().copied() != Some(abs) {
                        hits.push(abs);
                    }
                    pos += rel + 1;
                } else {
                    break;
                }
            }

            carry = if overlap == 0 {
                Vec::new()
            } else if chunk.len() > overlap {
                chunk[chunk.len() - overlap..].to_vec()
            } else {
                chunk
            };

            offset += read_len as u64;
        }
    }

    hits
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0;
    let limit = haystack.len() - needle.len();
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn read_u64_le(buf: &[u8], offset: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&buf[offset..offset + 8]);
    u64::from_le_bytes(bytes)
}

fn validate_key_for_db(
    enc_key: &[u8; 32],
    salt: &[u8; 16],
    db_path: &Path,
    params: &wx_decrypt::CryptoParams,
) -> bool {
    let first_page = match std::fs::read(db_path) {
        Ok(data) if data.len() >= params.page_size => data[..params.page_size].to_vec(),
        _ => return false,
    };

    wx_decrypt::validate_enc_key(&first_page, enc_key, salt, params)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wx_decrypt::MACOS_4_1_7_31;

    struct VirtualMockReader {
        base: u64,
        data: Vec<u8>,
    }

    impl MemoryReader for VirtualMockReader {
        fn rw_regions(&self) -> Result<Vec<MemRegion>, KeychainError> {
            Ok(vec![MemRegion {
                start: self.base,
                end: self.base + self.data.len() as u64,
            }])
        }

        fn read_bytes(&self, addr: u64, len: usize) -> Result<Vec<u8>, KeychainError> {
            if addr < self.base {
                return Err(KeychainError::Other("below base".into()));
            }
            let start = (addr - self.base) as usize;
            if start >= self.data.len() {
                return Err(KeychainError::Other("out of bounds".into()));
            }
            let end = (start + len).min(self.data.len());
            Ok(self.data[start..end].to_vec())
        }
    }

    fn build_first_page(enc_key: &[u8; 32], salt: &[u8; 16]) -> Vec<u8> {
        use aes::cipher::{block_padding::NoPadding, BlockModeEncrypt, KeyIvInit};
        use hmac::{Hmac, Mac};
        use sha2::Sha512;

        let params = &MACOS_4_1_7_31;
        let iv = [0x42u8; 16];
        let data_len = params.page_size - params.reserve - params.salt_size;
        let mut ciphertext = vec![0u8; data_len];

        type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
        Aes256CbcEnc::new(enc_key.into(), (&iv).into())
            .encrypt_padded::<NoPadding>(&mut ciphertext, data_len)
            .unwrap();

        let mut page = vec![0u8; params.page_size];
        page[..params.salt_size].copy_from_slice(salt);
        page[params.salt_size..params.salt_size + data_len].copy_from_slice(&ciphertext);

        let iv_start = params.page_size - params.reserve;
        page[iv_start..iv_start + params.iv_size].copy_from_slice(&iv);

        let hmac_data_end = params.page_size - params.reserve + params.iv_size;
        let mac_key = wx_decrypt::kdf::derive_mac_key(enc_key, salt, params);
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&mac_key).unwrap();
        mac.update(&page[params.salt_size..hmac_data_end]);
        mac.update(&1u32.to_le_bytes());
        let hmac_result = mac.finalize().into_bytes();
        page[hmac_data_end..hmac_data_end + params.hmac_size]
            .copy_from_slice(&hmac_result[..params.hmac_size]);

        page
    }

    #[test]
    fn scans_xor_obfuscated_wcdb_config_cipher_object() {
        let base: u64 = 0x10_0000;
        let mut mem = vec![0u8; 0x2000];

        // 1. Place CONFIG_CIPHER_NAME string at offset 0x100
        let name_off = 0x100usize;
        let name_addr = base + name_off as u64;
        mem[name_off..name_off + CONFIG_CIPHER_NAME.len()].copy_from_slice(CONFIG_CIPHER_NAME);

        // 2. Place XOR-encoded SQLCipher literal at offset 0x800
        let enc_key = [0x5Au8; 32];
        let salt = [0x11u8; 16];
        let plain = format!(
            "PRAGMA key = \"x'{}{}'\";",
            hex::encode(enc_key),
            hex::encode(salt)
        );
        let encoded: Vec<u8> = plain
            .as_bytes()
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ CONFIG_XOR_MASK[i % CONFIG_XOR_MASK.len()])
            .collect();
        let blob_off = 0x800usize;
        let blob_addr = base + blob_off as u64;
        mem[blob_off..blob_off + encoded.len()].copy_from_slice(&encoded);

        // 3. Place config object at offset 0x500; obj at config_ptr + 0x88 has data_ptr (+0x08), data_len (+0x10)
        let config_off = 0x500usize;
        let config_addr = base + config_off as u64;
        let obj_off = config_off + 0x88;
        mem[obj_off + 0x08..obj_off + 0x10].copy_from_slice(&blob_addr.to_le_bytes());
        mem[obj_off + 0x10..obj_off + 0x18].copy_from_slice(&(encoded.len() as u64).to_le_bytes());

        // 4. Place node at offset 0x300: +0x10 = name_addr, +0x18 = name_len, +0x28 = config_addr
        let node_off = 0x300usize;
        mem[node_off + 0x10..node_off + 0x18].copy_from_slice(&name_addr.to_le_bytes());
        mem[node_off + 0x18..node_off + 0x20]
            .copy_from_slice(&(CONFIG_CIPHER_NAME.len() as u64).to_le_bytes());
        mem[node_off + 0x28..node_off + 0x30].copy_from_slice(&config_addr.to_le_bytes());

        let reader = VirtualMockReader { base, data: mem };
        let regions = reader.rw_regions().unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("message_0.db");
        std::fs::write(&db_path, build_first_page(&enc_key, &salt)).unwrap();

        let results = scan_wcdb_cipher_configs(
            &reader,
            &regions,
            &[(salt, db_path.as_path())],
            &MACOS_4_1_7_31,
        )
        .unwrap();

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].enc_key, enc_key);
        assert_eq!(results[0].salt, salt);
        assert_eq!(results[0].db_path, db_path);
    }
}
