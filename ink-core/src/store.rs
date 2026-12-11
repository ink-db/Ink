//! Top-level store: the main public API for opening, writing, reading, and
//! verifying an Ink database.
//!
//! # Usage
//!
//! ```rust,no_run
//! use ink_core::Store;
//! use std::path::Path;
//!
//! // Create a new database
//! let mut store = Store::init(Path::new("./mydb")).unwrap();
//!
//! // Append a record
//! let record = store.append("sales", b"{\"customer\":\"Alice\",\"amount\":1500}").unwrap();
//! println!("Appended record #{}", record.id);
//!
//! // Read all records in a table
//! let records = store.get_records_in_table("sales", None).unwrap();
//!
//! // Verify integrity
//! let result = store.verify_table("sales").unwrap();
//! assert!(result.is_valid);
//! ```

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::auth::{
    create_genesis_admin_payload, AccessAction, AclRegistry, Role, SYSTEM_TABLE_ACCESS,
};
use crate::crypto::{verify_signature, Keypair, ANONYMOUS_AUTHOR, EMPTY_SIGNATURE};
use crate::error::{InkError, Result};
use crate::index::{InkIndex, RecordLocation};
use crate::merkle::{ConsistencyProof, InclusionProof, MerkleTree};
use crate::record::{
    compute_record_hash, validate_data, validate_table_name, Record, FLAG_IS_CORRECTION,
};
use crate::segment::{
    list_table_segments, now_micros, read_record_at, scan_segment, SegmentWriter,
};

// Constants

/// Format version written by this implementation.
const CURRENT_FORMAT_VERSION: u16 = 0;

/// Default maximum segment size (64 MiB).
const DEFAULT_SEGMENT_SIZE_BYTES: u64 = 64 * 1024 * 1024;

/// Name of the metadata file at the database root.
const META_FILENAME: &str = "ink.meta";

/// Name of the segments subdirectory.
const SEGMENTS_DIR: &str = "segments";

fn reject_reserved_table(table: &str) -> Result<()> {
    if table.starts_with("_ink_") {
        return Err(InkError::InvalidAccessRecord(format!(
            "generic writes to reserved table '{table}' are not allowed"
        )));
    }
    Ok(())
}

// DatabaseMeta

/// Persistent metadata stored in `<data_dir>/ink.meta` (JSON).
///
/// This file is updated after each append.  It is not the source of truth —
/// the segment files always are — but it speeds up startup.
#[derive(Debug, Serialize, Deserialize, Clone)]
struct DatabaseMeta {
    /// On-disk format version.  Bump on breaking changes.
    format_version: u16,
    /// Microseconds since the Unix epoch when the database was created.
    created_at: i64,
    /// Random UUID identifying this database instance.
    database_id: String,
    /// Maximum segment file size in bytes.
    segment_size_bytes: u64,
    /// Hash algorithm used for the chain.  Currently always "blake3".
    hash_algorithm: String,
    /// Signature algorithm.  Currently "ed25519" (unsigned in Phase 1).
    signature_algorithm: String,
    /// Cached next global record ID.  Recomputed from segments on startup.
    next_global_id: u64,
}

// Public result types

/// A single verification finding.
#[derive(Debug, Clone)]
pub struct VerifyError {
    /// The record ID at which the error was detected (may be approximate if
    /// the frame could not be parsed).
    pub record_id: u64,
    /// Short machine-readable error kind.
    pub kind: VerifyErrorKind,
    /// Human-readable description with file path and byte offset.
    pub description: String,
}

/// The category of a verification finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyErrorKind {
    /// The CRC32 of a record frame does not match.
    CrcMismatch,
    /// The stored `record_hash` does not match the hash recomputed from the
    /// record's fields.
    HashMismatch,
    /// The `prev_hash` of a record does not match the `record_hash` of the
    /// preceding record in the same table.
    ChainBreak,
    /// An Ed25519 digital signature is invalid.
    InvalidSignature,
    /// The Merkle tree head does not match.
    MerkleMismatch,
    /// A frame could not be parsed even though the CRC passed.
    ParseError,
    /// A frame length field is outside the valid range.
    InvalidFrameLength,
    /// A record is stored under a directory that does not match its table field.
    TableDirectoryMismatch,
    /// A global record ID is missing, duplicated, or out of sequence.
    GlobalIdDiscontinuity,
    /// A record author lacked an active Writer grant at its timestamp.
    UnauthorizedAuthor,
    /// A segment ends in a partial frame or contains an invalid header.
    IncompleteOrInvalidSegment,
}

/// The result of a [`Store::verify_table`] or [`Store::verify_all`] call.
#[derive(Debug)]
pub struct VerifyResult {
    /// Tables that were verified.
    pub tables_checked: Vec<String>,
    /// Total number of records successfully verified.
    pub records_checked: u64,
    /// `true` if no errors were found.
    pub is_valid: bool,
    /// All errors found, in the order they were discovered.
    pub errors: Vec<VerifyError>,
}

/// A snapshot of the database's current state.
#[derive(Debug)]
pub struct StoreStatus {
    /// Total number of records across all tables.
    pub record_count: u64,
    /// Number of distinct tables.
    pub table_count: usize,
    /// The highest record ID currently in the database, or `None` if empty.
    pub last_record_id: Option<u64>,
    /// The `record_hash` of the last appended record per table.
    pub last_hash_per_table: HashMap<String, String>,
    /// Root hash of the global Merkle tree (tree head).
    pub tree_head: String,
    /// Unique database identifier (from `ink.meta`).
    pub database_id: String,
    /// Format version (from `ink.meta`).
    pub format_version: u16,
}

// Store

/// The main handle to an Ink database.
///
/// A `Store` is **not** thread-safe.  Wrap it in `Arc<Mutex<Store>>` when
/// sharing across threads (e.g., in the HTTP server introduced in Phase 4).
pub struct Store {
    /// Root directory of the database.
    data_dir: PathBuf,
    /// Persistent metadata (kept in sync with `ink.meta`).
    meta: DatabaseMeta,
    /// Active segment writers, one per table.
    writers: HashMap<String, SegmentWriter>,
    /// In-memory index (rebuilt from segments on startup).
    index: InkIndex,
    /// BLAKE3 hash of the last record appended to each table.
    /// Used to compute `prev_hash` for the next record in that table.
    last_hash_per_table: HashMap<String, [u8; 32]>,
    /// Global Merkle tree over all records in insertion order.
    merkle_tree: MerkleTree,
    /// In-memory materialized access control registry (rebuilt from _ink_access).
    acl: AclRegistry,
    /// Errors found while constructing the index from segment files.
    scan_errors: Vec<VerifyError>,
    /// True when startup detected malformed on-disk data.
    corrupt: bool,
    /// Read-only store opened for verification.
    read_only: bool,
}

impl Store {
    // Lifecycle

    /// Initialize a new Ink database at `data_dir`.
    ///
    /// Creates `ink.meta` and the `segments/` subdirectory.  Returns an error
    /// if a database already exists at that path.
    pub fn init(data_dir: &Path) -> Result<Self> {
        let meta_path = data_dir.join(META_FILENAME);
        if meta_path.exists() {
            return Err(InkError::AlreadyInitialized(
                data_dir.to_string_lossy().to_string(),
            ));
        }

        fs::create_dir_all(data_dir)?;
        fs::create_dir_all(data_dir.join(SEGMENTS_DIR))?;

        let meta = DatabaseMeta {
            format_version: CURRENT_FORMAT_VERSION,
            created_at: now_micros(),
            database_id: uuid::Uuid::new_v4().to_string(),
            segment_size_bytes: DEFAULT_SEGMENT_SIZE_BYTES,
            hash_algorithm: "blake3".to_string(),
            signature_algorithm: "ed25519".to_string(),
            next_global_id: 0,
        };

        let store = Self {
            data_dir: data_dir.to_path_buf(),
            meta,
            writers: HashMap::new(),
            index: InkIndex::new(),
            last_hash_per_table: HashMap::new(),
            merkle_tree: MerkleTree::new(),
            acl: AclRegistry::new(),
            scan_errors: Vec::new(),
            corrupt: false,
            read_only: false,
        };
        store.save_meta()?;
        Ok(store)
    }

    /// Initialize a new Ink database with a genesis admin keypair,
    /// recording the initial admin grant in `_ink_access`.
    pub fn init_with_admin(data_dir: &Path, admin_key: Option<Keypair>) -> Result<(Self, Keypair)> {
        let mut store = Self::init(data_dir)?;
        let kp = admin_key.unwrap_or_else(Keypair::generate);
        store.bootstrap_admin(&kp)?;
        Ok((store, kp))
    }

    /// Bootstrap the genesis admin grant into the `_ink_access` system table.
    pub fn bootstrap_admin(&mut self, admin_key: &Keypair) -> Result<Record> {
        if self.meta.next_global_id != 0 {
            return Err(InkError::InvalidAccessRecord(
                "genesis administrator can only be bootstrapped into an empty database".into(),
            ));
        }
        let payload = create_genesis_admin_payload(&admin_key.public_key());
        self.append_access_record(&payload, admin_key)
    }

    /// Open an existing Ink database at `data_dir`.
    ///
    /// Scans all segment files, performs crash recovery (truncates any partial
    /// tail write), and rebuilds the in-memory index.
    pub fn open(data_dir: &Path) -> Result<Self> {
        Self::open_mode(data_dir, true)
    }

    /// Open a database for integrity verification without modifying any files.
    pub fn open_for_verification(data_dir: &Path) -> Result<Self> {
        Self::open_mode(data_dir, false)
    }

    fn open_mode(data_dir: &Path, recover_active_tail: bool) -> Result<Self> {
        let meta_path = data_dir.join(META_FILENAME);
        if !meta_path.exists() {
            return Err(InkError::NotADatabase(
                data_dir.to_string_lossy().to_string(),
            ));
        }

        let meta_bytes = fs::read(&meta_path)?;
        let mut meta: DatabaseMeta = serde_json::from_slice(&meta_bytes)
            .map_err(|e| InkError::InvalidMeta(e.to_string()))?;

        if meta.format_version > CURRENT_FORMAT_VERSION {
            return Err(InkError::UnsupportedVersion {
                found: meta.format_version,
                max: CURRENT_FORMAT_VERSION,
                path: meta_path.to_string_lossy().to_string(),
            });
        }

        let segments_dir = data_dir.join(SEGMENTS_DIR);
        let mut index = InkIndex::new();
        let mut last_hash_per_table: HashMap<String, [u8; 32]> = HashMap::new();
        let mut writers: HashMap<String, SegmentWriter> = HashMap::new();
        let mut next_global_id: u64 = 0;
        let mut scan_errors = Vec::new();
        let mut corrupt = false;

        // Scan every table directory.
        if segments_dir.exists() {
            for entry in fs::read_dir(&segments_dir)? {
                let entry = entry?;
                let table_dir = entry.path();
                if !table_dir.is_dir() {
                    continue;
                }

                let table_name = match table_dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
                {
                    Some(n) => n.to_string(),
                    None => continue,
                };

                let scan = scan_and_open_table(
                    &table_dir,
                    &table_name,
                    meta.segment_size_bytes,
                    recover_active_tail,
                )?;
                corrupt |= scan.corrupt;
                scan_errors.extend(scan.errors);

                for (id, loc) in scan.records {
                    let correction_of = loc.correction_of;
                    next_global_id = next_global_id.max(id + 1);
                    if index.get(id).is_some() {
                        corrupt = true;
                        scan_errors.push(VerifyError {
                            record_id: id,
                            kind: VerifyErrorKind::GlobalIdDiscontinuity,
                            description: format!("duplicate global record ID #{id}"),
                        });
                        continue;
                    }
                    index.insert(id, loc, correction_of);
                }

                if let Some(hash) = scan.last_hash {
                    last_hash_per_table.insert(table_name.clone(), hash);
                }

                if let Some(w) = scan.writer {
                    writers.insert(table_name, w);
                }
            }
        }

        for expected_id in 0..index.record_count() {
            if index.get(expected_id).is_none() {
                corrupt = true;
                scan_errors.push(VerifyError {
                    record_id: expected_id,
                    kind: VerifyErrorKind::GlobalIdDiscontinuity,
                    description: format!("missing global record ID #{expected_id}"),
                });
            }
        }

        // The segment files are authoritative; update the cached ID.
        meta.next_global_id = next_global_id;

        // Reconstruct global Merkle tree in sequential global ID order.
        let mut merkle_tree = MerkleTree::new();
        for id in 0..next_global_id {
            if let Some(loc) = index.get(id) {
                merkle_tree.append(&loc.record_hash);
            }
        }

        // Reconstruct materialized ACL registry from _ink_access records.
        let mut acl = AclRegistry::new();
        let access_ids = index.ids_for_table(SYSTEM_TABLE_ACCESS);
        let mut previous_access_hash = [0u8; 32];
        for id in access_ids {
            if let Some(loc) = index.get(*id) {
                let seg_path = segments_dir
                    .join(SYSTEM_TABLE_ACCESS)
                    .join(format!("seg_{:06}.ink", loc.segment_seq));
                let sealed_path = segments_dir
                    .join(SYSTEM_TABLE_ACCESS)
                    .join(format!("seg_{:06}.sealed", loc.segment_seq));
                let path = if seg_path.exists() {
                    seg_path
                } else {
                    sealed_path
                };
                let rec = match read_record_at(&path, loc.byte_offset) {
                    Ok(record) => record,
                    Err(error) => {
                        let access_error = InkError::InvalidAccessRecord(format!(
                            "could not read access record #{id}: {error}"
                        ));
                        if recover_active_tail {
                            return Err(access_error);
                        }
                        corrupt = true;
                        scan_errors.push(VerifyError {
                            record_id: *id,
                            kind: VerifyErrorKind::ParseError,
                            description: access_error.to_string(),
                        });
                        continue;
                    }
                };
                if rec.prev_hash != previous_access_hash {
                    let error = InkError::InvalidAccessRecord(format!(
                        "hash chain break at access record #{id}"
                    ));
                    if recover_active_tail {
                        return Err(error);
                    }
                    corrupt = true;
                    scan_errors.push(VerifyError {
                        record_id: *id,
                        kind: VerifyErrorKind::ChainBreak,
                        description: error.to_string(),
                    });
                    continue;
                }
                if let Err(error) = acl.apply_record(&rec) {
                    if recover_active_tail {
                        return Err(error);
                    }
                    corrupt = true;
                    scan_errors.push(VerifyError {
                        record_id: *id,
                        kind: VerifyErrorKind::InvalidSignature,
                        description: error.to_string(),
                    });
                    continue;
                }
                previous_access_hash = rec.record_hash;
            }
        }

        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            meta,
            writers,
            index,
            last_hash_per_table,
            merkle_tree,
            acl,
            scan_errors,
            corrupt,
            read_only: !recover_active_tail,
        })
    }

    // Write path

    /// Append a new record to `table` anonymously (unsigned).
    pub fn append(&mut self, table: &str, data: &[u8]) -> Result<Record> {
        self.append_signed(table, data, None)
    }

    /// Append a new record to `table` signed with an optional Ed25519 keypair.
    ///
    /// `data` must be valid UTF-8 JSON (enforced by [`validate_data`]).
    ///
    /// Returns the newly created [`Record`] (including the assigned ID, hash,
    /// and timestamp).
    pub fn append_signed(
        &mut self,
        table: &str,
        data: &[u8],
        keypair: Option<&Keypair>,
    ) -> Result<Record> {
        reject_reserved_table(table)?;
        self.append_signed_internal(table, data, keypair)
    }

    fn append_signed_internal(
        &mut self,
        table: &str,
        data: &[u8],
        keypair: Option<&Keypair>,
    ) -> Result<Record> {
        self.ensure_writable()?;
        validate_table_name(table)?;
        validate_data(data)?;

        let author = keypair
            .map(|kp| kp.public_key())
            .unwrap_or(ANONYMOUS_AUTHOR);
        let timestamp = now_micros();
        self.ensure_writer_authorized(table, &author, timestamp)?;

        let id = self.meta.next_global_id;
        let prev_hash = self
            .last_hash_per_table
            .get(table)
            .copied()
            .unwrap_or([0u8; 32]);
        let flags = 0u8;
        let correction_of: Option<u64> = None;

        let record_hash = compute_record_hash(
            id,
            timestamp,
            table,
            &author,
            flags,
            correction_of,
            data,
            &prev_hash,
        );

        let signature = keypair
            .map(|kp| kp.sign(&record_hash))
            .unwrap_or(EMPTY_SIGNATURE);

        let record = Record {
            id,
            timestamp,
            table: table.to_string(),
            author,
            data: data.to_vec(),
            flags,
            correction_of,
            prev_hash,
            record_hash,
            signature,
        };

        // Ensure the table directory exists.
        let table_dir = self.data_dir.join(SEGMENTS_DIR).join(table);
        fs::create_dir_all(&table_dir)?;

        // Rotate the segment if the current one is full.
        self.rotate_if_needed(table, &table_dir)?;

        // Ensure a writer exists for this table.
        if !self.writers.contains_key(table) {
            let writer = create_first_writer(&table_dir, self.meta.segment_size_bytes)?;
            self.writers.insert(table.to_string(), writer);
        }

        let writer = self.writers.get_mut(table).unwrap();
        let byte_offset = writer.append_record(&record)?;
        let seg_seq = writer.sequence();

        // Update the in-memory index.
        self.index.insert(
            id,
            RecordLocation {
                table: table.to_string(),
                segment_seq: seg_seq,
                byte_offset,
                timestamp,
                correction_of: None,
                record_hash,
            },
            None,
        );

        // Advance global Merkle tree.
        self.merkle_tree.append(&record_hash);

        // Advance the per-table chain head.
        self.last_hash_per_table
            .insert(table.to_string(), record_hash);
        // Advance the global ID counter.
        self.meta.next_global_id = id + 1;

        // If this record belongs to the access registry, update materialized ACL.
        if table == SYSTEM_TABLE_ACCESS {
            self.acl.apply_record(&record)?;
        }

        // Persist the updated meta (best-effort; can be rebuilt from segments).
        let _ = self.save_meta();

        Ok(record)
    }

    /// Return the next sequential global record ID that will be assigned.
    pub fn next_global_id(&self) -> u64 {
        self.meta.next_global_id
    }

    /// Return the previous record hash for `table`, or 32 zero bytes if the table is empty.
    pub fn last_hash_for_table(&self, table: &str) -> [u8; 32] {
        self.last_hash_per_table
            .get(table)
            .copied()
            .unwrap_or([0u8; 32])
    }

    /// Return the Merkle tree head root hash (32 bytes) and total leaf count.
    pub fn tree_head_info(&self) -> (u64, [u8; 32]) {
        (self.merkle_tree.size(), self.merkle_tree.root_hash())
    }

    /// Append a pre-signed record (received over network from remote client) committing to disk.
    ///
    /// Verifies author signature against `record_hash` and ensures chain continuity.
    pub fn append_signed_with_signature(
        &mut self,
        table: &str,
        data: &[u8],
        author: [u8; 32],
        signature: [u8; 64],
        assigned_id: u64,
        assigned_timestamp: i64,
    ) -> Result<Record> {
        self.ensure_writable()?;
        reject_reserved_table(table)?;
        validate_table_name(table)?;
        validate_data(data)?;

        self.ensure_writer_authorized(table, &author, assigned_timestamp)?;

        if assigned_id != self.meta.next_global_id {
            return Err(InkError::CorruptRecord {
                offset: 0,
                path: table.to_string(),
                reason: format!(
                    "Assigned record ID {} does not match next expected ID {}",
                    assigned_id, self.meta.next_global_id
                ),
            });
        }

        let prev_hash = self.last_hash_for_table(table);
        let flags = 0u8;
        let correction_of: Option<u64> = None;

        let record_hash = compute_record_hash(
            assigned_id,
            assigned_timestamp,
            table,
            &author,
            flags,
            correction_of,
            data,
            &prev_hash,
        );

        crate::crypto::verify_signature(&author, &record_hash, &signature)?;

        let record = Record {
            id: assigned_id,
            timestamp: assigned_timestamp,
            table: table.to_string(),
            author,
            data: data.to_vec(),
            flags,
            correction_of,
            prev_hash,
            record_hash,
            signature,
        };

        // Ensure table directory exists.
        let table_dir = self.data_dir.join(SEGMENTS_DIR).join(table);
        fs::create_dir_all(&table_dir)?;

        self.rotate_if_needed(table, &table_dir)?;

        if !self.writers.contains_key(table) {
            let writer = create_first_writer(&table_dir, self.meta.segment_size_bytes)?;
            self.writers.insert(table.to_string(), writer);
        }

        let writer = self.writers.get_mut(table).unwrap();
        let byte_offset = writer.append_record(&record)?;
        let seg_seq = writer.sequence();

        self.index.insert(
            assigned_id,
            RecordLocation {
                table: table.to_string(),
                segment_seq: seg_seq,
                byte_offset,
                timestamp: assigned_timestamp,
                correction_of: None,
                record_hash,
            },
            None,
        );

        self.merkle_tree.append(&record_hash);
        self.last_hash_per_table
            .insert(table.to_string(), record_hash);
        self.meta.next_global_id = assigned_id + 1;

        if table == SYSTEM_TABLE_ACCESS {
            self.acl.apply_record(&record)?;
        }

        let _ = self.save_meta();

        Ok(record)
    }

    /// Append a correction record that logically supersedes an existing record.
    pub fn append_correction(
        &mut self,
        original_id: u64,
        data: &[u8],
        reason: &str,
    ) -> Result<Record> {
        self.append_correction_signed(original_id, data, reason, None)
    }

    /// Append a correction record signed with an optional Ed25519 keypair.
    pub fn append_correction_signed(
        &mut self,
        original_id: u64,
        data: &[u8],
        reason: &str,
        keypair: Option<&Keypair>,
    ) -> Result<Record> {
        self.ensure_writable()?;
        // Verify the original record exists.
        let original_loc = self
            .index
            .get(original_id)
            .ok_or(InkError::NotFound(original_id))?
            .clone();
        let table = original_loc.table.clone();
        reject_reserved_table(&table)?;
        let author = keypair
            .map(|kp| kp.public_key())
            .unwrap_or(ANONYMOUS_AUTHOR);
        let timestamp = now_micros();
        self.ensure_writer_authorized(&table, &author, timestamp)?;

        // Build correction payload: merge reason into the data JSON.
        let mut payload: serde_json::Value =
            serde_json::from_slice(data).map_err(|e| InkError::InvalidJson(e.to_string()))?;
        if let serde_json::Value::Object(ref mut map) = payload {
            map.insert(
                "_ink_reason".to_string(),
                serde_json::Value::String(reason.to_string()),
            );
            map.insert(
                "_ink_corrects".to_string(),
                serde_json::Value::Number(serde_json::Number::from(original_id)),
            );
        }
        let merged =
            serde_json::to_vec(&payload).map_err(|e| InkError::InvalidJson(e.to_string()))?;

        validate_data(&merged)?;

        let id = self.meta.next_global_id;
        let prev_hash = self
            .last_hash_per_table
            .get(&table)
            .copied()
            .unwrap_or([0u8; 32]);
        let flags = FLAG_IS_CORRECTION;
        let correction_of = Some(original_id);

        let record_hash = compute_record_hash(
            id,
            timestamp,
            &table,
            &author,
            flags,
            correction_of,
            &merged,
            &prev_hash,
        );

        let signature = keypair
            .map(|kp| kp.sign(&record_hash))
            .unwrap_or(EMPTY_SIGNATURE);

        let record = Record {
            id,
            timestamp,
            table: table.clone(),
            author,
            data: merged,
            flags,
            correction_of,
            prev_hash,
            record_hash,
            signature,
        };

        let table_dir = self.data_dir.join(SEGMENTS_DIR).join(&table);
        fs::create_dir_all(&table_dir)?;
        self.rotate_if_needed(&table, &table_dir)?;

        if !self.writers.contains_key(&table) {
            let writer = create_first_writer(&table_dir, self.meta.segment_size_bytes)?;
            self.writers.insert(table.clone(), writer);
        }

        let writer = self.writers.get_mut(&table).unwrap();
        let byte_offset = writer.append_record(&record)?;
        let seg_seq = writer.sequence();

        self.index.insert(
            id,
            RecordLocation {
                table: table.clone(),
                segment_seq: seg_seq,
                byte_offset,
                timestamp,
                correction_of,
                record_hash,
            },
            correction_of,
        );

        // Advance global Merkle tree.
        self.merkle_tree.append(&record_hash);

        self.last_hash_per_table.insert(table.clone(), record_hash);
        self.meta.next_global_id = id + 1;

        // If this record belongs to the access registry, update materialized ACL.
        if table == SYSTEM_TABLE_ACCESS {
            let _ = self.acl.apply_record(&record);
        }

        let _ = self.save_meta();

        Ok(record)
    }

    // Access control & authorization

    /// Return a reference to the in-memory materialized ACL registry.
    pub fn acl(&self) -> &AclRegistry {
        &self.acl
    }

    /// Check if a public key is authorized to perform a role action on a table.
    pub fn is_authorized(&self, key: &[u8; 32], role: Role, table: &str) -> bool {
        self.acl.is_authorized(key, role, table, now_micros())
    }

    /// Grant a role on tables to a subject key, signed by an administrator key.
    pub fn grant(
        &mut self,
        admin_key: &Keypair,
        subject_key: [u8; 32],
        label: &str,
        role: Role,
        tables: Vec<String>,
        expires_at: Option<i64>,
    ) -> Result<Record> {
        let admin_pub = admin_key.public_key();
        if !self.acl.is_admin(&admin_pub, now_micros()) {
            return Err(InkError::AccessDenied {
                key: hex::encode(admin_pub),
                action: "GRANT".to_string(),
                table: SYSTEM_TABLE_ACCESS.to_string(),
            });
        }

        let action = AccessAction::Grant {
            subject_key,
            subject_label: label.to_string(),
            role,
            tables,
            expires_at,
            granted_by: admin_pub,
        };
        let payload =
            serde_json::to_vec(&action).map_err(|e| InkError::InvalidJson(e.to_string()))?;
        self.append_access_record(&payload, admin_key)
    }

    /// Revoke a role or table access from a subject key, signed by an administrator key.
    pub fn revoke(
        &mut self,
        admin_key: &Keypair,
        subject_key: [u8; 32],
        role: Option<Role>,
        tables: Vec<String>,
        reason: &str,
    ) -> Result<Record> {
        let admin_pub = admin_key.public_key();
        if !self.acl.is_admin(&admin_pub, now_micros()) {
            return Err(InkError::AccessDenied {
                key: hex::encode(admin_pub),
                action: "REVOKE".to_string(),
                table: SYSTEM_TABLE_ACCESS.to_string(),
            });
        }

        let action = AccessAction::Revoke {
            subject_key,
            role,
            tables,
            reason: reason.to_string(),
            revoked_by: admin_pub,
        };
        let payload =
            serde_json::to_vec(&action).map_err(|e| InkError::InvalidJson(e.to_string()))?;
        self.append_access_record(&payload, admin_key)
    }

    fn append_access_record(&mut self, payload: &[u8], admin_key: &Keypair) -> Result<Record> {
        self.append_signed_internal(SYSTEM_TABLE_ACCESS, payload, Some(admin_key))
    }

    fn ensure_writable(&self) -> Result<()> {
        if self.read_only {
            return Err(InkError::CorruptRecord {
                offset: 0,
                path: self.data_dir.display().to_string(),
                reason: "database was opened in read-only verification mode".into(),
            });
        }
        if self.corrupt {
            return Err(InkError::CorruptRecord {
                offset: 0,
                path: self.data_dir.display().to_string(),
                reason: "database contains integrity errors; writes are disabled".into(),
            });
        }
        Ok(())
    }

    fn ensure_writer_authorized(
        &self,
        table: &str,
        author: &[u8; 32],
        timestamp: i64,
    ) -> Result<()> {
        if table != SYSTEM_TABLE_ACCESS
            && self.acl.is_configured()
            && !self.acl.is_authorized(author, Role::Writer, table, timestamp)
            && !self.acl.is_authorized(author, Role::Admin, table, timestamp)
        {
            return Err(InkError::AccessDenied {
                key: hex::encode(author),
                action: "signed write".to_string(),
                table: table.to_string(),
            });
        }
        Ok(())
    }

    // Read path

    /// Read a single record by its global ID.
    ///
    /// Returns [`InkError::NotFound`] if the ID does not exist.
    pub fn get_record(&self, id: u64) -> Result<Record> {
        let loc = self.index.get(id).ok_or(InkError::NotFound(id))?;
        let seg_path = self.segment_path(&loc.table, loc.segment_seq, false);
        let sealed_path = self.segment_path(&loc.table, loc.segment_seq, true);

        // Try active first, then sealed.
        let path = if seg_path.exists() {
            seg_path
        } else {
            sealed_path
        };

        read_record_at(&path, loc.byte_offset)
    }

    /// Return the number of committed records in `table` in O(1) time.
    ///
    /// Returns [`InkError::TableNotFound`] if the table has no records.
    pub fn table_record_count(&self, table: &str) -> Result<usize> {
        let ids = self.index.ids_for_table(table);
        if ids.is_empty() {
            return Err(InkError::TableNotFound(table.to_string()));
        }
        Ok(ids.len())
    }

    /// Return all records in `table`, in insertion order (oldest first).
    ///
    /// Pass `limit = Some(n)` to cap the number of returned records.
    ///
    /// Returns [`InkError::TableNotFound`] if the table has no records.
    pub fn get_records_in_table(&self, table: &str, limit: Option<usize>) -> Result<Vec<Record>> {
        let ids = self.index.ids_for_table(table);
        if ids.is_empty() {
            return Err(InkError::TableNotFound(table.to_string()));
        }

        let target_ids = match limit {
            Some(n) => &ids[..n.min(ids.len())],
            None => ids,
        };

        let mut records = Vec::with_capacity(target_ids.len());
        let mut open_seg: Option<(u32, std::fs::File, PathBuf)> = None;

        for &id in target_ids {
            let loc = self.index.get(id).ok_or(InkError::NotFound(id))?;
            let need_open = open_seg
                .as_ref()
                .map(|(seq, _, _)| *seq != loc.segment_seq)
                .unwrap_or(true);
            if need_open {
                let seg_path = self.segment_path(&loc.table, loc.segment_seq, false);
                let path = if seg_path.exists() {
                    seg_path
                } else {
                    self.segment_path(&loc.table, loc.segment_seq, true)
                };
                let file = std::fs::File::open(&path)?;
                open_seg = Some((loc.segment_seq, file, path));
            }
            let (_, ref mut file, ref path) = open_seg.as_mut().ok_or(InkError::NotFound(id))?;
            records.push(crate::segment::read_record_from_file(
                file,
                path,
                loc.byte_offset,
            )?);
        }
        Ok(records)
    }

    /// Return the full history of a record: the original plus all corrections,
    /// in chronological order.
    ///
    /// Returns [`InkError::NotFound`] if `original_id` does not exist.
    pub fn get_history(&self, original_id: u64) -> Result<Vec<Record>> {
        // Verify the original record exists.
        let original = self.get_record(original_id)?;
        let mut history = vec![original];

        // Append corrections in the order they were written.
        for &corr_id in self.index.corrections_of(original_id) {
            history.push(self.get_record(corr_id)?);
        }

        Ok(history)
    }

    /// Generate an exportable Merkle inclusion proof for record #`id`.
    ///
    /// The proof demonstrates that record #`id` is committed into the global
    /// Merkle tree head without requiring the verifier to inspect any other records.
    pub fn get_inclusion_proof(&self, id: u64) -> Result<InclusionProof> {
        let loc = self.index.get(id).ok_or(InkError::NotFound(id))?;
        self.merkle_tree
            .inclusion_proof(id, &loc.record_hash)
            .ok_or_else(|| {
                InkError::ProofError(format!(
                    "failed to generate inclusion proof for record #{id}"
                ))
            })
    }

    /// Generate an exportable Merkle consistency proof between an earlier
    /// tree size `first_size` and the current tree size.
    pub fn get_consistency_proof(&self, first_size: u64) -> Result<ConsistencyProof> {
        self.merkle_tree
            .consistency_proof(first_size)
            .ok_or_else(|| {
                InkError::ProofError(format!(
                    "failed to generate consistency proof from size {first_size}"
                ))
            })
    }

    /// Return the root hash of the global Merkle tree (tree head).
    pub fn tree_head(&self) -> String {
        self.merkle_tree.root_hash_hex()
    }

    /// Return a reference to the global Merkle tree.
    pub fn merkle_tree(&self) -> &MerkleTree {
        &self.merkle_tree
    }

    // Verification

    /// Verify the full integrity of a single table.
    ///
    /// This method re-scans the segment files from scratch (independent of the
    /// in-memory index) and checks:
    ///
    /// 1. CRC32 of every frame.
    /// 2. `record_hash` matches the BLAKE3 recomputed from the record's fields.
    /// 3. The `prev_hash` chain is unbroken across consecutive records.
    ///
    /// Returns [`InkError::TableNotFound`] if the table directory does not exist.
    pub fn verify_table(&self, table: &str) -> Result<VerifyResult> {
        let table_dir = self.data_dir.join(SEGMENTS_DIR).join(table);
        if !table_dir.exists() {
            return Err(InkError::TableNotFound(table.to_string()));
        }

        let segments = list_table_segments(&table_dir)?;
        if segments.is_empty() {
            return Err(InkError::TableNotFound(table.to_string()));
        }

        let mut errors: Vec<VerifyError> = Vec::new();
        let mut records_checked: u64 = 0;
        let mut prev_record_hash: Option<[u8; 32]> = None;
        let mut records = Vec::new();

        for (_seq, path, _sealed) in &segments {
            let scan = match scan_segment(path) {
                Ok(scan) => scan,
                Err(error) => {
                    errors.push(VerifyError {
                        record_id: 0,
                        kind: VerifyErrorKind::IncompleteOrInvalidSegment,
                        description: format!("invalid segment '{}': {error}", path.display()),
                    });
                    continue;
                }
            };
            if let Some(offset) = scan.corrupt_at {
                errors.push(VerifyError {
                    record_id: scan.records.last().map(|(_, record)| record.id + 1).unwrap_or(0),
                    kind: VerifyErrorKind::ParseError,
                    description: format!("corrupt frame at offset {offset} in '{}'", path.display()),
                });
            }
            if let Some(offset) = scan.truncate_at {
                errors.push(VerifyError {
                    record_id: scan.records.last().map(|(_, record)| record.id + 1).unwrap_or(0),
                    kind: VerifyErrorKind::IncompleteOrInvalidSegment,
                    description: format!("incomplete frame at offset {offset} in '{}'", path.display()),
                });
            }
            records.extend(scan.records.into_iter().map(|(_, record)| record));
        }

        for record in records {
            if record.table != table {
                errors.push(VerifyError {
                    record_id: record.id,
                    kind: VerifyErrorKind::TableDirectoryMismatch,
                    description: format!(
                        "record #{} names table '{}' but is stored under '{}'",
                        record.id, record.table, table
                    ),
                });
            }
            let computed_hash = compute_record_hash(
                record.id,
                record.timestamp,
                &record.table,
                &record.author,
                record.flags,
                record.correction_of,
                &record.data,
                &record.prev_hash,
            );
            if computed_hash != record.record_hash {
                errors.push(VerifyError {
                    record_id: record.id,
                    kind: VerifyErrorKind::HashMismatch,
                    description: format!("record #{} has an invalid record hash", record.id),
                });
                continue;
            }

            if let Some(expected) = prev_record_hash {
                if record.prev_hash != expected {
                    errors.push(VerifyError {
                        record_id: record.id,
                        kind: VerifyErrorKind::ChainBreak,
                        description: format!("record #{} breaks the table hash chain", record.id),
                    });
                }
            } else if record.prev_hash != [0u8; 32] {
                errors.push(VerifyError {
                    record_id: record.id,
                    kind: VerifyErrorKind::ChainBreak,
                    description: format!("first record #{} has a non-zero previous hash", record.id),
                });
            }

            if let Err(error) = verify_signature(&record.author, &record.record_hash, &record.signature) {
                errors.push(VerifyError {
                    record_id: record.id,
                    kind: VerifyErrorKind::InvalidSignature,
                    description: format!("record #{} signature verification failed: {error}", record.id),
                });
            }

            prev_record_hash = Some(record.record_hash);
            records_checked += 1;
        }

        let errors = errors;
        let is_valid = errors.is_empty();
        Ok(VerifyResult {
            tables_checked: vec![table.to_string()],
            records_checked,
            is_valid,
            errors,
        })
    }

    /// Verify on-disk segments, global IDs, signatures, and access authority.
    pub fn verify_all(&self) -> Result<VerifyResult> {
        let segments_dir = self.data_dir.join(SEGMENTS_DIR);
        let mut tables = Vec::new();
        let mut all_records = Vec::new();
        let mut all_errors = self.scan_errors.clone();
        let mut records_checked = 0;

        if segments_dir.exists() {
            for entry in fs::read_dir(&segments_dir)? {
                let entry = entry?;
                if !entry.path().is_dir() {
                    continue;
                }
                let Some(table) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                tables.push(table.clone());
                match self.verify_table(&table) {
                    Ok(result) => {
                        records_checked += result.records_checked;
                        all_errors.extend(result.errors);
                    }
                    Err(error) => all_errors.push(VerifyError {
                        record_id: 0,
                        kind: VerifyErrorKind::IncompleteOrInvalidSegment,
                        description: format!("error verifying table '{table}': {error}"),
                    }),
                }

                for (_seq, path, _sealed) in list_table_segments(&entry.path())? {
                    if let Ok(scan) = scan_segment(&path) {
                        all_records.extend(scan.records.into_iter().map(|(_, record)| record));
                    }
                }
            }
        }
        tables.sort();
        all_records.sort_by_key(|record| record.id);

        let mut seen = HashSet::new();
        for (expected, record) in all_records.iter().enumerate() {
            if !seen.insert(record.id) || record.id != expected as u64 {
                all_errors.push(VerifyError {
                    record_id: record.id,
                    kind: VerifyErrorKind::GlobalIdDiscontinuity,
                    description: format!(
                        "expected global record ID {expected}, found #{}",
                        record.id
                    ),
                });
            }
        }

        let mut replayed_acl = AclRegistry::new();
        for record in &all_records {
            if record.table == SYSTEM_TABLE_ACCESS {
                if let Err(error) = replayed_acl.apply_record(record) {
                    all_errors.push(VerifyError {
                        record_id: record.id,
                        kind: VerifyErrorKind::InvalidSignature,
                        description: error.to_string(),
                    });
                }
            } else if replayed_acl.is_configured()
                && !replayed_acl.is_authorized(&record.author, Role::Writer, &record.table, record.timestamp)
            {
                all_errors.push(VerifyError {
                    record_id: record.id,
                    kind: VerifyErrorKind::UnauthorizedAuthor,
                    description: format!(
                        "author of record #{} lacked an active Writer grant for table '{}'",
                        record.id, record.table
                    ),
                });
                if record.author == ANONYMOUS_AUTHOR {
                    all_errors.push(VerifyError {
                        record_id: record.id,
                        kind: VerifyErrorKind::InvalidSignature,
                        description: format!(
                            "record #{} is unsigned in a database with access control",
                            record.id
                        ),
                    });
                }
            }
        }

        let mut expected_tree = MerkleTree::new();
        for record in &all_records {
            expected_tree.append(&record.record_hash);
        }
        if expected_tree.root_hash() != self.merkle_tree.root_hash() {
            all_errors.push(VerifyError {
                record_id: 0,
                kind: VerifyErrorKind::MerkleMismatch,
                description: format!(
                    "Merkle root on disk {} differs from the opened tree {}",
                    expected_tree.root_hash_hex(),
                    self.merkle_tree.root_hash_hex()
                ),
            });
        }

        Ok(VerifyResult {
            tables_checked: tables,
            records_checked,
            is_valid: all_errors.is_empty(),
            errors: all_errors,
        })
    }

    /// Verify a table without modifying any segment file.
    pub fn verify_table_read_only(&self, table: &str) -> Result<VerifyResult> {
        self.verify_table(table)
    }

    // Metadata / status

    /// Return the names of all tables that have at least one record.
    pub fn tables(&self) -> Vec<String> {
        self.index.tables()
    }

    /// Return a snapshot of the database's current state.
    pub fn status(&self) -> StoreStatus {
        let last_hash_per_table: HashMap<String, String> = self
            .last_hash_per_table
            .iter()
            .map(|(k, v)| (k.clone(), hex::encode(v)))
            .collect();

        StoreStatus {
            record_count: self.index.record_count(),
            table_count: self.index.table_count(),
            last_record_id: self.index.max_id(),
            last_hash_per_table,
            tree_head: self.merkle_tree.root_hash_hex(),
            database_id: self.meta.database_id.clone(),
            format_version: self.meta.format_version,
        }
    }

    /// Return the unique database identifier UUID.
    pub fn database_id(&self) -> &str {
        &self.meta.database_id
    }

    // Private helpers

    /// Rotate the active segment for `table` if it is full.
    fn rotate_if_needed(&mut self, table: &str, table_dir: &Path) -> Result<()> {
        if let Some(writer) = self.writers.get(table) {
            if !writer.is_full() {
                return Ok(());
            }
        } else {
            return Ok(()); // no writer yet — nothing to rotate
        }

        // Take the writer out, seal it, create a new one.
        let old_writer = self.writers.remove(table).unwrap();
        let new_seq = old_writer.sequence() + 1;
        old_writer.seal()?;

        let new_path = table_dir.join(format!("seg_{:06}.ink", new_seq));
        let new_writer = SegmentWriter::create(new_path, new_seq, self.meta.segment_size_bytes)?;
        self.writers.insert(table.to_string(), new_writer);
        Ok(())
    }

    /// Construct the path to a segment file.
    fn segment_path(&self, table: &str, sequence: u32, sealed: bool) -> PathBuf {
        let ext = if sealed { "sealed" } else { "ink" };
        self.data_dir
            .join(SEGMENTS_DIR)
            .join(table)
            .join(format!("seg_{:06}.{}", sequence, ext))
    }

    /// Persist `ink.meta` to disk.
    fn save_meta(&self) -> Result<()> {
        let path = self.data_dir.join(META_FILENAME);
        let json = serde_json::to_vec_pretty(&self.meta)
            .map_err(|e| InkError::InvalidMeta(e.to_string()))?;
        let tmp = self.data_dir.join("ink.meta.tmp");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp)?;
            f.write_all(&json)?;
            f.sync_all()?;
        }
        // On Windows, fs::rename fails if destination already exists.
        // On Linux it doesn't happen (??)
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
        fs::rename(&tmp, &path)?;
        Ok(())
    }
}

// Module-private helpers

struct TableScanResult {
    records: Vec<(u64, RecordLocation)>,
    last_hash: Option<[u8; 32]>,
    writer: Option<SegmentWriter>,
    errors: Vec<VerifyError>,
    corrupt: bool,
}

/// Scan all segments in a table directory and open an active writer.
///
/// Returns:
/// - A list of `(record_id, RecordLocation)` pairs for every valid record.
/// - The BLAKE3 hash of the last (highest-ID) record in this table.
/// - An optional [`SegmentWriter`] for the active segment (if one exists).
fn scan_and_open_table(
    table_dir: &Path,
    table_name: &str,
    max_seg_size: u64,
    recover_active_tail: bool,
) -> Result<TableScanResult> {
    let segments = list_table_segments(table_dir)?;

    let mut all_records: Vec<(u64, RecordLocation)> = Vec::new();
    let mut last_hash: Option<[u8; 32]> = None;
    let mut active_writer: Option<SegmentWriter> = None;
    let mut errors = Vec::new();
    let mut corrupt = false;

    for (seq, path, is_sealed) in &segments {
        let scan = match scan_segment(path) {
            Ok(scan) => scan,
            Err(error) => {
                corrupt = true;
                errors.push(VerifyError {
                    record_id: 0,
                    kind: VerifyErrorKind::IncompleteOrInvalidSegment,
                    description: format!("invalid segment '{}': {error}", path.display()),
                });
                continue;
            }
        };

        if let Some(offset) = scan.corrupt_at {
            corrupt = true;
            errors.push(VerifyError {
                record_id: scan.records.last().map(|(_, record)| record.id + 1).unwrap_or(0),
                kind: VerifyErrorKind::ParseError,
                description: format!("corrupt frame at offset {offset} in '{}'", path.display()),
            });
        }

        // Handle crash recovery: truncate the tail if needed.
        if let Some(trunc) = scan.truncate_at {
            if *is_sealed || !recover_active_tail || scan.corrupt_at.is_some() {
                corrupt = true;
                errors.push(VerifyError {
                    record_id: scan.records.last().map(|(_, record)| record.id + 1).unwrap_or(0),
                    kind: VerifyErrorKind::IncompleteOrInvalidSegment,
                    description: format!(
                        "incomplete frame at offset {trunc} in '{}'",
                        path.display()
                    ),
                });
            } else {
                let f = OpenOptions::new().write(true).open(path)?;
                f.set_len(trunc)?;
                f.sync_all()?;
            }
        }

        // Collect valid records into the index.
        for (byte_offset, record) in scan.records {
            if record.table != table_name {
                corrupt = true;
                errors.push(VerifyError {
                    record_id: record.id,
                    kind: VerifyErrorKind::TableDirectoryMismatch,
                    description: format!(
                        "record #{} names table '{}' but is stored under '{}'",
                        record.id, record.table, table_name
                    ),
                });
            }
            last_hash = Some(record.record_hash);
            all_records.push((
                record.id,
                RecordLocation {
                    table: table_name.to_string(),
                    segment_seq: *seq,
                    byte_offset,
                    timestamp: record.timestamp,
                    correction_of: record.correction_of,
                    record_hash: record.record_hash,
                },
            ));
        }

        // Open a writer for the active (non-sealed) segment.
        if !is_sealed && recover_active_tail && !corrupt {
            let writer = SegmentWriter::open(path.clone(), *seq, max_seg_size)?;
            active_writer = Some(writer);
        }
    }

    Ok(TableScanResult {
        records: all_records,
        last_hash,
        writer: active_writer,
        errors,
        corrupt,
    })
}

/// Create the first segment writer for a table that has no existing segments.
fn create_first_writer(table_dir: &Path, max_seg_size: u64) -> Result<SegmentWriter> {
    let path = table_dir.join("seg_000000.ink");
    SegmentWriter::create(path, 0, max_seg_size)
}

// Tests

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn fresh_store() -> (Store, tempfile::TempDir) {
        let dir = tempdir().unwrap();
        let store = Store::init(dir.path()).unwrap();
        (store, dir)
    }

    #[test]
    fn init_creates_meta_file() {
        let dir = tempdir().unwrap();
        let _store = Store::init(dir.path()).unwrap();
        assert!(dir.path().join("ink.meta").exists());
        assert!(dir.path().join("segments").is_dir());
    }

    #[test]
    fn init_twice_returns_error() {
        let dir = tempdir().unwrap();
        Store::init(dir.path()).unwrap();
        assert!(matches!(
            Store::init(dir.path()),
            Err(InkError::AlreadyInitialized(_))
        ));
    }

    #[test]
    fn open_missing_dir_returns_error() {
        assert!(matches!(
            Store::open(Path::new("/nonexistent/path/xyz")),
            Err(InkError::NotADatabase(_))
        ));
    }

    #[test]
    fn append_and_read_back() {
        let (mut store, _dir) = fresh_store();

        let data = b"{\"customer\":\"Alice\",\"amount\":1500}";
        let record = store.append("sales", data).unwrap();

        assert_eq!(record.id, 0);
        assert_eq!(record.table, "sales");
        assert_eq!(record.data, data);
        assert_eq!(record.prev_hash, [0u8; 32]); // first record

        let fetched = store.get_record(0).unwrap();
        assert_eq!(fetched.id, 0);
        assert_eq!(fetched.data, data);
    }

    #[test]
    fn id_is_monotonic_across_tables() {
        let (mut store, _dir) = fresh_store();

        let r0 = store.append("sales", b"{\"n\":0}").unwrap();
        let r1 = store.append("logs", b"{\"n\":1}").unwrap();
        let r2 = store.append("sales", b"{\"n\":2}").unwrap();

        assert_eq!(r0.id, 0);
        assert_eq!(r1.id, 1);
        assert_eq!(r2.id, 2);
    }

    #[test]
    fn hash_chain_links_records_within_table() {
        let (mut store, _dir) = fresh_store();

        let r0 = store.append("sales", b"{\"n\":0}").unwrap();
        let r1 = store.append("sales", b"{\"n\":1}").unwrap();
        let r2 = store.append("sales", b"{\"n\":2}").unwrap();

        assert_eq!(r0.prev_hash, [0u8; 32]); // genesis
        assert_eq!(r1.prev_hash, r0.record_hash);
        assert_eq!(r2.prev_hash, r1.record_hash);
    }

    #[test]
    fn hash_chain_is_per_table() {
        let (mut store, _dir) = fresh_store();

        let s0 = store.append("sales", b"{\"n\":0}").unwrap();
        let _l0 = store.append("logs", b"{\"n\":0}").unwrap(); // different table
        let s1 = store.append("sales", b"{\"n\":1}").unwrap();

        // sales chain: s0 → s1 (logs record is not in the chain)
        assert_eq!(s0.prev_hash, [0u8; 32]);
        assert_eq!(s1.prev_hash, s0.record_hash);
    }

    #[test]
    fn get_records_in_table() {
        let (mut store, _dir) = fresh_store();

        for i in 0..5u64 {
            store
                .append("sales", format!("{{\"n\":{i}}}").as_bytes())
                .unwrap();
        }

        let records = store.get_records_in_table("sales", None).unwrap();
        assert_eq!(records.len(), 5);
        for (i, r) in records.iter().enumerate() {
            assert_eq!(r.id, i as u64);
        }
    }

    #[test]
    fn get_records_with_limit() {
        let (mut store, _dir) = fresh_store();
        for i in 0..10u64 {
            store
                .append("t", format!("{{\"n\":{i}}}").as_bytes())
                .unwrap();
        }
        let records = store.get_records_in_table("t", Some(3)).unwrap();
        assert_eq!(records.len(), 3);
    }

    #[test]
    fn get_missing_table_returns_error() {
        let (store, _dir) = fresh_store();
        assert!(matches!(
            store.get_records_in_table("missing", None),
            Err(InkError::TableNotFound(_))
        ));
    }

    #[test]
    fn verify_clean_database() {
        let (mut store, _dir) = fresh_store();
        for i in 0..5u64 {
            store
                .append("sales", format!("{{\"n\":{i}}}").as_bytes())
                .unwrap();
        }
        let result = store.verify_table("sales").unwrap();
        assert!(result.is_valid);
        assert_eq!(result.records_checked, 5);
        assert!(result.errors.is_empty());
    }

    #[test]
    fn verify_all_clean() {
        let (mut store, _dir) = fresh_store();
        store.append("sales", b"{\"n\":1}").unwrap();
        store.append("logs", b"{\"n\":1}").unwrap();

        let result = store.verify_all().unwrap();
        assert!(result.is_valid);
        assert_eq!(result.records_checked, 2);
    }

    #[test]
    fn persist_and_reopen() {
        let dir = tempdir().unwrap();

        // Write records, then drop the store.
        {
            let mut store = Store::init(dir.path()).unwrap();
            store.append("sales", b"{\"amount\":100}").unwrap();
            store.append("sales", b"{\"amount\":200}").unwrap();
        }

        // Reopen and verify the records are still there.
        let store = Store::open(dir.path()).unwrap();
        let records = store.get_records_in_table("sales", None).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].id, 0);
        assert_eq!(records[1].id, 1);
        assert_eq!(records[1].prev_hash, records[0].record_hash);
    }

    #[test]
    fn correction_links_to_original() {
        let (mut store, _dir) = fresh_store();

        let orig = store.append("sales", b"{\"amount\":100}").unwrap();
        let corr = store
            .append_correction(orig.id, b"{\"amount\":120}", "typo in amount")
            .unwrap();

        assert!(corr.is_correction());
        assert_eq!(corr.correction_of, Some(orig.id));

        let history = store.get_history(orig.id).unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].id, orig.id);
        assert_eq!(history[1].id, corr.id);
    }

    #[test]
    fn tables_list() {
        let (mut store, _dir) = fresh_store();
        store.append("zzz", b"{}").unwrap();
        store.append("aaa", b"{}").unwrap();
        store.append("mmm", b"{}").unwrap();

        let tables = store.tables();
        assert_eq!(tables, vec!["aaa", "mmm", "zzz"]);
    }

    #[test]
    fn status_counts() {
        let (mut store, _dir) = fresh_store();
        store.append("a", b"{}").unwrap();
        store.append("b", b"{}").unwrap();
        store.append("a", b"{}").unwrap();

        let st = store.status();
        assert_eq!(st.record_count, 3);
        assert_eq!(st.table_count, 2);
        assert_eq!(st.last_record_id, Some(2));
    }

    #[test]
    fn append_signed_record_and_verify() {
        let (mut store, _dir) = fresh_store();
        let kp = Keypair::generate();

        let r = store
            .append_signed("sales", b"{\"amount\":500}", Some(&kp))
            .unwrap();

        assert_eq!(r.author, kp.public_key());
        assert_ne!(r.signature, EMPTY_SIGNATURE);

        let v = store.verify_table("sales").unwrap();
        assert!(v.is_valid);
    }

    #[test]
    fn generic_writes_cannot_target_reserved_tables() {
        let dir = tempdir().unwrap();
        let (mut store, admin) = Store::init_with_admin(dir.path(), None).unwrap();
        let before = store.status().record_count;
        assert!(store.bootstrap_admin(&Keypair::generate()).is_err());

        assert!(store.append("_ink_access", br#"{}"#).is_err());
        assert!(store
            .append_signed("_ink_access", br#"{}"#, Some(&admin))
            .is_err());
        assert!(store
            .append_signed_with_signature(
                "_ink_access",
                br#"{}"#,
                admin.public_key(),
                admin.sign(&[0u8; 32]),
                store.next_global_id(),
                now_micros(),
            )
            .is_err());
        assert!(store
            .append_correction_signed(0, br#"{}"#, "reserved table", Some(&admin))
            .is_err());
        assert_eq!(store.status().record_count, before);

        let subject = Keypair::generate();
        store
            .grant(&admin, subject.public_key(), "reader", Role::Reader, vec!["*".into()], None)
            .unwrap();
        store
            .revoke(&admin, subject.public_key(), None, vec!["*".into()], "done")
            .unwrap();
    }

    #[test]
    fn acl_database_accepts_only_authorized_signed_data_writes() {
        let dir = tempdir().unwrap();
        let (mut store, admin) = Store::init_with_admin(dir.path(), None).unwrap();
        let writer = Keypair::generate();
        let unauthorized = Keypair::generate();
        store
            .grant(
                &admin,
                writer.public_key(),
                "writer",
                Role::Writer,
                vec!["sales".into()],
                None,
            )
            .unwrap();

        assert!(store.append("sales", br#"{"amount":1}"#).is_err());
        assert!(store
            .append_signed("sales", br#"{"amount":1}"#, Some(&unauthorized))
            .is_err());
        let record = store
            .append_signed("sales", br#"{"amount":1}"#, Some(&writer))
            .unwrap();
        assert_eq!(record.author, writer.public_key());
    }

    #[test]
    fn opening_rejects_anonymous_non_admin_and_forged_access_records() {
        use crate::auth::AccessAction;
        use crate::crypto::{ANONYMOUS_AUTHOR, EMPTY_SIGNATURE};
        use crate::segment::write_record_frame;

        fn record(
            id: u64,
            data: Vec<u8>,
            signer: Option<&Keypair>,
            prev_hash: [u8; 32],
        ) -> Record {
            let timestamp = now_micros();
            let author = signer.map(Keypair::public_key).unwrap_or(ANONYMOUS_AUTHOR);
            let record_hash = compute_record_hash(
                id,
                timestamp,
                SYSTEM_TABLE_ACCESS,
                &author,
                0,
                None,
                &data,
                &prev_hash,
            );
            Record {
                id,
                timestamp,
                table: SYSTEM_TABLE_ACCESS.into(),
                author,
                data,
                flags: 0,
                correction_of: None,
                prev_hash,
                record_hash,
                signature: signer
                    .map(|key| key.sign(&record_hash))
                    .unwrap_or(EMPTY_SIGNATURE),
            }
        }

        fn add_raw_record(dir: &Path, rec: &Record, first: bool) {
            let table_dir = dir.join(SEGMENTS_DIR).join(SYSTEM_TABLE_ACCESS);
            fs::create_dir_all(&table_dir).unwrap();
            let path = table_dir.join("seg_000000.ink");
            if first {
                let mut writer = SegmentWriter::create(path, 0, DEFAULT_SEGMENT_SIZE_BYTES).unwrap();
                writer.append_record(rec).unwrap();
            } else {
                let mut file = OpenOptions::new().append(true).open(path).unwrap();
                write_record_frame(&mut file, rec).unwrap();
            }
        }

        let anon_dir = tempdir().unwrap();
        drop(Store::init(anon_dir.path()).unwrap());
        let admin = Keypair::generate();
        let genesis = create_genesis_admin_payload(&admin.public_key());
        add_raw_record(anon_dir.path(), &record(0, genesis, None, [0; 32]), true);
        assert!(Store::open(anon_dir.path()).is_err());

        let outsider_dir = tempdir().unwrap();
        let (outsider_store, trusted_admin) =
            Store::init_with_admin(outsider_dir.path(), None).unwrap();
        let outsider = Keypair::generate();
        let outsider_grant = AccessAction::Grant {
            subject_key: outsider.public_key(),
            subject_label: "forged-admin".into(),
            role: Role::Admin,
            tables: vec!["*".into()],
            expires_at: None,
            granted_by: trusted_admin.public_key(),
        };
        let genesis = outsider_store.get_record(0).unwrap();
        drop(outsider_store);
        add_raw_record(
            outsider_dir.path(),
            &record(
                1,
                serde_json::to_vec(&outsider_grant).unwrap(),
                Some(&outsider),
                genesis.record_hash,
            ),
            false,
        );
        assert!(Store::open(outsider_dir.path()).is_err());

        let forged_dir = tempdir().unwrap();
        let (forged_store, trusted_admin) =
            Store::init_with_admin(forged_dir.path(), None).unwrap();
        let reader = Keypair::generate();
        let forged_grant = AccessAction::Grant {
            subject_key: reader.public_key(),
            subject_label: "reader".into(),
            role: Role::Reader,
            tables: vec!["sales".into()],
            expires_at: None,
            granted_by: Keypair::generate().public_key(),
        };
        let genesis = forged_store.get_record(0).unwrap();
        drop(forged_store);
        add_raw_record(
            forged_dir.path(),
            &record(
                1,
                serde_json::to_vec(&forged_grant).unwrap(),
                Some(&trusted_admin),
                genesis.record_hash,
            ),
            false,
        );
        assert!(Store::open(forged_dir.path()).is_err());
    }

    #[test]
    fn inclusion_proof_generation_and_verification() {
        let (mut store, _dir) = fresh_store();
        for i in 0..5 {
            store
                .append("sales", format!("{{\"val\":{i}}}").as_bytes())
                .unwrap();
        }

        for id in 0..5 {
            let proof = store.get_inclusion_proof(id).unwrap();
            assert_eq!(proof.leaf_index, id);
            assert_eq!(proof.tree_size, 5);
            assert!(crate::merkle::verify_inclusion(&proof));
        }
    }

    #[test]
    fn consistency_proof_generation_and_verification() {
        let (mut store, _dir) = fresh_store();
        for i in 0..3 {
            store
                .append("sales", format!("{{\"val\":{i}}}").as_bytes())
                .unwrap();
        }
        let proof = store.get_consistency_proof(2).unwrap();
        assert_eq!(proof.first_size, 2);
        assert_eq!(proof.second_size, 3);
        assert!(crate::merkle::verify_consistency(&proof));
    }

    #[test]
    fn store_init_with_admin_and_acl_reopen() {
        let dir = tempdir().unwrap();
        let (mut store, admin_kp) = Store::init_with_admin(dir.path(), None).unwrap();

        assert!(store.acl().is_admin(&admin_kp.public_key(), now_micros()));

        let alice_kp = Keypair::generate();
        let alice_pub = alice_kp.public_key();

        // Grant Alice writer role on "sales"
        store
            .grant(
                &admin_kp,
                alice_pub,
                "alice",
                Role::Writer,
                vec!["sales".to_string()],
                None,
            )
            .unwrap();

        assert!(store.is_authorized(&alice_pub, Role::Writer, "sales"));
        assert!(!store.is_authorized(&alice_pub, Role::Writer, "invoices"));

        // Non-admin cannot grant
        let bob_kp = Keypair::generate();
        let grant_err = store.grant(
            &alice_kp,
            bob_kp.public_key(),
            "bob",
            Role::Writer,
            vec!["sales".to_string()],
            None,
        );
        assert!(grant_err.is_err());

        // Reopen store from disk and verify ACL was rebuilt from _ink_access
        let store2 = Store::open(dir.path()).unwrap();
        assert!(store2.is_authorized(&alice_pub, Role::Writer, "sales"));
        assert!(store2.acl().is_admin(&admin_kp.public_key(), now_micros()));

        // Verification of _ink_access passes
        let v = store2.verify_table(SYSTEM_TABLE_ACCESS).unwrap();
        assert!(v.is_valid);
        assert_eq!(v.records_checked, 2); // Record 0 (genesis) + Record 1 (grant alice)
    }

    #[test]
    fn store_revoke_updates_acl() {
        let dir = tempdir().unwrap();
        let (mut store, admin_kp) = Store::init_with_admin(dir.path(), None).unwrap();
        let alice_kp = Keypair::generate();
        let alice_pub = alice_kp.public_key();

        store
            .grant(
                &admin_kp,
                alice_pub,
                "alice",
                Role::Writer,
                vec!["sales".to_string()],
                None,
            )
            .unwrap();
        assert!(store.is_authorized(&alice_pub, Role::Writer, "sales"));

        // Revoke
        store
            .revoke(
                &admin_kp,
                alice_pub,
                Some(Role::Writer),
                vec!["sales".to_string()],
                "transfer",
            )
            .unwrap();
        assert!(!store.is_authorized(&alice_pub, Role::Writer, "sales"));

        let store2 = Store::open(dir.path()).unwrap();
        assert!(!store2.is_authorized(&alice_pub, Role::Writer, "sales"));
    }

    #[test]
    fn table_record_count_matches_and_errors_when_missing() {
        let dir = tempdir().unwrap();
        let mut store = Store::init(dir.path()).unwrap();
        assert!(matches!(
            store.table_record_count("orders"),
            Err(InkError::TableNotFound(_))
        ));
        store.append("orders", br#"{"n":1}"#).unwrap();
        store.append("orders", br#"{"n":2}"#).unwrap();
        assert_eq!(store.table_record_count("orders").unwrap(), 2);
    }
}
