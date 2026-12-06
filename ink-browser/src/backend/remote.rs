//! Remote TCP backend implementation for Ink Browser.

use super::{
    AccessGrantInfo, Backend, ClusterStatus, ConnectionMode, ConsistencyProofInfo,
    InclusionProofInfo, MerkleNodeInfo, PageResult, RecordDetail, RecordSummary, SessionInfo,
    TableInfo, TreeHeadInfo, VerifySummary,
};
use crate::error::BackendError;
use ink_client::{ClientQueryResult, Connection};
use ink_core::auth::{AccessAction, Role};
use ink_core::Keypair;
use ink_query::{
    QueryResult, RecordSummary as QueryRecordSummary, StatusSummary,
    VerifySummary as QueryVerifySummary,
};
use std::collections::{BTreeSet, HashMap};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Remote backend communicating with an `ink-server` daemon over IWP/1.0 TCP.
pub struct RemoteBackend {
    runtime: tokio::runtime::Runtime,
    connection: Mutex<Connection>,
    session: SessionInfo,
}

impl RemoteBackend {
    /// Connect to a remote Ink TCP server and authenticate via Ed25519 challenge-response.
    pub fn connect(
        host: &str,
        port: u16,
        tls: bool,
        keypair: Keypair,
    ) -> Result<Self, BackendError> {
        if tls {
            return Err(BackendError::Other(
                "TLS 1.3 transport is not yet wired in this build; connect over a loopback/trusted network or TLS reverse proxy."
                    .into(),
            ));
        }

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| BackendError::Other(format!("Failed to initialize async runtime: {e}")))?;

        let addr = format!("{host}:{port}");
        let mut conn = runtime.block_on(Connection::connect(&addr, &keypair, None))?;
        let latency_ms = runtime
            .block_on(conn.ping())
            .ok()
            .map(|d| d.as_millis() as u64);
        let head = runtime.block_on(conn.get_tree_head("*")).ok();

        let roles: Vec<Role> = conn
            .roles()
            .iter()
            .filter_map(|r| Role::from_str(r).ok())
            .collect();

        let database_id = uuid::Uuid::from_bytes(conn.database_id()).to_string();
        let pubkey = keypair.public_key();

        let session = SessionInfo {
            mode: ConnectionMode::Server {
                host: host.to_string(),
                port,
                tls,
            },
            public_key: pubkey,
            public_key_hex: hex::encode(pubkey),
            database_id,
            roles,
            table_scopes: vec!["*".to_string()],
            latency_ms,
            tree_size: head.as_ref().map(|h| h.tree_size).unwrap_or(0),
            tree_head: head.as_ref().map(|h| h.root_hash).unwrap_or([0u8; 32]),
        };

        Ok(Self {
            runtime,
            connection: Mutex::new(conn),
            session,
        })
    }

    fn run_query(&self, iql: &str) -> Result<ClientQueryResult, BackendError> {
        let mut conn = self
            .connection
            .lock()
            .map_err(|e| BackendError::Other(e.to_string()))?;
        self.runtime
            .block_on(conn.query(iql))
            .map_err(map_client_error)
    }
}

impl Backend for RemoteBackend {
    fn execute_iql(&self, query: &str) -> Result<QueryResult, BackendError> {
        let res = self.run_query(query)?;
        Ok(client_result_to_query_result(res))
    }

    fn list_tables(&self) -> Result<Vec<TableInfo>, BackendError> {
        let res = self.run_query("TABLES")?;
        let mut tables = Vec::new();
        for row in res.rows {
            if let Some(name) = row.get("table_name").and_then(|v| v.as_str()) {
                let count_q = format!("COUNT FROM \"{}\"", escape_iql_str(name));
                let record_count = self
                    .run_query(&count_q)
                    .ok()
                    .and_then(|r| {
                        r.rows
                            .first()
                            .and_then(|v| v.get("result"))
                            .and_then(|v| v.as_f64())
                    })
                    .map(|n| n as u64)
                    .unwrap_or(0);
                tables.push(TableInfo {
                    name: name.to_string(),
                    record_count,
                });
            }
        }
        Ok(tables)
    }

    fn read_page(
        &self,
        table: &str,
        filter: Option<&str>,
        order: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<PageResult, BackendError> {
        let where_clause = filter
            .map(str::trim)
            .filter(|f| !f.is_empty())
            .map(|f| format!(" WHERE {f}"))
            .unwrap_or_default();
        let order_clause = order
            .map(str::trim)
            .filter(|o| !o.is_empty())
            .map(|o| format!(" ORDER BY {o}"))
            .unwrap_or_default();

        let count_iql = format!("COUNT FROM \"{}\"{}", escape_iql_str(table), where_clause);
        let total_records = self
            .run_query(&count_iql)
            .ok()
            .and_then(|r| {
                r.rows
                    .first()
                    .and_then(|v| v.get("result"))
                    .and_then(|v| v.as_f64())
            })
            .map(|n| n as u64)
            .unwrap_or(0);

        let read_iql = format!(
            "READ FROM \"{}\"{}{} LIMIT {} OFFSET {}",
            escape_iql_str(table),
            where_clause,
            order_clause,
            limit,
            offset
        );
        let res = self.run_query(&read_iql)?;

        let mut dynamic_cols = BTreeSet::new();
        let mut records = Vec::with_capacity(res.rows.len());
        for row in &res.rows {
            let detail = row_json_to_record_detail(table, row);
            if let serde_json::Value::Object(ref map) = detail.parsed_data {
                for key in map.keys() {
                    dynamic_cols.insert(key.clone());
                }
            }
            records.push(detail);
        }

        Ok(PageResult {
            table: table.to_string(),
            total_records,
            offset,
            limit,
            dynamic_columns: dynamic_cols.into_iter().collect(),
            records,
        })
    }

    fn get_record(&self, id: u64) -> Result<RecordDetail, BackendError> {
        let tables = self.list_tables()?;
        for tbl in tables {
            let iql = format!(
                "READ FROM \"{}\" WHERE id = {}",
                escape_iql_str(&tbl.name),
                id
            );
            if let Ok(res) = self.run_query(&iql) {
                if let Some(row) = res.rows.first() {
                    return Ok(row_json_to_record_detail(&tbl.name, row));
                }
            }
        }
        Err(BackendError::RecordNotFound(id))
    }

    fn get_history(&self, id: u64) -> Result<Vec<RecordDetail>, BackendError> {
        let iql = format!("HISTORY OF record #{id}");
        let res = self.run_query(&iql)?;
        Ok(res
            .rows
            .iter()
            .map(|row| row_json_to_record_detail("", row))
            .collect())
    }

    fn append_record(
        &self,
        table: &str,
        data: serde_json::Value,
    ) -> Result<RecordSummary, BackendError> {
        let mut conn = self
            .connection
            .lock()
            .map_err(|e| BackendError::Other(e.to_string()))?;
        let res = self
            .runtime
            .block_on(conn.append(table, &data.to_string()))
            .map_err(map_client_error)?;

        Ok(RecordSummary {
            id: res.record_id,
            hash: decode_hex_32(&res.record_hash),
            timestamp: res.timestamp_us as i64,
        })
    }

    fn correct_record(
        &self,
        orig_id: u64,
        data: serde_json::Value,
        reason: &str,
    ) -> Result<RecordSummary, BackendError> {
        let iql = format!(
            "CORRECT record #{} WITH {}, reason: \"{}\"",
            orig_id,
            data,
            escape_iql_str(reason)
        );
        let res = self.run_query(&iql)?;
        let row = res
            .rows
            .first()
            .ok_or_else(|| BackendError::Other("Empty correction response from server".into()))?;
        let id = row.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
        let hash_hex = row.get("hash").and_then(|v| v.as_str()).unwrap_or("");
        Ok(RecordSummary {
            id,
            hash: decode_hex_32(hash_hex),
            timestamp: now_micros(),
        })
    }

    fn verify(&self, target_table: Option<&str>) -> Result<VerifySummary, BackendError> {
        let iql = match target_table {
            Some(tbl) => format!("VERIFY \"{}\"", escape_iql_str(tbl)),
            None => "VERIFY ALL".to_string(),
        };
        let res = self.run_query(&iql)?;
        let row = res
            .rows
            .first()
            .ok_or_else(|| BackendError::Other("Empty verification response from server".into()))?;
        let is_valid = row
            .get("is_valid")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let records_checked = row
            .get("records_checked")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let errors: Vec<String> = row
            .get("errors")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| item.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();

        Ok(VerifySummary {
            is_valid,
            records_checked,
            errors,
            broken_record_id: None,
        })
    }

    fn get_tree_head(&self) -> Result<TreeHeadInfo, BackendError> {
        let mut conn = self
            .connection
            .lock()
            .map_err(|e| BackendError::Other(e.to_string()))?;
        let head = self
            .runtime
            .block_on(conn.get_tree_head("*"))
            .map_err(map_client_error)?;
        Ok(TreeHeadInfo {
            tree_size: head.tree_size,
            root_hash: head.root_hash,
        })
    }

    fn get_merkle_nodes(&self) -> Result<Vec<MerkleNodeInfo>, BackendError> {
        Err(BackendError::Other(
            "Full Merkle tree visualization is available in Local mode. Use the Proofs tab for remote inclusion proofs."
                .into(),
        ))
    }

    fn get_inclusion_proof(&self, record_id: u64) -> Result<InclusionProofInfo, BackendError> {
        let mut conn = self
            .connection
            .lock()
            .map_err(|e| BackendError::Other(e.to_string()))?;
        let head = self
            .runtime
            .block_on(conn.get_tree_head("*"))
            .map_err(map_client_error)?;
        let proof = self
            .runtime
            .block_on(conn.get_proof("*", record_id))
            .map_err(map_client_error)?;
        Ok(InclusionProofInfo {
            record_id: proof.record_id,
            tree_size: proof.tree_size,
            root_hash: head.root_hash,
            audit_path: proof.audit_path,
        })
    }

    fn get_consistency_proof(
        &self,
        _first: u64,
        _second: u64,
    ) -> Result<ConsistencyProofInfo, BackendError> {
        Err(BackendError::Other(
            "Consistency proofs are currently available in Local mode.".into(),
        ))
    }

    fn get_status(&self) -> Result<ClusterStatus, BackendError> {
        let res = self.run_query("STATUS")?;
        let mut record_count = 0u64;
        let mut table_count = 0usize;
        let mut tree_head = String::new();
        for row in res.rows {
            let prop = row.get("property").and_then(|v| v.as_str()).unwrap_or("");
            match prop {
                "record_count" => {
                    record_count = row.get("value").and_then(|v| v.as_u64()).unwrap_or(0);
                }
                "table_count" => {
                    table_count = row.get("value").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                }
                "tree_head" => {
                    tree_head = row
                        .get("value")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                }
                _ => {}
            }
        }
        Ok(ClusterStatus {
            record_count,
            table_count,
            tree_head,
            peers: Vec::new(),
            quorum: 1,
        })
    }

    fn list_access(&self) -> Result<Vec<AccessGrantInfo>, BackendError> {
        let res = self.run_query("READ FROM \"_ink_access\"")?;
        let now = now_micros();
        let mut active: HashMap<([u8; 32], Role, String), AccessGrantInfo> = HashMap::new();

        for row in res.rows {
            let record_id = row.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
            let Some(data) = row.get("data") else {
                continue;
            };
            let Ok(action) = serde_json::from_value::<AccessAction>(data.clone()) else {
                continue;
            };
            match action {
                AccessAction::Grant {
                    subject_key,
                    subject_label,
                    role,
                    tables,
                    expires_at,
                    granted_by,
                } => {
                    let is_expired = expires_at.map(|exp| now > exp).unwrap_or(false);
                    for tbl in &tables {
                        active.insert(
                            (subject_key, role, tbl.clone()),
                            AccessGrantInfo {
                                subject_key,
                                subject_label: subject_label.clone(),
                                role,
                                tables: vec![tbl.clone()],
                                expires_at,
                                granted_by,
                                record_id,
                                is_expired,
                            },
                        );
                    }
                }
                AccessAction::Revoke {
                    subject_key,
                    role,
                    tables,
                    ..
                } => {
                    active.retain(|(k, r, t), _| {
                        let key_match = *k == subject_key;
                        let role_match = role.map(|rr| rr == *r).unwrap_or(true);
                        let tbl_match = tables.iter().any(|rt| rt == "*" || rt == t);
                        !(key_match && role_match && tbl_match)
                    });
                }
                AccessAction::RotateKey { .. } | AccessAction::AuditSummary { .. } => {}
            }
        }

        let mut list: Vec<AccessGrantInfo> = active.into_values().collect();
        list.sort_by_key(|g| g.record_id);
        Ok(list)
    }

    fn grant(
        &self,
        _subject_key: [u8; 32],
        _label: &str,
        _role: Role,
        _tables: Vec<String>,
        _expires_at: Option<i64>,
    ) -> Result<RecordSummary, BackendError> {
        Err(BackendError::Other(
            "Remote access mutations are not supported over IWP; use Local mode or the ink access CLI."
                .into(),
        ))
    }

    fn revoke(
        &self,
        _subject_key: [u8; 32],
        _role: Option<Role>,
        _tables: Vec<String>,
        _reason: &str,
    ) -> Result<RecordSummary, BackendError> {
        Err(BackendError::Other(
            "Remote access mutations are not supported over IWP; use Local mode or the ink access CLI."
                .into(),
        ))
    }

    fn session_info(&self) -> &SessionInfo {
        &self.session
    }

    fn close(&mut self) {}
}

fn map_client_error(err: ink_client::ClientError) -> BackendError {
    match err {
        ink_client::ClientError::AccessDenied(msg) => BackendError::AccessDenied(msg),
        ink_client::ClientError::AuthFailed { reason, .. } => BackendError::AccessDenied(reason),
        ink_client::ClientError::QueryFailed(msg) => BackendError::QueryFailed(msg),
        other => BackendError::Client(other),
    }
}

fn escape_iql_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn decode_hex_32(hex_str: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Ok(bytes) = hex::decode(hex_str) {
        if bytes.len() == 32 {
            out.copy_from_slice(&bytes);
        }
    }
    out
}

fn now_micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

fn row_json_to_record_detail(table: &str, row: &serde_json::Value) -> RecordDetail {
    let id = row.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
    let timestamp = row.get("timestamp").and_then(|v| v.as_i64()).unwrap_or(0);
    let author_str = row.get("author").and_then(|v| v.as_str()).unwrap_or("");
    let author = decode_hex_32(author_str);
    let author_hex = if author_str.len() >= 12 {
        format!("{}…", &author_str[..12])
    } else {
        author_str.to_string()
    };
    let hash_str = row.get("hash").and_then(|v| v.as_str()).unwrap_or("");
    let record_hash = decode_hex_32(hash_str);
    let parsed_data = row.get("data").cloned().unwrap_or(serde_json::Value::Null);
    let data_json = parsed_data.to_string();
    let is_correction = row
        .get("is_correction")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let correction_of = row.get("correction_of").and_then(|v| v.as_u64());

    RecordDetail {
        id,
        timestamp,
        table: table.to_string(),
        author,
        author_hex,
        author_label: None,
        flags: if is_correction { 0x01 } else { 0 },
        is_correction,
        correction_of,
        prev_hash: [0u8; 32],
        record_hash,
        signature: [0u8; 64],
        data_json,
        parsed_data,
    }
}

fn client_result_to_query_result(res: ClientQueryResult) -> QueryResult {
    let cols = &res.columns;
    if cols.iter().any(|c| c == "table_name") {
        let tables = res
            .rows
            .into_iter()
            .filter_map(|r| {
                r.get("table_name")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string)
            })
            .collect();
        return QueryResult::Tables(tables);
    }

    if cols.iter().any(|c| c == "is_valid") {
        let row = res.rows.first();
        let is_valid = row
            .and_then(|r| r.get("is_valid"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let records_checked = row
            .and_then(|r| r.get("records_checked"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let errors = row
            .and_then(|r| r.get("errors"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
        return QueryResult::Verification(QueryVerifySummary {
            is_valid,
            records_checked,
            tables_checked: Vec::new(),
            errors,
        });
    }

    if *cols == ["property", "value"] {
        let mut record_count = 0u64;
        let mut table_count = 0usize;
        let mut tree_head = String::new();
        for row in res.rows {
            match row.get("property").and_then(|v| v.as_str()).unwrap_or("") {
                "record_count" => {
                    record_count = row.get("value").and_then(|v| v.as_u64()).unwrap_or(0);
                }
                "table_count" => {
                    table_count = row.get("value").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                }
                "tree_head" => {
                    tree_head = row
                        .get("value")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                }
                _ => {}
            }
        }
        return QueryResult::Status(StatusSummary {
            record_count,
            table_count,
            tree_head,
            last_record_id: None,
            tables: std::collections::BTreeMap::new(),
        });
    }

    if *cols == ["group", "value"] {
        let pairs = res
            .rows
            .into_iter()
            .map(|r| {
                let g = r
                    .get("group")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let v = r.get("value").and_then(|v| v.as_f64()).unwrap_or(0.0);
                (g, v)
            })
            .collect();
        return QueryResult::Grouped(pairs);
    }

    if *cols == ["result"] {
        let val = res
            .rows
            .first()
            .and_then(|r| r.get("result"))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        return QueryResult::Scalar(val);
    }

    if *cols == ["id", "status", "hash"] {
        let row = res.rows.first();
        let summary = QueryRecordSummary {
            id: row
                .and_then(|r| r.get("id"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            timestamp: 0,
            table: String::new(),
            author: String::new(),
            flags: 0,
            is_correction: false,
            correction_of: None,
            prev_hash: String::new(),
            data: serde_json::Value::Null,
            hash: row
                .and_then(|r| r.get("hash"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        };
        return QueryResult::Appended(summary);
    }

    let records = res
        .rows
        .into_iter()
        .map(|row| QueryRecordSummary {
            id: row.get("id").and_then(|v| v.as_u64()).unwrap_or(0),
            timestamp: row.get("timestamp").and_then(|v| v.as_i64()).unwrap_or(0),
            table: String::new(),
            author: row
                .get("author")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            flags: 0,
            is_correction: false,
            correction_of: None,
            prev_hash: String::new(),
            data: row.get("data").cloned().unwrap_or(serde_json::Value::Null),
            hash: row
                .get("hash")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        })
        .collect();
    QueryResult::Records(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_escape_iql_str() {
        assert_eq!(escape_iql_str("orders"), "orders");
        assert_eq!(escape_iql_str(r#"a"b\c"#), r#"a\"b\\c"#);
    }

    #[test]
    fn test_decode_hex_32() {
        let valid = "ab".repeat(32);
        assert_eq!(decode_hex_32(&valid), [0xab; 32]);
        assert_eq!(decode_hex_32("short"), [0u8; 32]);
    }

    #[test]
    fn test_client_result_to_query_result_tables_and_scalar() {
        let tables_res = ClientQueryResult {
            columns: vec!["table_name".into()],
            rows: vec![
                serde_json::json!({"table_name": "orders"}),
                serde_json::json!({"table_name": "customers"}),
            ],
            rows_returned: 2,
            execution_time_us: 10,
        };
        match client_result_to_query_result(tables_res) {
            QueryResult::Tables(t) => assert_eq!(t, vec!["orders", "customers"]),
            other => panic!("Expected Tables, got {other:?}"),
        }

        let scalar_res = ClientQueryResult {
            columns: vec!["result".into()],
            rows: vec![serde_json::json!({"result": 42.5})],
            rows_returned: 1,
            execution_time_us: 5,
        };
        match client_result_to_query_result(scalar_res) {
            QueryResult::Scalar(v) => assert!((v - 42.5).abs() < f64::EPSILON),
            other => panic!("Expected Scalar, got {other:?}"),
        }
    }
}
