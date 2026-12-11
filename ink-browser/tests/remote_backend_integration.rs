//! End-to-end integration tests for RemoteBackend against a live TcpDaemon.

use ink_browser::backend::Backend;
use ink_browser::RemoteBackend;
use ink_core::auth::Role;
use ink_core::{Keypair, Store};
use ink_query::QueryResult;
use ink_server::TcpDaemon;
use tempfile::tempdir;

#[test]
fn test_remote_backend_end_to_end() {
    let dir = tempdir().expect("tempdir");
    let admin_kp = Keypair::generate();
    let (mut store, _) =
        Store::init_with_admin(dir.path(), Some(admin_kp.clone())).expect("init store");

    store
        .grant(
            &admin_kp,
            admin_kp.public_key(),
            "admin",
            Role::Writer,
            vec!["*".into()],
            None,
        )
        .expect("grant writer");
    store
        .grant(
            &admin_kp,
            admin_kp.public_key(),
            "admin",
            Role::Reader,
            vec!["*".into()],
            None,
        )
        .expect("grant reader");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let (addr, server_handle) = rt.block_on(async {
        TcpDaemon::start(store, "127.0.0.1:0", 20)
            .await
            .expect("start TcpDaemon")
    });

    let backend =
        RemoteBackend::connect(&addr.ip().to_string(), addr.port(), false, None, admin_kp)
            .expect("RemoteBackend connect");

    assert!(backend.session_info().is_admin());
    assert!(backend.session_info().latency_ms.is_some());

    let appended = backend
        .append_record(
            "orders",
            serde_json::json!({ "customer": "Acme", "amount": 250 }),
        )
        .expect("append_record");

    let correction = backend
        .correct_record(
            appended.id,
            serde_json::json!({ "customer": "Acme Corp", "amount": 300 }),
            "updated amount",
        )
        .expect_err("remote CORRECT must be rejected without a signed protocol");
    assert!(correction
        .to_string()
        .contains("remote CORRECT is not supported"));

    let tables = backend.list_tables().expect("list_tables");
    assert!(tables
        .iter()
        .any(|t| t.name == "orders" && t.record_count == 1));

    let page = backend
        .read_page("orders", None, None, 50, 0)
        .expect("read_page");
    assert_eq!(page.total_records, 1);
    assert_eq!(page.records.len(), 1);
    assert!(!page.records[0].is_correction);

    let fetched = backend.get_record(appended.id).expect("get_record");
    assert_eq!(fetched.id, appended.id);
    assert_eq!(fetched.table, "orders");

    let history = backend.get_history(appended.id).expect("get_history");
    assert_eq!(history.len(), 1);

    let verify = backend.verify(Some("orders")).expect("verify");
    assert!(verify.is_valid);
    assert_eq!(verify.records_checked, 1);

    let head = backend.get_tree_head().expect("get_tree_head");
    assert!(head.tree_size >= 4);

    let proof = backend
        .get_inclusion_proof(appended.id)
        .expect("get_inclusion_proof");
    assert_eq!(proof.record_id, appended.id);

    let status = backend.get_status().expect("get_status");
    assert!(status.record_count >= 4);
    assert!(status.table_count >= 2);

    let grants = backend.list_access().expect("list_access");
    assert_eq!(grants.len(), 3);

    match backend
        .execute_iql("COUNT FROM \"orders\"")
        .expect("execute_iql")
    {
        QueryResult::Scalar(n) => assert!((n - 1.0).abs() < f64::EPSILON),
        other => panic!("Expected Scalar(2), got {other:?}"),
    }

    server_handle.abort();
}

#[test]
fn remote_backend_uses_tls_ca_and_rejects_untrusted_certificate() {
    let dir = tempdir().expect("tempdir");
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_path = dir.path().join("server.pem");
    let key_path = dir.path().join("server-key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

    let (acceptor, cert_hash) = ink_server::server::load_tls_config(&cert_path, &key_path).unwrap();
    let db_dir = dir.path().join("database");
    let keypair = Keypair::generate();
    let (store, _) = Store::init_with_admin(&db_dir, Some(keypair.clone())).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let (addr, server_handle) = rt.block_on(async {
        TcpDaemon::start_with_tls(store, "127.0.0.1:0", 20, Some((acceptor, cert_hash)))
            .await
            .expect("start TLS TcpDaemon")
    });

    let backend = RemoteBackend::connect(
        "localhost",
        addr.port(),
        true,
        Some(&cert_path),
        keypair.clone(),
    )
    .expect("trusted TLS connection");
    assert!(backend.session_info().latency_ms.is_some());

    let other_cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let other_ca_path = dir.path().join("untrusted.pem");
    std::fs::write(&other_ca_path, other_cert.cert.pem()).unwrap();
    let rejected = RemoteBackend::connect(
        "localhost",
        addr.port(),
        true,
        Some(&other_ca_path),
        keypair,
    );
    assert!(rejected.is_err(), "untrusted TLS CA must be rejected");
    server_handle.abort();
}
