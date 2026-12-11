//! End-to-end integration tests for the Ink TCP server daemon and client library.

use ink_client::{ClientError, Connection};
use ink_core::{auth::Role, Keypair, Store};
use ink_server::TcpDaemon;
use tempfile::tempdir;

#[tokio::test]
async fn test_tcp_handshake_auth_append_and_query() {
    let dir = tempdir().unwrap();
    let admin_kp = Keypair::generate();
    let alice_kp = Keypair::generate();
    let bob_kp = Keypair::generate(); // unauthorized key

    // Initialize database with Genesis Admin
    let (mut store, _) = Store::init_with_admin(dir.path(), Some(admin_kp.clone())).unwrap();

    // Grant Alice permissions on "sales"
    store
        .grant(
            &admin_kp,
            alice_kp.public_key(),
            "alice",
            Role::Writer,
            vec!["sales".to_string()],
            None,
        )
        .unwrap();
    store
        .grant(
            &admin_kp,
            alice_kp.public_key(),
            "alice",
            Role::Reader,
            vec!["sales".to_string()],
            None,
        )
        .unwrap();

    // Start TCP daemon on ephemeral port
    let (addr, _server_task) = TcpDaemon::start(store, "127.0.0.1:0", 50)
        .await
        .expect("Failed to start TCP daemon");
    let addr_str = addr.to_string();

    // Test 1: Bob (unauthorized) handshake attempt is rejected with 0x0403 ACCESS_DENIED
    let bob_err = Connection::connect(&addr_str, &bob_kp, None)
        .await
        .err()
        .expect("Bob must be rejected");
    match bob_err {
        ClientError::AuthFailed { code, name, .. } => {
            assert_eq!(code, 0x0403);
            assert_eq!(name, "ACCESS_DENIED");
        }
        other => panic!("Expected AuthFailed(0x0403), got {:?}", other),
    }

    // Test 2: Alice (authorized) handshake succeeds
    let mut alice_conn = Connection::connect(&addr_str, &alice_kp, None)
        .await
        .expect("Alice should connect successfully");

    assert_ne!(alice_conn.session_id(), [0u8; 16]);
    assert_ne!(alice_conn.database_id(), [0u8; 16]);

    // Test 3: Ping (warm up + measure median latency)
    let _ = alice_conn.ping().await.expect("Warmup ping should succeed");
    let mut latencies_us = Vec::with_capacity(20);
    for _ in 0..20 {
        let lat = alice_conn.ping().await.expect("Ping should succeed");
        latencies_us.push(lat.as_micros() as u64);
    }
    latencies_us.sort_unstable();
    let median_us = latencies_us[latencies_us.len() / 2];
    eprintln!(
        "Loopback ping median latency: {} us ({:.3} ms)",
        median_us,
        median_us as f64 / 1000.0
    );
    assert!(median_us < 1_000_000);

    // Test 4: Two-Step remote signed append to authorized table
    let append_res = alice_conn
        .append(
            "sales",
            "{\"customer\": \"Acme Corp\", \"amount\": 1500, \"currency\": \"USD\"}",
        )
        .await
        .expect("Append should succeed");

    assert_eq!(append_res.record_id, 3); // Record #0 is genesis admin, #1 is writer grant, #2 is reader grant, #3 is first user record
    assert_eq!(append_res.record_hash.len(), 64);
    assert!(append_res.timestamp_us > 0);

    // Test 5: Query authorized table with IQL
    let query_res = alice_conn
        .query("READ FROM \"sales\" WHERE amount >= 1000")
        .await
        .expect("Query should succeed");

    assert_eq!(query_res.rows_returned, 1);
    assert_eq!(query_res.rows.len(), 1);
    let row = &query_res.rows[0];
    assert_eq!(row["id"], 3);
    assert_eq!(row["data"]["customer"], "Acme Corp");
    assert_eq!(row["data"]["amount"], 1500);

    // Test 6: Tree head retrieval
    let tree_head = alice_conn
        .get_tree_head("sales")
        .await
        .expect("Get tree head should succeed");
    assert_eq!(tree_head.tree_size, 4); // 4 total records: genesis, writer grant, reader grant, user append
    assert_ne!(tree_head.root_hash, [0u8; 32]);

    // Test 7: Inclusion proof retrieval
    let proof = alice_conn
        .get_proof("sales", 3)
        .await
        .expect("Get inclusion proof should succeed");
    assert_eq!(proof.record_id, 3);
    assert_eq!(proof.tree_size, 4);

    // Test 8: Alice attempts append to unauthorized table ("payroll")
    let unauthorized_append = alice_conn
        .append("payroll", "{\"employee\": \"Eve\", \"salary\": 9000}")
        .await;
    match unauthorized_append {
        Err(ClientError::AccessDenied(_)) => {}
        other => panic!("Expected AccessDenied, got {:?}", other),
    }

    // Test 9: Alice attempts query on unauthorized table ("payroll")
    let unauthorized_query = alice_conn.query("READ FROM \"payroll\"").await;
    match unauthorized_query {
        Err(ClientError::AccessDenied(_)) => {}
        other => panic!("Expected AccessDenied, got {:?}", other),
    }
}

#[tokio::test]
async fn append_init_rejects_reserved_access_table_for_wildcard_writer() {
    let dir = tempdir().unwrap();
    let admin = Keypair::generate();
    let writer = Keypair::generate();
    let (mut store, _) = Store::init_with_admin(dir.path(), Some(admin.clone())).unwrap();
    store
        .grant(
            &admin,
            writer.public_key(),
            "wildcard-writer",
            Role::Writer,
            vec!["*".into()],
            None,
        )
        .unwrap();
    let (addr, _server_task) = TcpDaemon::start(store, "127.0.0.1:0", 50).await.unwrap();
    let mut connection = Connection::connect(&addr.to_string(), &writer, None)
        .await
        .unwrap();

    assert!(matches!(
        connection.append("_ink_access", r#"{"action":"GRANT"}"#).await,
        Err(ClientError::AccessDenied(_))
    ));
}

#[tokio::test]
async fn test_tls_handshake_cert_hash_binding_and_query() {
    let dir = tempdir().unwrap();
    let admin_kp = Keypair::generate();
    let alice_kp = Keypair::generate();

    let (mut store, _) = Store::init_with_admin(dir.path(), Some(admin_kp.clone())).unwrap();
    store
        .grant(
            &admin_kp,
            alice_kp.public_key(),
            "alice",
            Role::Writer,
            vec!["sales".to_string()],
            None,
        )
        .unwrap();
    store
        .grant(
            &admin_kp,
            alice_kp.public_key(),
            "alice",
            Role::Reader,
            vec!["sales".to_string()],
            None,
        )
        .unwrap();

    // Generate self-signed cert for localhost / 127.0.0.1
    let cert = rcgen::generate_simple_self_signed(vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
    ])
    .unwrap();
    let cert_path = dir.path().join("server.crt");
    let key_path = dir.path().join("server.key");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

    let (acceptor, cert_hash) =
        ink_server::server::load_tls_config(&cert_path, &key_path).unwrap();
    assert_ne!(cert_hash, [0u8; 32]);

    let (addr, _server_task) =
        TcpDaemon::start_with_tls(store, "127.0.0.1:0", 50, Some((acceptor, cert_hash)))
            .await
            .expect("Failed to start TLS daemon");
    let addr_str = addr.to_string();

    // Wrong expected cert hash must be rejected
    let wrong_hash = [0xAA; 32];
    let err = Connection::connect_tls(&addr_str, &alice_kp, Some(&cert_path), Some(wrong_hash))
        .await
        .err()
        .expect("Mismatched cert hash must fail");
    assert!(matches!(err, ClientError::AuthFailed { .. }));

    // Correct cert + hash succeeds and binds server_cert_hash into auth digest
    let mut conn =
        Connection::connect_tls(&addr_str, &alice_kp, Some(&cert_path), Some(cert_hash))
            .await
            .expect("TLS connection should succeed");

    let res = conn
        .append("sales", "{\"tls\": true}")
        .await
        .expect("TLS append should succeed");
    assert_eq!(res.record_id, 3);

    let qr = conn
        .query("READ FROM \"sales\"")
        .await
        .expect("TLS query should succeed");
    assert_eq!(qr.rows_returned, 1);
}

#[tokio::test]
async fn test_idle_timeout_and_per_ip_connection_limit() {
    let dir = tempdir().unwrap();
    let admin_kp = Keypair::generate();
    let (store, _) = Store::init_with_admin(dir.path(), Some(admin_kp.clone())).unwrap();

    let daemon = TcpDaemon::new(store, "127.0.0.1:0".to_string(), 1).with_limits(
        10,
        2,
        std::time::Duration::from_millis(200),
    );
    let (addr, _task) = daemon.start_configured().await.unwrap();
    let addr_str = addr.to_string();

    let mut conn1 = Connection::connect(&addr_str, &admin_kp, None)
        .await
        .expect("conn1 should succeed (unauth_sem=1 must be released after auth)");
    let mut conn2 = Connection::connect(&addr_str, &admin_kp, None)
        .await
        .expect("conn2 should succeed because unauth_sem permit was dropped");

    // Third concurrent connection from 127.0.0.1 exceeds max_conns_per_ip=2
    let conn3 = Connection::connect(&addr_str, &admin_kp, None).await;
    assert!(conn3.is_err(), "3rd concurrent connection from same IP must be dropped");

    // Wait past idle_timeout (200ms) so server closes idle connections
    tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    assert!(conn1.ping().await.is_err());
    assert!(conn2.ping().await.is_err());
}

#[tokio::test]
async fn test_tree_head_and_proof_acl_enforcement() {
    let dir = tempdir().unwrap();
    let admin_kp = Keypair::generate();
    let alice_kp = Keypair::generate();
    let (mut store, _) = Store::init_with_admin(dir.path(), Some(admin_kp.clone())).unwrap();

    let payroll_rec = store
        .append_signed("payroll", b"{\"salary\": 5000}", Some(&admin_kp))
        .unwrap();
    let sales_rec = store
        .append_signed("sales", b"{\"amount\": 100}", Some(&admin_kp))
        .unwrap();

    store
        .grant(
            &admin_kp,
            alice_kp.public_key(),
            "alice",
            Role::Reader,
            vec!["sales".to_string()],
            None,
        )
        .unwrap();

    let (addr, _task) = TcpDaemon::start(store, "127.0.0.1:0", 50).await.unwrap();
    let mut conn = Connection::connect(&addr.to_string(), &alice_kp, None)
        .await
        .unwrap();

    assert!(conn.get_tree_head("sales").await.is_ok());
    assert!(conn.get_proof("sales", sales_rec.id).await.is_ok());

    assert!(conn.get_tree_head("payroll").await.is_err());
    assert!(conn.get_proof("payroll", payroll_rec.id).await.is_err());
    assert!(
        conn.get_proof("sales", payroll_rec.id).await.is_err(),
        "ProofReq must reject record_id belonging to a different table"
    );
    assert!(
        conn.get_proof("sales", 0).await.is_err(),
        "ProofReq must reject _ink_access record when requesting sales"
    );
}

#[tokio::test]
async fn test_query_row_limit_enforced() {
    let dir = tempdir().unwrap();
    let admin_kp = Keypair::generate();
    let (mut store, _) = Store::init_with_admin(dir.path(), Some(admin_kp.clone())).unwrap();
    store
        .grant(
            &admin_kp,
            admin_kp.public_key(),
            "admin",
            Role::Reader,
            vec!["sales".to_string()],
            None,
        )
        .unwrap();
    for i in 0..5 {
        store
            .append_signed("sales", format!("{{\"i\": {}}}", i).as_bytes(), Some(&admin_kp))
            .unwrap();
    }

    let daemon = TcpDaemon::new(store, "127.0.0.1:0".to_string(), 50)
        .with_query_limits(2, std::time::Duration::from_secs(5));
    let (addr, _task) = daemon.start_configured().await.unwrap();

    let mut conn = Connection::connect(&addr.to_string(), &admin_kp, None)
        .await
        .unwrap();
    let err = conn.query("READ FROM \"sales\"").await.unwrap_err();
    assert!(matches!(err, ClientError::QueryFailed(_)));

    let ok = conn.query("READ FROM \"sales\" LIMIT 2").await.unwrap();
    assert_eq!(ok.rows_returned, 2);
}

#[tokio::test]
async fn test_concurrent_append_init_commit() {
    let dir = tempdir().unwrap();
    let admin_kp = Keypair::generate();
    let (mut store, _) = Store::init_with_admin(dir.path(), Some(admin_kp.clone())).unwrap();
    store
        .grant(
            &admin_kp,
            admin_kp.public_key(),
            "admin",
            Role::Writer,
            vec!["sales".to_string()],
            None,
        )
        .unwrap();

    let (addr, _task) = TcpDaemon::start(store, "127.0.0.1:0", 50).await.unwrap();
    let addr_str = addr.to_string();

    let mut conn1 = Connection::connect(&addr_str, &admin_kp, None).await.unwrap();
    let mut conn2 = Connection::connect(&addr_str, &admin_kp, None).await.unwrap();

    let (r1, r2) = tokio::join!(
        conn1.append("sales", "{\"seq\": 1}"),
        conn2.append("sales", "{\"seq\": 2}")
    );
    let a1 = r1.expect("concurrent append 1 should succeed");
    let a2 = r2.expect("concurrent append 2 should succeed");
    assert_ne!(a1.record_id, a2.record_id);
}
