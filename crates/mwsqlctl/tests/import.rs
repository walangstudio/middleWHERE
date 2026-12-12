//! Phase 10 importer against a synthetic POC tree.

use std::path::Path;

use tempfile::TempDir;

use mw_core::config::{BastionAuth, ClientAuth};
use mw_core::state::{init, load_config, KeystoreChoice};
use mwsqlctl::import_poc;

const ENV_FILE: &str = "\
# bastion
BASTION_STAGE_HOST=stage-bastion.example.com
BASTION_STAGE_USER=ssh_user
BASTION_STAGE_SSH_AUTH=password

# shared credential set
STAGE_USER=stage_reader

# two stage envs sharing STAGE creds, auto-matched to BASTION_STAGE by prefix
STAGE_DB1_HOST=db1.stage.internal
STAGE_DB1_CREDENTIALS=STAGE
STAGE_DB2_HOST=db2.stage.internal
STAGE_DB2_CREDENTIALS=STAGE

# inline-cred env, explicit direct, non-default port
LOCAL_HOST=host.docker.internal
LOCAL_PORT=3307
LOCAL_USER=root
LOCAL_BASTION=direct
";

fn make_poc(dir: &Path, with_known_hosts: bool) {
    std::fs::write(dir.join(".env"), ENV_FILE).unwrap();
    let s = dir.join("secrets");
    std::fs::create_dir_all(&s).unwrap();
    std::fs::write(s.join("bastion_stage_password"), "bastion-pw\n").unwrap();
    std::fs::write(s.join("stage_password"), "stage-reader-pw\n").unwrap();
    std::fs::write(s.join("local_password"), "root-pw\n").unwrap();
    if with_known_hosts {
        // A real ed25519 known_hosts-style line (host keytype base64blob).
        std::fs::write(
            s.join("bastion_stage_known_hosts"),
            "stage-bastion.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGNgHf7mF0jHBlRBaLH28f8tJDYL6e9lp+0W8APHgUQy\n",
        ).unwrap();
    }
}

fn fresh_state() -> (TempDir, KeystoreChoice) {
    let tmp = TempDir::new().unwrap();
    let ks = KeystoreChoice::default_file(tmp.path());
    init(tmp.path(), &ks).unwrap();
    (tmp, ks)
}

#[test]
fn import_maps_poc_faithfully() {
    let poc = TempDir::new().unwrap();
    make_poc(poc.path(), true);
    let (state, ks) = fresh_state();

    let report = import_poc::import(
        state.path(),
        &ks,
        poc.path(),
        import_poc::DEFAULT_PORT_BASE,
        import_poc::DEFAULT_QUERY_TIMEOUT_SECS,
    )
    .unwrap();
    assert_eq!(report.bastions, vec!["stage"]);
    let mut creds = report.credentials.clone();
    creds.sort();
    assert_eq!(creds, vec!["local", "stage"]);

    let cfg = load_config(state.path(), &ks).unwrap();

    // Bastion: password auth + 1 pinned fingerprint.
    let b = cfg.bastions.get("stage").unwrap();
    assert_eq!(b.host, "stage-bastion.example.com");
    assert_eq!(b.ssh_user, "ssh_user");
    assert!(matches!(b.auth, BastionAuth::Password { .. }));
    assert_eq!(b.pinned_host_keys.len(), 1);
    assert_eq!(b.pinned_host_keys[0].algo, "ssh-ed25519");

    // Shared credential resolved once, used by both stage envs.
    let stage = cfg.credentials.get("stage").unwrap();
    assert_eq!(stage.backend_user, "stage_reader");
    assert_eq!(stage.backend_password.expose(), "stage-reader-pw");
    let local = cfg.credentials.get("local").unwrap();
    assert_eq!(local.backend_user, "root");
    assert_eq!(local.backend_password.expose(), "root-pw");

    // Envs: names verbatim, sorted listen ports 6033.. (LOCAL, STAGE_DB1, STAGE_DB2).
    let db1 = cfg.envs.get("STAGE_DB1").unwrap();
    let db2 = cfg.envs.get("STAGE_DB2").unwrap();
    let loc = cfg.envs.get("LOCAL").unwrap();
    assert_eq!(loc.listen_port, 6033);
    assert_eq!(db1.listen_port, 6034);
    assert_eq!(db2.listen_port, 6035);
    assert_eq!(loc.pool.query_timeout_secs, 3600, "the old proxy's cap");

    // Auto bastion-by-prefix for STAGE_DB*, explicit direct for LOCAL.
    assert_eq!(db1.bastion.as_deref(), Some("stage"));
    assert_eq!(db2.bastion.as_deref(), Some("stage"));
    assert_eq!(loc.bastion, None);

    assert_eq!(db1.credential, "stage");
    assert_eq!(db2.credential, "stage");
    assert_eq!(loc.credential, "local");

    assert_eq!(loc.backend_host, "127.0.0.1");
    assert_eq!(loc.backend_port, 3307);
    assert_eq!(db1.backend_port, 3306);

    // Every env got a fresh native-password token.
    for e in cfg.envs.values() {
        assert!(matches!(e.client_auth, ClientAuth::NativePassword { .. }));
    }
    cfg.validate().unwrap();
}

#[test]
fn missing_known_hosts_warns_unpinned() {
    let poc = TempDir::new().unwrap();
    make_poc(poc.path(), false);
    let (state, ks) = fresh_state();
    let report = import_poc::import(
        state.path(),
        &ks,
        poc.path(),
        import_poc::DEFAULT_PORT_BASE,
        import_poc::DEFAULT_QUERY_TIMEOUT_SECS,
    )
    .unwrap();
    assert!(
        report.warnings.iter().any(|w| w.contains("UNPINNED")),
        "{:?}",
        report.warnings
    );
    let cfg = load_config(state.path(), &ks).unwrap();
    assert!(cfg
        .bastions
        .get("stage")
        .unwrap()
        .pinned_host_keys
        .is_empty());
}

#[test]
fn missing_password_file_errors() {
    let poc = TempDir::new().unwrap();
    make_poc(poc.path(), false);
    std::fs::remove_file(poc.path().join("secrets/stage_password")).unwrap();
    let (state, ks) = fresh_state();
    let err = import_poc::import(
        state.path(),
        &ks,
        poc.path(),
        import_poc::DEFAULT_PORT_BASE,
        import_poc::DEFAULT_QUERY_TIMEOUT_SECS,
    )
    .unwrap_err();
    assert!(err.to_string().contains("stage_password"), "{err}");
}

#[test]
fn collision_with_existing_env_is_refused() {
    let poc = TempDir::new().unwrap();
    make_poc(poc.path(), false);
    let (state, ks) = fresh_state();
    import_poc::import(
        state.path(),
        &ks,
        poc.path(),
        import_poc::DEFAULT_PORT_BASE,
        import_poc::DEFAULT_QUERY_TIMEOUT_SECS,
    )
    .unwrap();
    // Second import of the same POC must refuse (names already present).
    let err = import_poc::import(
        state.path(),
        &ks,
        poc.path(),
        import_poc::DEFAULT_PORT_BASE,
        import_poc::DEFAULT_QUERY_TIMEOUT_SECS,
    )
    .unwrap_err();
    assert!(err.to_string().contains("already exists"), "{err}");
}

#[test]
fn parses_quotes_and_export_prefix() {
    let poc = TempDir::new().unwrap();
    std::fs::write(
        poc.path().join(".env"),
        "export DB_HOST=\"quoted.example.com\"\nDB_USER='rootish'\n",
    )
    .unwrap();
    let s = poc.path().join("secrets");
    std::fs::create_dir_all(&s).unwrap();
    std::fs::write(s.join("db_password"), "p\n").unwrap();
    let (state, ks) = fresh_state();
    import_poc::import(
        state.path(),
        &ks,
        poc.path(),
        import_poc::DEFAULT_PORT_BASE,
        import_poc::DEFAULT_QUERY_TIMEOUT_SECS,
    )
    .unwrap();
    let cfg = load_config(state.path(), &ks).unwrap();
    assert_eq!(
        cfg.envs.get("DB").unwrap().backend_host,
        "quoted.example.com"
    );
    assert_eq!(cfg.credentials.get("db").unwrap().backend_user, "rootish");
}

#[test]
fn path_traversal_secret_name_refused() {
    // A hostile .env whose env prefix escapes the secrets dir.
    let poc = TempDir::new().unwrap();
    std::fs::write(
        poc.path().join(".env"),
        "../../../etc/shadow_HOST=x\n../../../etc/shadow_USER=root\n",
    )
    .unwrap();
    std::fs::create_dir_all(poc.path().join("secrets")).unwrap();
    let (state, ks) = fresh_state();
    let err = import_poc::import(
        state.path(),
        &ks,
        poc.path(),
        import_poc::DEFAULT_PORT_BASE,
        import_poc::DEFAULT_QUERY_TIMEOUT_SECS,
    )
    .unwrap_err();
    assert!(err.to_string().contains("refusing secret name"), "{err}");
}

#[test]
fn port_base_moves_the_imported_ports() {
    let poc = TempDir::new().unwrap();
    make_poc(poc.path(), true);
    let (state, ks) = fresh_state();
    import_poc::import(
        state.path(),
        &ks,
        poc.path(),
        7033,
        import_poc::DEFAULT_QUERY_TIMEOUT_SECS,
    )
    .unwrap();
    let cfg = load_config(state.path(), &ks).unwrap();
    let mut ports: Vec<u16> = cfg.envs.values().map(|e| e.listen_port).collect();
    ports.sort();
    assert_eq!(ports, [7033, 7034, 7035]);

    let err =
        import_poc::build_from_dir(poc.path(), u16::MAX, import_poc::DEFAULT_QUERY_TIMEOUT_SECS)
            .unwrap_err();
    assert!(err.to_string().contains("--port-base"), "{err}");
}

#[test]
fn checklist_asks_to_pin_only_when_a_key_is_unpinned() {
    use mwsqlctl::import_poc::decommission_checklist;
    assert!(decommission_checklist(true).contains("5. Pin any UNPINNED"));
    assert!(decommission_checklist(true).contains("6. Remove the old .env"));
    assert!(!decommission_checklist(false).contains("UNPINNED"));
    assert!(decommission_checklist(false).contains("5. Remove the old .env"));
}

#[test]
fn docker_host_names_map_to_loopback() {
    let poc = TempDir::new().unwrap();
    std::fs::write(
        poc.path().join(".env"),
        "A_HOST=Host.Docker.Internal.\nA_USER=u\nB_HOST=gateway.docker.internal\nB_USER=u\n\
         C_HOST=docker.for.mac.localhost\nC_USER=u\nD_HOST=docker.for.win.localhost\nD_USER=u\n\
         E_HOST=db.example.com\nE_USER=u\n",
    )
    .unwrap();
    let s = poc.path().join("secrets");
    std::fs::create_dir_all(&s).unwrap();
    std::fs::write(s.join("a_password"), "p").unwrap();
    for n in ["b", "c", "d", "e"] {
        std::fs::write(s.join(format!("{n}_password")), "p").unwrap();
    }
    let (cfg, report) = import_poc::build_from_dir(
        poc.path(),
        import_poc::DEFAULT_PORT_BASE,
        import_poc::DEFAULT_QUERY_TIMEOUT_SECS,
    )
    .unwrap();
    for n in ["A", "B", "C", "D"] {
        assert_eq!(cfg.envs[n].backend_host, "127.0.0.1");
    }
    assert_eq!(cfg.envs["E"].backend_host, "db.example.com");
    assert_eq!(report.warnings.len(), 4, "{:?}", report.warnings);
    assert!(
        report.warnings[0].contains("env A")
            && report.warnings[0].contains("Host.Docker.Internal.")
    );
}

#[test]
fn query_timeout_survives_the_control_socket_and_merge() {
    use mw_core::control::{read_frame, write_frame, Request};
    let poc = TempDir::new().unwrap();
    make_poc(poc.path(), true);
    for (secs, want) in [
        (import_poc::DEFAULT_QUERY_TIMEOUT_SECS, 3600),
        (0, 0),
        (45, 45),
    ] {
        let (fragment, _) =
            import_poc::build_from_dir(poc.path(), import_poc::DEFAULT_PORT_BASE, secs).unwrap();
        // What `mwsqlctl import` sends and the daemon decodes and merges.
        let mut wire = Vec::new();
        write_frame(&mut wire, &Request::Import(Box::new(fragment))).unwrap();
        let Request::Import(fragment) = read_frame::<_, Request>(&mut wire.as_slice()).unwrap()
        else {
            panic!("not an import");
        };
        let mut cfg = mw_core::config::Config::default();
        mw_core::mutate::merge_import(&mut cfg, *fragment).unwrap();
        for (name, e) in &cfg.envs {
            assert_eq!(e.pool.query_timeout_secs, want);
            let row = mw_core::listing::env_row(name, e);
            assert!(row.contains(&format!("query_timeout={want}s")), "{row}");
        }
    }
}
