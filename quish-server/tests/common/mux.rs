use super::*;
use std::os::unix::fs::PermissionsExt;

fn private_home() -> tempfile::TempDir {
    let home = tempfile::tempdir_in("/tmp").unwrap();
    std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    home
}
fn client(home: &Path) -> Command {
    let mut cmd = Command::new(Path::new(env!("CARGO_BIN_EXE_quishd")).with_file_name("quish"));
    cmd.env("HOME", home)
        .env("XDG_RUNTIME_DIR", home)
        .env("TOKIO_WORKER_THREADS", "2")
        .env_remove("QUISH_CONFIG")
        .env_remove("QUISH_OIDC_TOKEN")
        .env_remove("QUISH_TOTP")
        .env("QUISH_PASSWORD", "starter")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}
fn ok(cmd: &mut Command) -> String {
    let output = cmd.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
#[ignore]
fn cold_race_warm_copy_and_pin_revocation() {
    let home = private_home();
    let home = home.path();
    let (secret, raw) = totp_secret();
    let server = DevServer::start_with_args("testuser", &["--dev-insecure-totp-secret", &secret]);
    server.seed_pin(home);
    let dir = home.join(".config/quish");
    std::fs::write(dir.join("config.toml"), format!("[defaults]\ncontrol_master='auto'\n[hosts.work]\nhost='127.0.0.1'\nport={}\nuser='testuser'\ncontrol_persist='30s'\n",server.addr.port())).unwrap();
    let code = format!("{:06}", quish_auth::totp::current_code(&raw));
    let children: Vec<_> = (0..20)
        .map(|_| {
            client(home)
                .env("QUISH_TOTP", &code)
                .args(["work", "echo shared"])
                .spawn()
                .unwrap()
        })
        .collect();
    for child in children {
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"shared\n");
    }
    let status = ok(client(home).args(["control", "check", "work"]));
    let id = status.split_whitespace().next().unwrap();
    assert_eq!(id.len(), 64);
    assert!(!status.contains("testuser"));
    let target = format!("testuser@{}", server.addr);
    assert_eq!(
        ok(client(home)
            .env("QUISH_PASSWORD", "new")
            .env("QUISH_TOTP", "invalid")
            .args(["--control-master", "require", &target, "echo reused"])),
        "reused\n"
    );
    let src = home.join("src");
    let dst = home.join("dst");
    std::fs::write(&src, b"test upload").unwrap();
    ok(client(home)
        .args(["cp", "--control-master", "require"])
        .arg(src)
        .arg(format!("work:{}", dst.display())));
    assert_eq!(std::fs::read(dst).unwrap(), b"test upload");
    for changed in [
        format!("{} {}\n", server.addr, "a".repeat(64)),
        String::new(),
    ] {
        std::fs::write(dir.join("known_hosts"), changed).unwrap();
        let out = client(home)
            .args(["work", "echo forbidden"])
            .output()
            .unwrap();
        assert!(!out.status.success() && out.stdout.is_empty(), "{out:?}");
    }
    assert!(ok(client(home).args(["control", "list"])).starts_with(id));
    ok(client(home).args(["control", "exit", "--id", id]));
    assert_eq!(server.handshakes.load(Ordering::Relaxed), 1);
    assert_eq!(server.logins.load(Ordering::Relaxed), 1);
}

#[test]
#[ignore]
fn replaced_key_cannot_attach_or_hide_old_master_from_control() {
    let home = private_home();
    let home = home.path();
    let public = keygen(home, &["-t", "ed25519"]);
    let dir = home.join(".config/quish");
    std::fs::write(dir.join("authorized_keys"), public).unwrap();
    let server = DevServer::start_with_home("testuser", home);
    server.seed_pin(home);
    let target = format!("testuser@{}", server.addr);
    let key = dir.join("id_ed25519");
    let login = |mode: &str| {
        client(home)
            .args(["--control-master", mode, "--control-persist", "30s", "-i"])
            .arg(&key)
            .args([&target, "echo authorized"])
            .output()
            .unwrap()
    };
    let first = login("auto");
    assert!(first.status.success(), "{first:?}");
    let (replacement, _) = quish_auth::pubkey::generate_keypair(
        "replacement",
        quish_auth::pubkey::KeyAlgorithm::Ed25519,
    )
    .unwrap();
    std::fs::write(&key, replacement.as_bytes()).unwrap();
    assert!(!login("require").status.success());
    let list = ok(client(home).args(["control", "list"]));
    ok(client(home).args([
        "control",
        "exit",
        "--id",
        list.split_whitespace().next().unwrap(),
    ]));
}

#[test]
#[ignore]
fn starter_death_aborts_unpublished_login() {
    let home = private_home();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let target = format!("testuser@{}", udp.local_addr().unwrap());
    let mut starter = client(home.path())
        .args(["--control-master", "auto", &target, "true"])
        .spawn()
        .unwrap();
    udp.recv(&mut [0; 1500]).unwrap();
    starter.kill().unwrap();
    starter.wait().unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    while std::fs::read_dir(home.path().join("quish"))
        .unwrap()
        .any(|e| e.unwrap().file_type().unwrap().is_socket())
    {
        assert!(Instant::now() < until, "unpublished socket survived parent");
        thread::sleep(Duration::from_millis(20));
    }
    use std::os::unix::fs::FileTypeExt;
}

#[test]
#[ignore]
fn oidc_requires_profile_and_matching_authenticated_account() {
    let home = private_home();
    let user = std::env::var("USER").unwrap();
    let (cfg, signing) = oidc_setup();
    let server = DevServer::start_with_args(&user, &["--config", cfg.to_str().unwrap()]);
    server.seed_pin(home.path());
    let token = mint_jwt(
        &signing,
        OIDC_KID,
        &serde_json::json!({"iss":OIDC_ISS,"aud":OIDC_AUD,"sub":"abc","preferred_username":user,"iat":oidc_now(),"exp":oidc_now()+60}),
    );
    let login = |account: &str, mode: &str, profile: &[&str]| {
        client(home.path())
            .env("QUISH_OIDC_TOKEN", &token)
            .args(["--control-master", mode, "--control-persist", "30s"])
            .args(profile)
            .arg(format!("{account}@{}", server.addr))
            .arg("echo hello")
            .output()
            .unwrap()
    };
    assert!(!login(&user, "require", &[]).status.success());
    assert!(!home.path().join("quish").exists());
    assert!(login(&user, "auto", &[]).status.success());
    assert!(!home.path().join("quish").exists());
    let profile = ["--oidc-profile", "work"];
    assert!(!login("different", "auto", &profile).status.success());
    assert_eq!(ok(client(home.path()).args(["control", "list"])), "");
    let out = login(&user, "auto", &profile);
    assert!(out.status.success(), "{out:?}");
    assert!(
        !login(&user, "require", &["--oidc-profile", "other"])
            .status
            .success()
    );
    let list = ok(client(home.path()).args(["control", "list"]));
    ok(client(home.path()).args([
        "control",
        "exit",
        "--id",
        list.split_whitespace().next().unwrap(),
    ]));
}
