use super::*;

#[tokio::test]
#[ignore]
async fn persistent_master_releases_inherited_pipe_duplicates() {
    lifecycle::bounded(async {
        let home = private_home();
        let home = home.path();
        let server = DevServer::start("testuser");
        server.seed_pin(home);
        let target = format!("testuser@{}", server.addr);
        let quish = client(home);
        let mut child = tokio::process::Command::new("/bin/sh")
            .args(["-c", r#"exec "$@" 3>&1 9>&2"#, "sh"])
            .arg(quish.get_program())
            .args([
                "--control-master",
                "auto",
                "--control-persist",
                "30s",
                &target,
                "echo done",
            ])
            .env_clear()
            .envs(quish.get_envs().filter_map(|(k, v)| Some((k, v?))))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let status = child.wait().await.unwrap();
        assert!(status.success(), "{status}");
        let pipes = tokio::time::timeout(Duration::from_secs(2), child.wait_with_output()).await;
        ok(client(home).args(["control", "exit", &target]));
        let output = pipes.expect("master kept a caller pipe open").unwrap();
        assert_eq!(output.stdout, b"done\n");
    })
    .await;
}
