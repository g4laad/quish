//! The check that the deb and RPM scripts run after an upgrade, with stand-ins for
//! `quishd`, `systemctl` and `timeout`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn stand_in(dir: &Path, name: &str, script: &str) {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// What the script prints. It must never fail, whatever happens.
fn check(systemctl: &str, quishd: &str, config_exists: bool) -> String {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("server.toml");
    if config_exists {
        fs::write(&config, "").unwrap();
    }
    stand_in(dir.path(), "systemctl", systemctl);
    stand_in(dir.path(), "quishd", quishd);
    // Shorten the limit, but let the real `timeout` stop the program.
    stand_in(
        dir.path(),
        "timeout",
        "[ \"$2\" = 10 ] || exit 99; shift 2; exec /usr/bin/timeout --kill-after=1 1 \"$@\"",
    );
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../dist/check-after-upgrade.sh"
    );
    let output = Command::new("sh")
        .arg(script)
        .arg(&config)
        .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn upgrade_reports_settings_that_would_stop_the_next_start() {
    let accepts = "[ \"$1\" = --config ] && [ \"$3\" = --check-config ] && echo configuration OK";
    let refuses = "echo 'Error: no such key' >&2; exit 1";
    let enabled = "[ \"$2\" = is-enabled ]";
    let running = "[ \"$2\" = is-active ]";

    assert_eq!(check(enabled, accepts, true), "");
    for state in [enabled, running] {
        let warning = check(state, refuses, true);
        assert!(warning.contains("would not start again"), "{warning}");
        assert!(warning.contains("Error: no such key"), "{warning}");
    }
    let warning = check(enabled, "exec sleep 60", true);
    assert!(warning.contains("did not finish"), "{warning}");

    // Not in use, or not configured yet.
    assert_eq!(check("exit 1", refuses, true), "");
    assert_eq!(check(enabled, refuses, false), "");
}
