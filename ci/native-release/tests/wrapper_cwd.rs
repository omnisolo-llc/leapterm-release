#![cfg(unix)]
//! Exercise the shipped shell wrapper and real locked Rust build. Testing only
//! the compiled CLI missed the working-directory regression on hosted runners.
use serde_json::json;
use std::{fs, path::Path, process::Command};

#[test]
fn actual_shell_wrapper_keeps_relative_arguments_bound_to_the_callers_directory() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("caller with spaces");
    fs::create_dir_all(root.join(".github/workflows")).unwrap();
    fs::create_dir(root.join("ci")).unwrap();
    fs::write(
        root.join(".github/workflows/check.yml"),
        "name: Check\non: workflow_dispatch\njobs:\n  check:\n    runs-on: ubuntu-24.04\n",
    )
    .unwrap();
    fs::write(
        root.join("ci/policy.json"),
        json!({
            "schema": 1,
            "repository": "omnisolo-llc/leapterm-release",
            "runners": leap_release_launcher::runner_policy::RUNNERS,
            "prohibit_actions_storage": true
        })
        .to_string(),
    )
    .unwrap();
    let environment = leap_release_launcher::clean_environment(&std::env::vars().collect());
    let output = Command::new("bash")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("run.sh"))
        .args([
            "audit-runners",
            "--workflows",
            ".github/workflows/check.yml",
            "--policy",
            "ci/policy.json",
        ])
        .env_clear()
        .envs(&environment)
        .env("RUNNER_TEMP", temporary.path())
        .current_dir(&root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "actual wrapper rejected valid caller-relative inputs: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["findings"], json!([]));
    let mut entries: Vec<String> = fs::read_dir(temporary.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    assert_eq!(
        entries,
        vec![
            "caller with spaces".to_owned(),
            "leap-native-launcher-bin".to_owned(),
        ],
        "launcher build scratch must be cleaned while retaining only the verified binary dir"
    );

    // Second invocation within the same job must reuse the verified 0500 binary without invoking cargo.
    let bin_dir = temporary.path().join("leap-native-launcher-bin");
    let cached_bin = fs::read_dir(&bin_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("leap-release-launcher-") && !n.ends_with(".sha256"))
        })
        .expect("cached launcher binary missing");
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::symlink_metadata(&cached_bin)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o500,
            "cached launcher binary must be chmod 500"
        );
    }

    let trap_bin = temporary.path().join("trap-bin");
    fs::create_dir(&trap_bin).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let trap_cargo = trap_bin.join("cargo");
        fs::write(&trap_cargo, "#!/bin/sh\nexit 99\n").unwrap();
        fs::set_permissions(&trap_cargo, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut reuse_env = environment.clone();
    let orig_path = reuse_env.get("PATH").cloned().unwrap_or_default();
    reuse_env.insert("PATH".into(), format!("{}:{orig_path}", trap_bin.display()));
    let second = Command::new("bash")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("run.sh"))
        .args([
            "audit-runners",
            "--workflows",
            ".github/workflows/check.yml",
            "--policy",
            "ci/policy.json",
        ])
        .env_clear()
        .envs(&reuse_env)
        .env("RUNNER_TEMP", temporary.path())
        .current_dir(&root)
        .output()
        .unwrap();
    assert!(
        second.status.success(),
        "second run.sh invocation must reuse verified launcher without invoking cargo: {} {}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );

    // Tampering with the cached binary must invalidate reuse (fail when cargo is blocked, rebuild cleanly when cargo is available).
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cached_bin, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&cached_bin, b"tampered-binary-bytes").unwrap();
        fs::set_permissions(&cached_bin, fs::Permissions::from_mode(0o500)).unwrap();
    }
    let tampered_blocked = Command::new("bash")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("run.sh"))
        .args([
            "audit-runners",
            "--workflows",
            ".github/workflows/check.yml",
            "--policy",
            "ci/policy.json",
        ])
        .env_clear()
        .envs(&reuse_env)
        .env("RUNNER_TEMP", temporary.path())
        .current_dir(&root)
        .output()
        .unwrap();
    assert!(
        !tampered_blocked.status.success(),
        "tampered cached launcher must never be executed"
    );
}
