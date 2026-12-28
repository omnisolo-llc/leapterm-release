//! A public synthetic CLI, real Cargo compilation, real Git commits and gitlinks.
//! The transport adapter maps canonical remote operations to local fixture repos.
#![cfg(unix)]
use leap_release_launcher::{Environment, input::RELEASE_TARGETS};
use serde_json::json;
use std::{fs, path::Path, process::Command};
fn git(root: &Path, args: &[&str]) -> String {
    let output = Command::new("/usr/bin/git")
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.file.allow=always",
        ])
        .args(args)
        .current_dir(root)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().into()
}
fn init(path: &Path) {
    fs::create_dir(path).unwrap();
    git(path, &["init", "-q", "-b", "main"]);
    git(path, &["config", "user.name", "Fixture"]);
    git(path, &["config", "user.email", "fixture@example.invalid"]);
    git(path, &["config", "core.autocrlf", "false"]);
}
fn script(path: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}
fn quoted(path: &Path) -> String {
    format!("'{}'", path.to_str().unwrap().replace('\'', "'\"'\"'"))
}
const CLI: &str = r#"
fn main(){
    use std::{env,fs,path::Path};
    let args:Vec<String>=env::args().skip(1).collect();
    assert_eq!(args.len(),5);assert_eq!(args[1],"--root");assert_eq!(args[3],"--work-dir");
    assert!(args[0]=="run" || args[0]=="agent-run");
    let source=Path::new(&args[2]);let work=Path::new(&args[4]);
    assert_eq!(env::var("SOURCE").unwrap(),args[2]);
    assert_eq!(env::var("PUBLIC_BUILDER_SHA").unwrap(),env::var("GITHUB_SHA").unwrap());
    assert_eq!(env::var("GITHUB_RUN_ATTEMPT").unwrap(),"2");
    assert_eq!(env::var("RELEASE_INTEGRATION_SOURCE_REPOSITORY").unwrap(),"example-org/private-source");
    assert_eq!(env::var("RELEASE_INTEGRATION_SOURCE_REF").unwrap(),"refs/heads/main");
    let request=env::var("RELEASE_REQUEST").unwrap();assert!(!request.contains("builder_sha") && !request.contains("verify_target") && !request.contains("preview_windows_self_sign"));
    for key in ["SOURCE_DEPLOY_KEY","SOURCE_KNOWN_HOSTS","SOURCE_SUBMODULE_TOKEN","SOURCE_SUBMODULE_DEPLOY_KEY_BASE64","GITHUB_OUTPUT","GITHUB_ENV","NODE_OPTIONS","RUSTFLAGS"]{assert!(env::var_os(key).is_none(),"{key}");}
    for name in ["identity","known_hosts","website-identity"]{assert!(!source.parent().unwrap().join(name).exists());}
    assert!(source.join("leapterm-release/payload").is_file());
    assert_eq!(env::var("SIGNING_CONFIG").unwrap(),"synthetic-signing-config");
    assert_eq!(env::var("STORAGE_CONFIG").unwrap(),"synthetic-storage-config");
    let target=env::var("RELEASE_TARGET").unwrap();
    if request.contains("\"build_only\":false") && ["linux","windows","macos","android","ios","web","publish"].contains(&target.as_str()){assert_eq!(env::var("DIAGNOSTICS_PUBLIC_KEY").unwrap(),"unqualified-local-recipient");}
    if target=="publish"{assert!(env::var("PRIVATE_FINAL_ARCHIVE_INPUTS_FILE").unwrap().ends_with("unqualified-operator-inputs.json"));}else{assert!(env::var_os("PRIVATE_FINAL_ARCHIVE_INPUTS_FILE").is_none());}
    if args[0]=="agent-run"{let platform=env::var("LEAP_AGENT_PLATFORM").unwrap();let target=if platform.starts_with("darwin-"){"macos"}else if platform.starts_with("windows-"){"windows"}else{"linux"};assert_eq!(env::var("RELEASE_TARGET").unwrap(),target);fs::write(Path::new(&env::var("LEAP_AGENT_OUTPUT").unwrap()).join("synthetic-handoff"),platform).unwrap();}
    fs::write(work.join("handoff"),format!("{}\n{}\n{}",env::var("RELEASE_TARGET").unwrap(),request,env::var("SOURCE").unwrap())).unwrap();
    println!("private synthetic compiler and source output");
    if env::var("LEAP_FIXTURE_FAIL").is_ok(){std::process::exit(9);}
}
"#;
const BUILD: &str = r#"
fn main(){
    for key in ["SOURCE_DEPLOY_KEY","SOURCE_SUBMODULE_TOKEN","SOURCE_SUBMODULE_DEPLOY_KEY_BASE64","SIGNING_CONFIG","STORAGE_CONFIG","GH_TOKEN","GITHUB_TOKEN","SOURCE","RELEASE_REQUEST","RUSTFLAGS","GITHUB_OUTPUT","DIAGNOSTICS_PUBLIC_KEY","PRIVATE_FINAL_ARCHIVE_INPUTS_FILE"] {assert!(std::env::var_os(key).is_none(),"{key}");}
    assert!(std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default().is_empty());
    for file in ["identity","known_hosts","website-identity"]{assert!(!std::path::Path::new(file).exists());}
    assert!(std::env::var("CARGO_BUILD_JOBS").unwrap().parse::<usize>().is_ok_and(|n| (1..=64).contains(&n)));
    println!("private synthetic build-script output");
}
"#;
struct Fixture {
    _temp: tempfile::TempDir,
    source: std::path::PathBuf,
    runner: std::path::PathBuf,
    env: Environment,
    sha: String,
}
impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let builder = root.join("builder");
        init(&builder);
        fs::write(builder.join("payload"), "public synthetic builder").unwrap();
        git(&builder, &["add", "."]);
        git(&builder, &["commit", "-qm", "builder fixture"]);
        let builder_sha = git(&builder, &["rev-parse", "HEAD"]);
        let source = root.join("fixture-source");
        init(&source);
        let tools = source.join("tools/release-cli");
        fs::create_dir_all(tools.join("src")).unwrap();
        fs::write(tools.join("Cargo.toml"),"[package]\nname = \"leap-release\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[workspace]\n").unwrap();
        fs::write(
            tools.join("Cargo.lock"),
            "version = 4\n[[package]]\nname = \"leap-release\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(tools.join("src/main.rs"), CLI).unwrap();
        fs::write(tools.join("build.rs"), BUILD).unwrap();
        git(
            &source,
            &[
                "submodule",
                "add",
                "-q",
                builder.to_str().unwrap(),
                "leapterm-release",
            ],
        );
        git(
            &source,
            &[
                "config",
                "--file",
                ".gitmodules",
                "submodule.leapterm-release.url",
                leap_release_launcher::source::PUBLIC_URL,
            ],
        );
        git(&source, &["add", "."]);
        git(&source, &["commit", "-qm", "private transport fixture"]);
        let sha = git(&source, &["rev-parse", "HEAD"]);
        let bin = root.join("bin");
        fs::create_dir(&bin).unwrap();
        let transport = format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
args=("$@")
for ((i=0;i<${{#args[@]}};i++)); do
  if [[ "${{args[i]}}" == fetch ]]; then
    for ((j=i+1;j<${{#args[@]}};j++)); do
      if [[ "${{args[j]}}" == origin ]]; then args[j]={source}; break; fi
    done
  fi
  if [[ "${{args[i]}}" == submodule.leapterm-release.url=* ]]; then args[i]=submodule.leapterm-release.url={builder}; fi
done
/usr/bin/git -c protocol.file.allow=always "${{args[@]}}"
if [[ -f leapterm-release/payload ]]; then /usr/bin/git -C leapterm-release remote set-url origin https://github.com/omnisolo-llc/leapterm-release.git; fi
"#,
            source = quoted(&source),
            builder = quoted(&builder)
        );
        script(&bin.join("git"), &transport);
        // Only toolchain installation is synthetic; Cargo actually builds/tests the locked fixture.
        script(&bin.join("rustup"), "#!/bin/sh\nexit 0\n");
        let cargo = std::env::var("CARGO").unwrap();
        script(
            &bin.join("cargo"),
            &format!(
                "#!/bin/sh\n[ \"$1\" = '+1.95.0' ] || exit 98\nshift\n'{}' \"$@\" >{} 2>&1\nstatus=$?\ncat {}\nexit \"$status\"\n",
                cargo,
                quoted(&root.join("cargo-fixture.log")),
                quoted(&root.join("cargo-fixture.log"))
            ),
        );
        for forbidden in ["python", "python3", "pip", "pip3"] {
            script(&bin.join(forbidden), "#!/bin/sh\nexit 97\n");
        }
        let runner = root.join("runner");
        fs::create_dir(&runner).unwrap();
        let output = root.join("output");
        fs::write(&output, "").unwrap();
        let env=Environment::from([
            ("PATH".into(),format!("{}:{}",bin.display(),std::env::var("PATH").unwrap())),("HOME".into(),std::env::var("HOME").unwrap()),("RUSTUP_HOME".into(),std::env::var("RUSTUP_HOME").unwrap_or_else(|_|format!("{}/.rustup",std::env::var("HOME").unwrap()))),
            ("RUNNER_TEMP".into(),runner.to_str().unwrap().into()),("TMPDIR".into(),root.to_str().unwrap().into()),("GITHUB_OUTPUT".into(),output.to_str().unwrap().into()),
            ("GITHUB_ACTIONS".into(),"true".into()),("GITHUB_EVENT_NAME".into(),"workflow_dispatch".into()),("GITHUB_REPOSITORY".into(),"omnisolo-llc/leapterm-release".into()),("GITHUB_REF".into(),"refs/heads/main".into()),("GITHUB_WORKFLOW_REF".into(),"omnisolo-llc/leapterm-release/.github/workflows/release.yml@refs/heads/main".into()),("GITHUB_SHA".into(),builder_sha.clone()),("GITHUB_RUN_ID".into(),"42".into()),("GITHUB_RUN_ATTEMPT".into(),"2".into()),
            ("SOURCE_REPOSITORY".into(),"example-org/private-source".into()),("SOURCE_BRANCH".into(),"main".into()),("SOURCE_DEPLOY_KEY".into(),"-----BEGIN SYNTHETIC PRIVATE KEY-----\nfixture\n-----END SYNTHETIC PRIVATE KEY-----".into()),("SOURCE_KNOWN_HOSTS".into(),"synthetic-host fixture".into()),("SOURCE_SUBMODULE_DEPLOY_KEY_BASE64".into(),base64::Engine::encode(&base64::engine::general_purpose::STANDARD,"-----BEGIN SYNTHETIC PRIVATE KEY-----\nfixture\n-----END SYNTHETIC PRIVATE KEY-----")),
            ("SOURCE_SUBMODULE_TOKEN".into(),"synthetic-read-token".into()),("SIGNING_CONFIG".into(),"synthetic-signing-config".into()),("STORAGE_CONFIG".into(),"synthetic-storage-config".into()),("BUILD_CONFIG".into(),r#"{"LEAP_ENABLE_VPN":"true"}"#.into()),("APPROVED_RELEASE_SOURCE_SHA".into(),sha.clone()),("APPROVED_RELEASE_BUILDER_SHA".into(),builder_sha),
            ("LEAPTERM_VPN_PROVIDER_PUBLIC_KEY".into(),base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD,[1u8;32])),
            // Forwarding placeholders only: genuine native archive retention would refuse these inputs.
            ("DIAGNOSTICS_PUBLIC_KEY".into(),"unqualified-local-recipient".into()),
            ("PRIVATE_FINAL_ARCHIVE_INPUTS_FILE".into(),root.join("unqualified-operator-inputs.json").to_str().unwrap().into()),
            ("GH_TOKEN".into(),"synthetic-scoped-token".into()),("RUSTFLAGS".into(),"untrusted compiler setting".into()),("NODE_OPTIONS".into(),"untrusted runtime setting".into())
        ]);
        Self {
            _temp: temp,
            source,
            runner,
            env,
            sha,
        }
    }
    fn run(
        &self,
        command: &str,
        target: &str,
        build_only: bool,
        fail: bool,
    ) -> std::process::Output {
        let mut env = self.env.clone();
        env.insert("RELEASE_TARGET".into(), target.into());
        env.insert("RELEASE_REQUEST".into(),json!({"build_only":build_only,"source_sha":self.sha,"builder_sha":env["GITHUB_SHA"],"version":"1.2.3","build_number":"42","ios_action":if build_only{"skip"}else{"submit"}}).to_string());
        if target != "resolve" {
            env.insert("RESOLVED_SOURCE_SHA".into(), self.sha.clone());
        }
        if fail {
            env.insert("LEAP_FIXTURE_FAIL".into(), "true".into());
        }
        Command::new(env!("CARGO_BIN_EXE_leap-release-launcher"))
            .arg(command)
            .env_clear()
            .envs(env)
            .output()
            .unwrap()
    }
}
#[test]
fn actual_ci_dispatch_uses_distinct_request_and_cleans_privileged_environment() {
    use leap_release_launcher::{ci_request::SourceCiRequest, launch::build_and_dispatch_ci};
    let fixture = Fixture::new();
    let expected_jobs = leap_release_launcher::ci_request::ci_cargo_build_jobs();
    let cli = format!(
        r#"fn main() {{
        use std::{{env,fs,path::Path}};
        let args:Vec<_>=env::args().skip(1).collect();
        assert_eq!(args.len(),7);assert_eq!(args[0],"ci");assert_eq!(args[1],"--root");assert_eq!(args[3],"--work-dir");assert_eq!(args[5],"--request");
        let value=fs::read_to_string(&args[6]).unwrap();assert_eq!(value,env::var("SOURCE_CI_REQUEST").unwrap());
        assert!(!value.contains("version") && !value.contains("ios_action"));
        assert_eq!(env::var("CARGO_BUILD_JOBS").unwrap(),"{expected_jobs}");
        for key in ["GH_TOKEN","GITHUB_TOKEN","PRIVATE_RELEASE_TOKEN","SOURCE_DEPLOY_KEY","SOURCE_METADATA_READ_TOKEN","SOURCE_SUBMODULE_TOKEN","SOURCE_SUBMODULE_DEPLOY_KEY_BASE64","SOURCE_ENTRYPOINT","GITHUB_OUTPUT","GITHUB_ENV","SIGNING_CONFIG","STORAGE_CONFIG","RELEASE_REQUEST","RUSTFLAGS","NODE_OPTIONS"] {{assert!(env::var_os(key).is_none(),"{{key}}");}}
        fs::write(Path::new(&args[4]).join("synthetic-ci-observation"),value).unwrap();
        let outputs=Path::new(&args[4]).join("outputs");fs::create_dir(&outputs).unwrap();
        fs::write(outputs.join(format!("ci-private-synthetic-{{}}",env::var("RELEASE_SOURCE_SHA").unwrap())),b"private synthetic fixture bytes").unwrap();
        println!("private synthetic CI output");
    }}"#
    );
    fs::write(fixture.source.join("tools/release-cli/src/main.rs"), &cli).unwrap();
    git(&fixture.source, &["add", "tools/release-cli/src/main.rs"]);
    git(
        &fixture.source,
        &["commit", "-qm", "CI environment fixture"],
    );
    let sha = git(&fixture.source, &["rev-parse", "HEAD"]);
    git(
        &fixture.source,
        &[
            "config",
            "submodule.leapterm-release.url",
            leap_release_launcher::source::PUBLIC_URL,
        ],
    );
    git(
        &fixture.source.join("leapterm-release"),
        &[
            "remote",
            "set-url",
            "origin",
            leap_release_launcher::source::PUBLIC_URL,
        ],
    );
    let request=SourceCiRequest::parse(&json!({"identity":{"source_repository":"example-org/private-source","source_sha":sha,"builder_repository":"omnisolo-llc/leapterm-release","builder_sha":fixture.env["GITHUB_SHA"],"run_id":"42","attempt":"2"},"source_ref":"refs/heads/main","stage":"rust","shard_index":0,"shard_count":1})).unwrap();
    let mut env = fixture.env.clone();
    env.insert(
        "SOURCE_METADATA_READ_TOKEN".into(),
        "synthetic-private-read".into(),
    );
    let root = fixture.runner.join("ci-work");
    fs::create_dir(&root).unwrap();
    let mut log = fs::File::create(root.join("bootstrap.log")).unwrap();
    build_and_dispatch_ci(&fixture.source, &root, &env, &request, &mut log).unwrap();
    let private_name = format!("ci-private-synthetic-{}", request.identity.source_sha);
    assert!(
        root.join("release-work/outputs")
            .join(&private_name)
            .is_file()
    );
    assert!(
        !std::env::current_dir()
            .unwrap()
            .join("release-work/outputs")
            .join(&private_name)
            .exists(),
        "CI dispatch must retain its outputs privately before the authenticated orchestrator's exact receipt handoff"
    );
    let observed = fs::read_to_string(root.join("release-work/synthetic-ci-observation")).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&observed).unwrap(),
        serde_json::to_value(&request).unwrap()
    );
    assert!(
        fs::read_to_string(root.join("bootstrap.log"))
            .unwrap()
            .contains("private synthetic CI output")
    );
    fs::write(
        fixture.source.join("tools/release-cli/src/main.rs"),
        "uncommitted changed source",
    )
    .unwrap();
    let changed = fixture.runner.join("changed-ci-work");
    fs::create_dir(&changed).unwrap();
    let mut log = fs::File::create(changed.join("bootstrap.log")).unwrap();
    assert!(build_and_dispatch_ci(&fixture.source, &changed, &env, &request, &mut log).is_err());
    assert!(
        !changed.join("build-home").exists(),
        "changed source must fail before Cargo starts"
    );
}
#[test]
fn actual_protected_checkout_locked_build_and_dispatch_cover_every_release_target() {
    let fixture = Fixture::new();
    for target in RELEASE_TARGETS {
        let output = fixture.run(
            if *target == "resolve" {
                "resolve"
            } else {
                "run"
            },
            target,
            false,
            false,
        );
        assert!(
            output.status.success(),
            "{target}: {} {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
            fs::read_to_string(fixture._temp.path().join("cargo-fixture.log")).unwrap_or_default()
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("private synthetic"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("synthetic-scoped-token"));
        assert_eq!(
            fs::read_dir(&fixture.runner).unwrap().count(),
            0,
            "Checkout and build cleanup: {target}"
        );
    }
    let output = fs::read_to_string(&fixture.env["GITHUB_OUTPUT"]).unwrap();
    assert!(output.contains(&format!("source_sha={}\n", fixture.sha)));
    assert!(output.contains("version=1.2.3\nbuild_number=42\nworkflow_id="));
    for target in leap_release_launcher::input::BUILD_TARGETS {
        assert!(
            fixture.run("run", target, true, false).status.success(),
            "build-only {target}"
        );
    }
    let failure = fixture.run("run", "linux", true, true);
    assert!(!failure.status.success());
    assert!(!String::from_utf8_lossy(&failure.stderr).contains("private synthetic"));
    assert_eq!(fs::read_dir(&fixture.runner).unwrap().count(), 0);
}
#[test]
fn private_task_failure_is_not_misreported_as_native_tool_build_failure() {
    let fixture = Fixture::new();
    let failure = fixture.run("run", "linux", true, true);
    assert!(!failure.status.success());
    let stdout = String::from_utf8_lossy(&failure.stdout);
    let phases: Vec<_> = stdout
        .lines()
        .filter_map(|line| line.strip_prefix("Native release phase: "))
        .collect();
    assert_eq!(
        phases,
        [
            "private-checkout",
            "source-check",
            "native-toolchain",
            "native-tool-tests",
            "native-tool-build",
            "private-task"
        ]
    );
    let stderr = String::from_utf8_lossy(&failure.stderr);
    assert!(
        stderr.contains("Private release task failed; native CLI compilation and tests passed")
    );
    assert!(!stderr.contains("Build command failed"));
    assert!(!stdout.contains("private synthetic") && !stderr.contains("private synthetic"));
    assert_eq!(fs::read_dir(&fixture.runner).unwrap().count(), 0);
}

#[test]
fn actual_nonancestor_never_materializes_or_executes_native_source() {
    let mut fixture = Fixture::new();
    let reviewed = fixture.sha.clone();
    fs::write(fixture.source.join("unreviewed"), "must not execute").unwrap();
    git(&fixture.source, &["add", "."]);
    git(&fixture.source, &["commit", "-qm", "unapproved descendant"]);
    fixture.sha = git(&fixture.source, &["rev-parse", "HEAD"]);
    git(&fixture.source, &["checkout", "--detach", "-q", &reviewed]);
    git(&fixture.source, &["branch", "-f", "main", &reviewed]);
    let output = fixture.run("run", "linux", true, false);
    assert!(!output.status.success());
    assert_eq!(fs::read_dir(&fixture.runner).unwrap().count(), 0);
}
#[test]
fn actual_locked_native_agent_dispatch_hands_off_all_six_platform_identities() {
    let fixture = Fixture::new();
    for platform in leap_release_launcher::agent::PLATFORMS {
        let temp = tempfile::tempdir_in(&fixture.runner).unwrap();
        let root = temp.path();
        fs::write(root.join("task.log"), b"").unwrap();
        let mut log = fs::File::create(root.join("bootstrap.log")).unwrap();
        let output = root.join("agent-handoff");
        fs::create_dir(&output).unwrap();
        let mut env = fixture.env.clone();
        env.insert("LEAP_AGENT_PLATFORM".into(), platform.to_string());
        env.insert("LEAP_AGENT_OUTPUT".into(), output.to_str().unwrap().into());
        env.insert(
            "RELEASE_TARGET".into(),
            leap_release_launcher::agent::target(platform)
                .unwrap()
                .into(),
        );
        let request = leap_release_launcher::input::Request::parse(
            &json!({"source_sha":fixture.sha,"build_only":true,"build_number":"1"}).to_string(),
        )
        .unwrap();
        leap_release_launcher::launch::build_and_dispatch(
            &fixture.source,
            root,
            &env,
            &request,
            "agent-run",
            &mut log,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(output.join("synthetic-handoff")).unwrap(),
            *platform
        );
        assert!(
            fs::read_to_string(root.join("bootstrap.log"))
                .unwrap()
                .contains("private synthetic compiler")
        );
    }
}

#[test]
fn verified_pre_release_ci_sets_env_only_for_full_release_and_strips_request_field() {
    let sha = "a".repeat(40);
    let full = leap_release_launcher::input::Request::parse(
        &json!({
            "build_only": false,
            "source_sha": sha,
            "version": "1.2.3",
            "build_number": "42",
            "ios_action": "upload",
            "verified_pre_release_ci": true
        })
        .to_string(),
    )
    .unwrap();
    assert!(full.verified_pre_release_ci);
    let normalized = full.normalized().unwrap();
    assert!(
        !normalized.contains("verified_pre_release_ci"),
        "normalized RELEASE_REQUEST must omit verified_pre_release_ci for downstream strict parser"
    );

    // Must fail closed on build_only or missing source_sha.
    assert!(
        leap_release_launcher::input::Request::parse(
            &json!({
                "build_only": true,
                "source_sha": sha,
                "version": "1.2.3",
                "build_number": "42",
                "ios_action": "skip",
                "verified_pre_release_ci": true
            })
            .to_string()
        )
        .is_err()
    );
    assert!(
        leap_release_launcher::input::Request::parse(
            &json!({
                "build_only": false,
                "source_sha": "",
                "version": "1.2.3",
                "build_number": "42",
                "ios_action": "upload",
                "verified_pre_release_ci": true
            })
            .to_string()
        )
        .is_err()
    );

    // End-to-end dispatch check: LEAP_VERIFIED_PRE_RELEASE_CI=1 reaches the child ONLY when requested.
    let fixture = Fixture::new();
    let cli = r#"fn main() {
        use std::{env,fs,path::Path};
        let args:Vec<_>=env::args().skip(1).collect();
        let req = env::var("RELEASE_REQUEST").unwrap();
        assert!(!req.contains("verified_pre_release_ci"));
        let val = env::var("LEAP_VERIFIED_PRE_RELEASE_CI").unwrap_or_default();
        fs::write(Path::new(&args[4]).join("verified-flag"), val).unwrap();
    }"#;
    fs::write(fixture.source.join("tools/release-cli/src/main.rs"), cli).unwrap();
    git(&fixture.source, &["add", "tools/release-cli/src/main.rs"]);
    git(&fixture.source, &["commit", "-qm", "verified ci env check"]);
    let head = git(&fixture.source, &["rev-parse", "HEAD"]);
    git(
        &fixture.source,
        &[
            "config",
            "submodule.leapterm-release.url",
            leap_release_launcher::source::PUBLIC_URL,
        ],
    );
    git(
        &fixture.source.join("leapterm-release"),
        &[
            "remote",
            "set-url",
            "origin",
            leap_release_launcher::source::PUBLIC_URL,
        ],
    );
    let mut env = fixture.env.clone();
    env.insert("RELEASE_TARGET".into(), "linux".into());
    env.insert("RESOLVED_SOURCE_SHA".into(), head.clone());
    env.insert("LEAP_VERIFIED_PRE_RELEASE_CI".into(), "1".into());
    let unverified_req = leap_release_launcher::input::Request::parse(
        &json!({"build_only":false,"source_sha":head,"version":"1.2.3","build_number":"42","ios_action":"upload","verified_pre_release_ci":false}).to_string(),
    )
    .unwrap();
    let root1 = tempfile::tempdir_in(&fixture.runner).unwrap();
    fs::write(root1.path().join("task.log"), b"").unwrap();
    let mut log1 = fs::File::create(root1.path().join("bootstrap.log")).unwrap();
    leap_release_launcher::launch::build_and_dispatch(
        &fixture.source,
        root1.path(),
        &env,
        &unverified_req,
        "verify-build",
        &mut log1,
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(root1.path().join("release-work/verified-flag")).unwrap(),
        "",
        "ambient LEAP_VERIFIED_PRE_RELEASE_CI must be scrubbed when request.verified_pre_release_ci is false"
    );

    let verified_req = leap_release_launcher::input::Request::parse(
        &json!({"build_only":false,"source_sha":head,"version":"1.2.3","build_number":"42","ios_action":"upload","verified_pre_release_ci":true}).to_string(),
    )
    .unwrap();
    let root2 = tempfile::tempdir_in(&fixture.runner).unwrap();
    fs::write(root2.path().join("task.log"), b"").unwrap();
    let mut log2 = fs::File::create(root2.path().join("bootstrap.log")).unwrap();
    leap_release_launcher::launch::build_and_dispatch(
        &fixture.source,
        root2.path(),
        &env,
        &verified_req,
        "verify-build",
        &mut log2,
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(root2.path().join("release-work/verified-flag")).unwrap(),
        "1"
    );
}

#[test]
fn shallow_fetch_handles_tip_and_falls_back_for_older_ancestor_commit() {
    let fixture = Fixture::new();
    let ancestor = fixture.sha.clone();
    fs::write(fixture.source.join("newer.txt"), "second commit").unwrap();
    git(&fixture.source, &["add", "newer.txt"]);
    git(&fixture.source, &["commit", "-qm", "second commit on main"]);
    // Requesting the older ancestor commit must succeed via automatic unshallow fallback.
    let mut env = fixture.env.clone();
    env.insert("RELEASE_TARGET".into(), "resolve".into());
    env.insert(
        "RELEASE_REQUEST".into(),
        json!({"build_only":true,"source_sha":ancestor,"builder_sha":env["GITHUB_SHA"],"version":"1.2.3","build_number":"42","ios_action":"skip"}).to_string(),
    );
    let out = Command::new(env!("CARGO_BIN_EXE_leap-release-launcher"))
        .arg("resolve")
        .env_clear()
        .envs(&env)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ancestor resolve failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // And requesting the older ancestor commit in a build command (which starts with --depth=1) must also succeed!
    env.insert("RELEASE_TARGET".into(), "linux".into());
    env.insert("RESOLVED_SOURCE_SHA".into(), ancestor.clone());
    let out2 = Command::new(env!("CARGO_BIN_EXE_leap-release-launcher"))
        .arg("run")
        .env_clear()
        .envs(&env)
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "shallow fetch with ancestor fallback failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
}

#[test]
fn public_toolchain_cache_env_forwards_only_canonical_non_symlink_paths() {
    let temp = tempfile::tempdir().unwrap();
    let runner_canon = temp.path().canonicalize().unwrap();
    let runner_str = temp.path().to_string_lossy().into_owned();
    let cache_root = runner_canon.join("public-toolchain-cache");
    let flutter_dir = cache_root.join("flutter-sdk");
    let ndk_dir = cache_root.join("android-ndk");
    fs::create_dir_all(&flutter_dir).unwrap();
    fs::create_dir_all(&ndk_dir).unwrap();

    // Valid existing dirs (`flutter-sdk`, `android-ndk`) + valid missing leaf before cache save (`playwright-chromium`).
    let playwright_missing = runner_canon
        .join("public-toolchain-cache")
        .join("playwright-chromium");
    let mut parent = leap_release_launcher::Environment::from([
        ("PATH".into(), "/usr/bin".into()),
        ("RUNNER_TEMP".into(), runner_str.clone()),
        (
            "LEAP_PUBLIC_FLUTTER_SDK_CACHE_DIR".into(),
            format!("{runner_str}/public-toolchain-cache/flutter-sdk"),
        ),
        (
            "LEAP_PUBLIC_ANDROID_NDK_CACHE_DIR".into(),
            ndk_dir.to_string_lossy().into_owned(),
        ),
        (
            "LEAP_PUBLIC_PLAYWRIGHT_CACHE_DIR".into(),
            playwright_missing.to_string_lossy().into_owned(),
        ),
        // Private compiler / FreeRDP / launcher caches must stay stripped.
        ("LEAP_LAUNCHER_CACHE_DIR".into(), "/tmp/launcher".into()),
        ("LEAP_LINUX_FREERDP_CACHE_DIR".into(), "/tmp/freerdp".into()),
        ("PUB_CACHE_DIR".into(), "/tmp/pub".into()),
        ("SCCACHE_DIR".into(), "/tmp/sccache".into()),
        ("RUSTC_WRAPPER".into(), "sccache".into()),
    ]);
    let ci_req = leap_release_launcher::ci_request::SourceCiRequest {
        identity: leap_release_launcher::ci_request::PipelineIdentity {
            source_repository: "example-org/private-source".into(),
            source_sha: "a".repeat(40),
            builder_repository: leap_release_launcher::ci_request::BUILDER_REPOSITORY.into(),
            builder_sha: "b".repeat(40),
            run_id: "123".into(),
            attempt: "1".into(),
        },
        source_ref: "refs/heads/main".into(),
        stage: "web".into(),
        shard_index: 0,
        shard_count: 2,
    };

    for child in [
        leap_release_launcher::launch::task_environment(&parent),
        leap_release_launcher::publication_candidates::verification_environment(&parent),
        leap_release_launcher::ci_request::ci_child_environment(&parent, &ci_req).unwrap(),
    ] {
        assert_eq!(
            child.get("LEAP_PUBLIC_FLUTTER_SDK_CACHE_DIR"),
            Some(&flutter_dir.to_string_lossy().into_owned())
        );
        assert_eq!(
            child.get("LEAP_PUBLIC_ANDROID_NDK_CACHE_DIR"),
            Some(&ndk_dir.to_string_lossy().into_owned())
        );
        assert_eq!(
            child.get("LEAP_PUBLIC_PLAYWRIGHT_CACHE_DIR"),
            Some(&playwright_missing.to_string_lossy().into_owned())
        );
        for stripped in [
            "LEAP_LAUNCHER_CACHE_DIR",
            "LEAP_LINUX_FREERDP_CACHE_DIR",
            "PUB_CACHE_DIR",
            "SCCACHE_DIR",
            "RUSTC_WRAPPER",
        ] {
            assert!(!child.contains_key(stripped), "{stripped} must be stripped");
        }
    }

    // Outside RUNNER_TEMP, parent traversal, mismatched leaf, or regular file at leaf must be stripped.
    let outside = tempfile::tempdir().unwrap();
    let bad_file = cache_root.join("playwright-chromium");
    fs::write(&bad_file, b"not a directory").unwrap();
    parent.insert(
        "LEAP_PUBLIC_FLUTTER_SDK_CACHE_DIR".into(),
        outside
            .path()
            .join("public-toolchain-cache/flutter-sdk")
            .to_string_lossy()
            .into_owned(),
    );
    parent.insert(
        "LEAP_PUBLIC_ANDROID_NDK_CACHE_DIR".into(),
        format!("{runner_str}/public-toolchain-cache/../public-toolchain-cache/android-ndk"),
    );
    parent.insert(
        "LEAP_PUBLIC_PLAYWRIGHT_CACHE_DIR".into(),
        bad_file.to_string_lossy().into_owned(),
    );
    for child in [
        leap_release_launcher::launch::task_environment(&parent),
        leap_release_launcher::publication_candidates::verification_environment(&parent),
        leap_release_launcher::ci_request::ci_child_environment(&parent, &ci_req).unwrap(),
    ] {
        assert!(!child.contains_key("LEAP_PUBLIC_FLUTTER_SDK_CACHE_DIR"));
        assert!(!child.contains_key("LEAP_PUBLIC_ANDROID_NDK_CACHE_DIR"));
        assert!(!child.contains_key("LEAP_PUBLIC_PLAYWRIGHT_CACHE_DIR"));
    }

    #[cfg(unix)]
    {
        fs::remove_file(&bad_file).unwrap();
        std::os::unix::fs::symlink(outside.path(), &bad_file).unwrap();
        parent.insert(
            "LEAP_PUBLIC_PLAYWRIGHT_CACHE_DIR".into(),
            bad_file.to_string_lossy().into_owned(),
        );
        assert!(
            !leap_release_launcher::publication_candidates::verification_environment(&parent)
                .contains_key("LEAP_PUBLIC_PLAYWRIGHT_CACHE_DIR")
        );
    }
}

#[test]
fn runner_temp_reuses_native_target_dir_across_sequential_steps_when_hosted() {
    let fixture = Fixture::new();
    let cli = r#"fn main() {
        use std::{env,fs,path::Path};
        let args:Vec<_>=env::args().skip(1).collect();
        fs::write(Path::new(&args[4]).join("ran"), &args[0]).unwrap();
    }"#;
    fs::write(fixture.source.join("tools/release-cli/src/main.rs"), cli).unwrap();
    git(&fixture.source, &["add", "tools/release-cli/src/main.rs"]);
    git(&fixture.source, &["commit", "-qm", "hosted reuse cli"]);
    let head = git(&fixture.source, &["rev-parse", "HEAD"]);
    git(
        &fixture.source,
        &[
            "config",
            "submodule.leapterm-release.url",
            leap_release_launcher::source::PUBLIC_URL,
        ],
    );
    git(
        &fixture.source.join("leapterm-release"),
        &[
            "remote",
            "set-url",
            "origin",
            leap_release_launcher::source::PUBLIC_URL,
        ],
    );
    let mut env = fixture.env.clone();
    env.insert("RUNNER_OS".into(), "Linux".into());
    env.insert("RUNNER_ARCH".into(), "X64".into());
    env.insert("RELEASE_TARGET".into(), "linux".into());
    env.insert("RESOLVED_SOURCE_SHA".into(), head.clone());
    let req = leap_release_launcher::input::Request::parse(
        &json!({
            "build_only": false,
            "source_sha": head,
            "version": "1.2.3",
            "build_number": "42",
            "ios_action": "upload",
            "verified_pre_release_ci": true
        })
        .to_string(),
    )
    .unwrap();
    let leaf = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    let shared_target = fixture.runner.join("leap-native-release-target").join(leaf);
    let bin_path = shared_target.join("release").join(if cfg!(windows) {
        "leap-release.exe"
    } else {
        "leap-release"
    });
    for i in 0..2 {
        let root = tempfile::tempdir_in(&fixture.runner).unwrap();
        fs::write(root.path().join("task.log"), b"").unwrap();
        let mut log = fs::File::create(root.path().join("bootstrap.log")).unwrap();
        leap_release_launcher::launch::build_and_dispatch(
            &fixture.source,
            root.path(),
            &env,
            &req,
            "verify-build",
            &mut log,
        )
        .unwrap_or_else(|e| panic!("iteration {i} failed: {e}"));
        assert!(bin_path.is_file(), "shared target binary must persist");
        assert_eq!(
            fs::read_to_string(root.path().join("release-work/ran")).unwrap(),
            "verify-build"
        );
    }
    let cargo_log = fs::read_to_string(fixture._temp.path().join("cargo-fixture.log")).unwrap();
    assert!(
        !cargo_log.contains("Compiling leap-release"),
        "second sequential step in same job should reuse warm binary: {cargo_log}"
    );
}

#[test]
fn transient_fetch_failure_retries_and_succeeds_against_real_repo() {
    let fixture = Fixture::new();
    let bin = fixture._temp.path().join("bin");
    let real_transport = bin.join("git");
    let inner_transport = bin.join("git-inner");
    fs::rename(&real_transport, &inner_transport).unwrap();
    let attempts_file = fixture._temp.path().join("fetch-attempts.log");
    let wrapper = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
args=("$@")
is_fetch=0
for arg in "${{args[@]}}"; do
  if [[ "$arg" == "fetch" ]]; then
    is_fetch=1
    break
  fi
done
if [[ "$is_fetch" == "1" ]]; then
  echo attempt >> {attempts}
  count="$(wc -l < {attempts} | tr -d '[:space:]')"
  if [[ "$count" == "1" ]]; then
    echo "Connection closed by remote host during fetch" >&2
    exit 128
  fi
fi
exec {inner} "$@"
"#,
        attempts = quoted(&attempts_file),
        inner = quoted(&inner_transport),
    );
    script(&real_transport, &wrapper);

    let out = fixture.run("resolve", "resolve", true, false);
    assert!(
        out.status.success(),
        "expected transient fetch failure to recover on retry: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let recorded = fs::read_to_string(&attempts_file).unwrap();
    assert_eq!(
        recorded.lines().count(),
        2,
        "fetch must retry immediately after first failure and succeed on attempt 2: {recorded}"
    );
}

#[test]
fn private_task_dir_uses_deterministic_dir_and_falls_back_concurrently() {
    let runner = tempfile::tempdir().unwrap();
    let expected = runner.path().join("native-private-task");

    let primary = leap_release_launcher::launch::PrivateTaskDir::create(runner.path()).unwrap();
    assert_eq!(primary.path(), expected);
    assert!(primary.path().is_dir());

    let concurrent = leap_release_launcher::launch::PrivateTaskDir::create(runner.path()).unwrap();
    let concurrent_path = concurrent.path().to_path_buf();
    assert_ne!(concurrent_path, expected);
    assert_eq!(concurrent_path.parent(), Some(runner.path()));
    assert!(
        concurrent_path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("native-private-task-"))
    );

    drop(concurrent);
    assert!(!concurrent_path.exists());
    assert!(expected.exists());

    drop(primary);
    assert!(!expected.exists());

    let reused = leap_release_launcher::launch::PrivateTaskDir::create(runner.path()).unwrap();
    assert_eq!(reused.path(), expected);
    drop(reused);
    assert!(!expected.exists());

    // Simulate an interrupted prior run leaving a stale directory + unlocked marker file.
    fs::create_dir_all(expected.join("stale-source")).unwrap();
    fs::write(expected.join("stale-source/marker"), b"leftover").unwrap();
    fs::write(runner.path().join("native-private-task.lock"), b"").unwrap();
    let reclaimed = leap_release_launcher::launch::PrivateTaskDir::create(runner.path()).unwrap();
    assert_eq!(reclaimed.path(), expected);
    assert!(!expected.join("stale-source").exists());
    drop(reclaimed);
    assert!(!expected.exists());
}

#[test]
fn verified_nightly_run_and_split_desktop_checks_skip_duplicate_tool_tests() {
    let fixture = Fixture::new();
    let head = fixture.sha.clone();
    let mut env = fixture.env.clone();
    env.insert("RELEASE_TARGET".into(), "linux".into());
    env.insert("RESOLVED_SOURCE_SHA".into(), head.clone());
    env.insert("APPROVED_RELEASE_SOURCE_SHA".into(), head.clone());

    let verified_req = leap_release_launcher::input::Request::parse(
        &json!({
            "build_only": false,
            "run_test": true,
            "source_sha": head,
            "version": "1.2.3",
            "build_number": "42",
            "ios_action": "upload",
            "verified_pre_release_ci": true
        })
        .to_string(),
    )
    .unwrap();
    env.insert(
        "RELEASE_REQUEST".into(),
        serde_json::to_string(&verified_req).unwrap(),
    );

    let out = Command::new(env!("CARGO_BIN_EXE_leap-release-launcher"))
        .arg("run")
        .env_clear()
        .envs(&env)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let phases: Vec<_> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.strip_prefix("Native release phase: "))
        .map(str::to_string)
        .collect();
    assert_eq!(
        phases,
        [
            "private-checkout",
            "source-check",
            "native-toolchain",
            "native-tool-build",
            "private-task"
        ],
        "verified_pre_release_ci=true run should skip duplicate native-tool-tests"
    );

    // Split native/flutter desktop check jobs also skip duplicate native-tool-tests.
    fs::write(
        fixture.source.join("tools/release-cli/src/main.rs"),
        "fn main() {}",
    )
    .unwrap();
    git(&fixture.source, &["add", "tools/release-cli/src/main.rs"]);
    git(&fixture.source, &["commit", "-qm", "verify-build fixture"]);
    let split_head = git(&fixture.source, &["rev-parse", "HEAD"]);
    let mut desktop_env = fixture.env.clone();
    desktop_env.insert("RELEASE_TARGET".into(), "macos".into());
    desktop_env.insert("RESOLVED_SOURCE_SHA".into(), split_head.clone());
    desktop_env.insert("APPROVED_RELEASE_SOURCE_SHA".into(), split_head.clone());
    desktop_env.insert("LEAP_DESKTOP_CHECK".into(), "flutter".into());
    let unverified_req = leap_release_launcher::input::Request::parse(
        &json!({
            "build_only": true,
            "run_test": true,
            "source_sha": split_head,
            "version": "1.2.3",
            "build_number": "42",
            "ios_action": "skip",
            "verified_pre_release_ci": false
        })
        .to_string(),
    )
    .unwrap();
    desktop_env.insert(
        "RELEASE_REQUEST".into(),
        serde_json::to_string(&unverified_req).unwrap(),
    );
    let out_split = Command::new(env!("CARGO_BIN_EXE_leap-release-launcher"))
        .arg("verify-build")
        .env_clear()
        .envs(&desktop_env)
        .output()
        .unwrap();
    assert!(
        out_split.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_split.stderr)
    );
    let split_phases: Vec<_> = String::from_utf8_lossy(&out_split.stdout)
        .lines()
        .filter_map(|line| line.strip_prefix("Native release phase: "))
        .map(str::to_string)
        .collect();
    assert_eq!(
        split_phases,
        [
            "private-checkout",
            "source-check",
            "native-toolchain",
            "native-tool-build",
            "private-task"
        ],
        "split flutter verify-build job should skip duplicate native-tool-tests"
    );
}
