use crate::{
    Environment, Result, clean_environment,
    input::{Request, validate_authority},
    process, source,
};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};
pub fn checkout_failure(path: &Path) -> &'static str {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = crate::guards::open_regular(path, 64 * 1024 * 1024) else {
        return "unclassified";
    };
    let Ok(info) = file.metadata() else {
        return "unclassified";
    };
    if file
        .seek(SeekFrom::Start(info.len().saturating_sub(65536)))
        .is_err()
    {
        return "unclassified";
    }
    let mut bytes = Vec::new();
    if file.take(65536).read_to_end(&mut bytes).is_err() {
        return "unclassified";
    }
    let text = String::from_utf8_lossy(&bytes);
    for (category, patterns) in [
        (
            "host-key-verification",
            vec!["Host key verification failed", "host key is known"],
        ),
        (
            "checkout-key-format",
            vec!["invalid format", "error in libcrypto"],
        ),
        (
            "checkout-authentication",
            vec!["Permission denied (publickey)", "Repository not found"],
        ),
        (
            "checkout-git-lock",
            vec![
                ".lock': File exists",
                "shallow.lock",
                "index.lock",
                "Unable to create '",
            ],
        ),
        (
            "checkout-network",
            vec![
                "Could not resolve hostname",
                "Connection timed out",
                "Operation timed out",
                "Connection refused",
                "Connection reset",
                "Broken pipe",
                "kex_exchange_identification",
                "unexpected end of file",
                "early EOF",
                "fetch-pack",
                "Network is unreachable",
                "timed out",
            ],
        ),
        (
            "source-reference",
            vec!["couldn't find remote ref", "Not a valid object name"],
        ),
    ] {
        if patterns.iter().any(|p| text.contains(p)) {
            return category;
        }
    }
    "unclassified"
}
pub fn diagnostic_phase(path: &Path) -> String {
    use std::io::Read;
    let Ok(mut file) = crate::guards::open_regular(path, 512) else {
        return String::new();
    };
    let mut bytes = Vec::new();
    if file.read_to_end(&mut bytes).is_err() {
        return String::new();
    }
    let Ok(value) = crate::json::parse(&bytes) else {
        return String::new();
    };
    let stage = value["stage"].as_str().unwrap_or("");
    if ![
        "source-check",
        "rust-toolchain",
        "flutter-sdk",
        "system-dependencies",
        "android-sdk",
        "package-resolution",
        "application-build",
        "lockfile-check",
        "complete",
    ]
    .contains(&stage)
    {
        return String::new();
    }
    let mut result = format!("Last completed/attempted phase: {stage}\n");
    if let Some(categories) = value["diagnostics"].as_array() {
        for category in categories
            .iter()
            .take(6)
            .filter_map(serde_json::Value::as_str)
        {
            if [
                "android-kotlin-plugin",
                "android-sdk-level",
                "android-java-version",
                "android-namespace",
                "android-apk-output",
                "dependency-resolution",
                "windows-visual-studio",
                "cmake-minimum-version",
                "native-build-hook",
                "rust-compilation",
                "native-linker",
                "dart-compilation",
                "windows-symlinks",
                "missing-native-library",
                "network-download",
                "android-ndk",
            ]
            .contains(&category)
            {
                result.push_str(&format!("Build diagnostic category: {category}\n"));
            }
        }
    }
    result
}
fn required<'a>(env: &'a Environment, key: &str) -> Result<&'a str> {
    env.get(key)
        .filter(|v| !v.is_empty())
        .map(String::as_str)
        .ok_or("Missing protected native release configuration")
}
/// Protected configuration is scoped by workflow steps. Only named protocol inputs cross.
pub fn task_environment(parent: &Environment) -> Environment {
    let mut env = clean_environment(parent);
    for (key, value) in parent {
        if matches!(
            key.as_str(),
            "RELEASE_TARGET"
                | "RELEASE_REQUEST"
                | "SOURCE"
                | "SOURCE_REPOSITORY"
                | "SOURCE_BRANCH"
                | "RESOLVED_SOURCE_SHA"
                | "RESOLVED_VERSION"
                | "RESOLVED_BUILD_NUMBER"
                | "BUILD_CONFIG"
                | "STORAGE_CONFIG"
                | "BUILD_CACHE_STORAGE_CONFIG"
                | "SIGNING_CONFIG"
                | "IOS_WIDGET_PROVISIONING_PROFILE_BASE64"
                | "DOWNLOAD_CONFIG"
                | "APPLE_CONFIG"
                | "RELEASE_CONFIG"
                | "GH_TOKEN"
                | "GITHUB_TOKEN"
                | "ACTIONS_ID_TOKEN_REQUEST_URL"
                | "ACTIONS_ID_TOKEN_REQUEST_TOKEN"
        ) || (key.starts_with("GITHUB_")
            && ![
                "GITHUB_ENV",
                "GITHUB_OUTPUT",
                "GITHUB_PATH",
                "GITHUB_STATE",
                "GITHUB_STEP_SUMMARY",
            ]
            .contains(&key.as_str()))
            || (key.starts_with("LEAP_")
                && ![
                    "LEAP_LAUNCHER_CACHE_DIR",
                    "LEAP_NATIVE_STAGE_CACHE_DIR",
                    "LEAP_C_COMPILER_LAUNCHER",
                    "LEAP_LINUX_FREERDP_CACHE_DIR",
                    "LEAP_MACOS_FREERDP_CACHE_DIR",
                    "LEAP_MOBILE_FREERDP_CACHE_DIR",
                    "LEAP_MOBILE_SDK_ARCHIVES_DIR",
                    "LEAP_PUBLIC_FLUTTER_SDK_CACHE_DIR",
                    "LEAP_PUBLIC_ANDROID_NDK_CACHE_DIR",
                    "LEAP_PUBLIC_PLAYWRIGHT_CACHE_DIR",
                ]
                .contains(&key.as_str()))
            || key.starts_with("LEAPTERM_")
            || key.starts_with("APP_STORE_CONNECT_")
            || key.starts_with("RESOLVED_")
            || matches!(
                key.as_str(),
                "RUNNER_TEMP"
                    | "RELEASE_IOS_DELIVERY_RESULT"
                    | "PRIVATE_RELEASE_TOKEN"
                    | "WINDOWS_PREVIEW_OUTPUT_DIR"
                    | "MANAGED_RTC_PROVIDER_ENVIRONMENT_FILE"
                    | "MANAGED_RTC_IDENTITY_FIXTURE_FILE"
            )
        {
            env.insert(key.clone(), value.clone());
        }
    }
    crate::forward_public_toolchain_caches(parent, &mut env);
    env
}
/// Match the private application context's public trust-key contract before
/// acquiring source or compiling tools. This checks encoding, not provenance;
/// only the operator's reviewed provider key is valid for a real application.
fn validate_provider_public_key(env: &Environment) -> Result<()> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let encoded = env
        .get("LEAPTERM_VPN_PROVIDER_PUBLIC_KEY")
        .filter(|value| !value.is_empty())
        .ok_or("Missing LEAPTERM_VPN_PROVIDER_PUBLIC_KEY; configure the reviewed application trust key")?;
    const INVALID: &str = "Invalid LEAPTERM_VPN_PROVIDER_PUBLIC_KEY; expected a canonical nonzero 32-byte base64url public key";
    if encoded.len() != 43 {
        return Err(INVALID);
    }
    let bytes = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| INVALID)?;
    if bytes.len() != 32
        || bytes.iter().all(|byte| *byte == 0)
        || URL_SAFE_NO_PAD.encode(&bytes) != *encoded
    {
        return Err(INVALID);
    }
    Ok(())
}

fn desktop_check<'a>(
    env: &'a Environment,
    command: &str,
    request: &Request,
) -> Result<Option<&'a str>> {
    match env.get("LEAP_DESKTOP_CHECK").map(String::as_str) {
        None | Some("full") => Ok(None),
        Some(check @ ("package" | "native" | "flutter"))
            if command == "verify-build"
                && request.run_test
                && !request.preview_windows_self_sign
                && matches!(
                    required(env, "RELEASE_TARGET")?,
                    "linux" | "windows" | "macos" | "ios"
                ) =>
        {
            Ok(Some(check))
        }
        _ => Err("Invalid desktop verification job"),
    }
}

fn should_skip_native_tool_tests(stage: &NativeStage<'_>, env: &Environment) -> Result<bool> {
    match stage {
        NativeStage::Ci(_)
        | NativeStage::RetainedArtifacts(_, _)
        | NativeStage::WindowsSdk(_, _) => Ok(true),
        NativeStage::Release(
            _,
            "agent-run"
            | "sign-public-candidates"
            | "prepare-publication"
            | "prepare-private-final-archive"
            | "verify-private-final-archive"
            | "publish-candidates",
        ) => Ok(true),
        NativeStage::Release(request, "verify-build") => {
            let target = required(env, "RELEASE_TARGET")?;
            let duplicate_host_os_track = match target {
                "android" | "web" => matches!(request.verify_target.as_str(), "all" | "fast"),
                "ios" => matches!(request.verify_target.as_str(), "all" | "slow"),
                _ => false,
            };
            Ok(!request.run_test
                || request.verified_pre_release_ci
                || duplicate_host_os_track
                || matches!(
                    desktop_check(env, "verify-build", request)?,
                    Some("native" | "flutter")
                ))
        }
        NativeStage::Release(request, "run") => Ok(request.verified_pre_release_ci),
        _ => Ok(false),
    }
}

#[test]
fn desktop_jobs_require_verify_build_with_tests_and_no_preview() {
    let mut env = Environment::new();
    let mut request = Request::parse(
        &serde_json::json!({
            "source_sha": "a".repeat(40), "build_number": "42",
            "build_only": true, "run_test": true,
        })
        .to_string(),
    )
    .unwrap();
    for build_only in [true, false] {
        request.build_only = build_only;
        for target in ["linux", "windows", "macos", "ios"] {
            env.insert("RELEASE_TARGET".into(), target.into());
            for job in ["package", "native", "flutter"] {
                env.insert("LEAP_DESKTOP_CHECK".into(), job.into());
                assert_eq!(
                    desktop_check(&env, "verify-build", &request).unwrap(),
                    Some(job)
                );
                assert!(desktop_check(&env, "run", &request).is_err());
            }
        }
    }
    request.build_only = true;
    request.preview_windows_self_sign = true;
    assert!(desktop_check(&env, "verify-build", &request).is_err());
    request.preview_windows_self_sign = false;
    request.run_test = false;
    assert!(desktop_check(&env, "verify-build", &request).is_err());
    request.run_test = true;
    env.insert("RELEASE_TARGET".into(), "android".into());
    assert!(desktop_check(&env, "verify-build", &request).is_err());
    env.insert("LEAP_DESKTOP_CHECK".into(), "full".into());
    assert_eq!(desktop_check(&env, "verify-build", &request).unwrap(), None);
}

#[test]
fn skip_native_tool_tests_avoids_duplicate_host_os_runs() {
    let request = Request::parse(
        &serde_json::json!({
            "source_sha": "a".repeat(40), "build_number": "42",
            "build_only": false, "run_test": true,
            "ios_action": "upload",
            "verify_target": "all",
            "verified_pre_release_ci": false,
        })
        .to_string(),
    )
    .unwrap();
    for (target, expected_skip) in [
        ("linux", false),
        ("macos", false),
        ("windows", false),
        ("android", true),
        ("web", true),
        ("ios", true),
    ] {
        let env = Environment::from([("RELEASE_TARGET".into(), target.into())]);
        assert_eq!(
            should_skip_native_tool_tests(&NativeStage::Release(&request, "verify-build"), &env)
                .unwrap(),
            expected_skip,
            "verify_target=all target={target}"
        );
    }
    let ios_only = Request::parse(
        &serde_json::json!({
            "source_sha": "a".repeat(40), "build_number": "42",
            "build_only": true, "run_test": true,
            "ios_action": "skip",
            "verify_target": "ios",
            "verified_pre_release_ci": false,
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        !should_skip_native_tool_tests(
            &NativeStage::Release(&ios_only, "verify-build"),
            &Environment::from([("RELEASE_TARGET".into(), "ios".into())]),
        )
        .unwrap()
    );
    let android_only = Request::parse(
        &serde_json::json!({
            "source_sha": "a".repeat(40), "build_number": "42",
            "build_only": true, "run_test": true,
            "ios_action": "skip",
            "verify_target": "android",
            "verified_pre_release_ci": false,
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        !should_skip_native_tool_tests(
            &NativeStage::Release(&android_only, "verify-build"),
            &Environment::from([("RELEASE_TARGET".into(), "android".into())]),
        )
        .unwrap()
    );
}

pub fn validate_configuration(env: &Environment, command: &str) -> Result<Request> {
    if command == "agent-run"
        || (command == "retain-artifacts"
            && env.get("GITHUB_WORKFLOW_REF").map(String::as_str)
                == Some(crate::agent::WORKFLOW_REF))
    {
        crate::agent::validate_authority(env)?;
    } else {
        validate_authority(env)?;
    }
    let target = required(env, "RELEASE_TARGET")?;
    if (command == "resolve" && target != "resolve")
        || (command == "verify-ios" && target != "ios")
        || (command == "windows-sdk" && target != "windows")
        || (command == "verify-build" && !crate::input::BUILD_TARGETS.contains(&target))
        || (command == "prepare-publication" && target != "publish")
        || (crate::private_final_archive::command(command) && target != "publish")
        || (command == "sign-public-candidates" && target != "publish")
        || (command == "run" && target == "resolve")
    {
        return Err("Native workflow target mismatch");
    }
    let mut request = Request::parse(required(env, "RELEASE_REQUEST")?)?;
    request.validate_target(target)?;
    let split_non_packaging_check = matches!(
        desktop_check(env, command, &request)?,
        Some("native" | "flutter")
    );
    if command == "verify-ios" && (!request.build_only || request.ios_action != "skip") {
        return Err("verify-ios requires unsigned build-only request");
    }
    if command != "agent-run" && request.builder_sha.is_empty() {
        request.builder_sha = required(env, "GITHUB_SHA")?.to_owned();
    }
    request.resolve_from(env)?;
    if !request.build_only {
        if request.builder_sha != required(env, "GITHUB_SHA")? {
            return Err("Requested builder differs from workflow revision");
        }
        // GitHub's enforced execution policy authorizes the operator. The
        // resolver freezes main (or an explicit ancestor) once for every job.
        if target != "resolve" && required(env, "RESOLVED_SOURCE_SHA")? != request.source_sha {
            return Err("Full release source differs from resolver");
        }
        if target != "resolve"
            && !split_non_packaging_check
            && !["windows-sdk", "retain-artifacts"].contains(&command)
        {
            let config = crate::json::parse(required(env, "BUILD_CONFIG")?.as_bytes())?;
            if config
                .get("LEAP_ENABLE_VPN")
                .and_then(serde_json::Value::as_str)
                != Some("true")
            {
                return Err("Full releases require LEAP_ENABLE_VPN=true");
            }
            required(env, "STORAGE_CONFIG")?;
        }
    }
    if target != "resolve" && request.source_sha.is_empty() {
        return Err("Source revision must be resolved before building");
    }
    if !request.builder_sha.is_empty() && request.builder_sha != required(env, "GITHUB_SHA")? {
        return Err("Requested builder does not match workflow revision");
    }
    if !["agent-run", "windows-sdk", "retain-artifacts"].contains(&command) && target != "resolve" {
        validate_provider_public_key(env)?;
    }
    required(env, "SOURCE_DEPLOY_KEY")?;
    required(env, "SOURCE_KNOWN_HOSTS")?;
    if ["windows-sdk", "retain-artifacts"].contains(&command) {
        required(env, "STORAGE_CONFIG")?;
    }
    Ok(request)
}
pub fn write_outputs(env: &Environment, values: &[(&str, &str)]) -> Result<()> {
    let path = Path::new(required(env, "GITHUB_OUTPUT")?);
    let before = fs::symlink_metadata(path).map_err(|_| "Workflow output unavailable")?;
    if !before.is_file() || crate::guards::reparse(&before) {
        return Err("Unsafe workflow output");
    }
    let mut options = fs::OpenOptions::new();
    options.append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
        if before.nlink() != 1 {
            return Err("Unsafe workflow output");
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = options
        .open(path)
        .map_err(|_| "Workflow output unavailable")?;
    crate::guards::single_link(&file)?;
    if !crate::guards::same(
        &before,
        &file.metadata().map_err(|_| "Workflow output unavailable")?,
    ) {
        return Err("Workflow output changed");
    }
    crate::guards::unchanged(&file, path)?;
    for (key, value) in values {
        if !key
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || *b == b'_')
            || !key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            || value.contains(['\r', '\n', '\0'])
        {
            return Err("Unsafe workflow output value");
        }
    }
    for (key, value) in values {
        writeln!(file, "{key}={value}").map_err(|_| "Workflow output write failed")?;
    }
    Ok(())
}
pub fn git_ssh_candidates(git: &Path) -> Vec<PathBuf> {
    git.ancestors()
        .skip(1)
        .map(|p| p.join("usr/bin/ssh.exe"))
        .collect()
}
pub fn ssh_executable(env: &Environment) -> Result<PathBuf> {
    if cfg!(windows) {
        for base in std::env::split_paths(required(env, "PATH")?) {
            let git = base.join("git.exe");
            if git.is_file() {
                for path in git_ssh_candidates(&git) {
                    if path.is_file() {
                        return Ok(path);
                    }
                }
            }
        }
        Err("Git SSH is unavailable")
    } else {
        Ok(PathBuf::from("/usr/bin/ssh"))
    }
}
pub fn checkout_environment(env: &Environment, key: &Path, known: &Path) -> Result<Environment> {
    let mut safe = clean_environment(env);
    let ssh = ssh_executable(env)?;
    let ssh_null = if cfg!(windows) {
        "none"
    } else {
        crate::null_device()
    };
    safe.insert("GIT_SSH_COMMAND".into(),format!("{} -F {} -i {} -o IdentityAgent=none -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile={} -o GlobalKnownHostsFile={} -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o ForwardAgent=no -o ClearAllForwardings=yes -o ControlMaster=no -o TCPKeepAlive=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ConnectTimeout=30",quote(&ssh.to_string_lossy().replace('\\',"/")),ssh_null,quote(&key.to_string_lossy().replace('\\',"/")),quote(&known.to_string_lossy().replace('\\',"/")),ssh_null));
    safe.insert("GIT_SSH_VARIANT".into(), "ssh".into());
    Ok(safe)
}
pub fn decode_submodule_key(value: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    if value.len() > 65536 {
        return Err("Submodule key exceeds bound");
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|_| "Invalid submodule key encoding")?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "Invalid submodule key format")?;
    if bytes.len() > 32768
        || !text.trim_start().starts_with("-----BEGIN ")
        || !text.contains("PRIVATE KEY-----")
    {
        return Err("Invalid submodule key format");
    }
    Ok(format!("{}\n", text.replace("\r\n", "\n").trim()).into_bytes())
}
pub(crate) fn private_file(path: &Path, bytes: &[u8]) -> Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).read(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|_| "Cannot create private release file")?;
    file.write_all(bytes)
        .map_err(|_| "Cannot write private release file")?;
    Ok(file)
}
pub(crate) fn directory(path: &Path) -> Result<()> {
    fs::create_dir(path).map_err(|_| "Cannot create private release directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|_| "Cannot secure release directory")?;
    }
    Ok(())
}
fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}
fn git_args(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).into()).collect()
}
fn utf8(bytes: Vec<u8>) -> Result<String> {
    String::from_utf8(bytes).map_err(|_| "Invalid native tool output")
}
pub(crate) fn seal(temp: &Path, env: &Environment) {
    let Some(recipient) = env.get("DIAGNOSTICS_PUBLIC_KEY").filter(|v| !v.is_empty()) else {
        return;
    };
    let Some(runner) = env.get("RUNNER_TEMP") else {
        return;
    };
    let mut safe = clean_environment(env);
    safe.insert("DIAGNOSTICS_PUBLIC_KEY".into(), recipient.clone());
    let sealer = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap_or(Path::new("."))
        .join("seal_diagnostics.cjs");
    let target = Path::new(runner).join("encrypted-diagnostics/diagnostics.sealed");
    let args = vec![
        sealer.to_string_lossy().into_owned(),
        temp.to_string_lossy().into_owned(),
        target.to_string_lossy().into_owned(),
    ];
    if process::run(
        Path::new("node"),
        &args,
        temp,
        &safe,
        Duration::from_secs(30),
        None,
    )
    .is_err()
    {
        eprintln!("Encrypted native diagnostics could not be retained.");
    }
}

fn strip_verbatim(path: PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path
    }
}

#[doc(hidden)]
pub enum PrivateTaskDir {
    Deterministic {
        path: PathBuf,
        lock_path: PathBuf,
        _lock: Option<fs::File>,
    },
    Temporary(tempfile::TempDir),
}

fn open_private_task_lock(lock_path: &Path) -> std::result::Result<fs::File, ()> {
    if let Ok(meta) = fs::symlink_metadata(lock_path)
        && (!meta.is_file() || crate::guards::reparse(&meta))
    {
        return Err(());
    }
    let mut options = fs::OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(lock_path).map_err(|_| ())?;
    if file.try_lock().is_err() {
        return Err(());
    }
    Ok(file)
}

impl PrivateTaskDir {
    #[doc(hidden)]
    pub fn create(runner: &Path) -> Result<Self> {
        let candidate = runner.join("native-private-task");
        let lock_path = runner.join("native-private-task.lock");
        if let Ok(lock) = open_private_task_lock(&lock_path) {
            if let Ok(meta) = fs::symlink_metadata(&candidate) {
                if !meta.is_dir() || crate::guards::reparse(&meta) {
                    return Err("Pre-existing private task directory is unsafe");
                }
                let _ = fs::remove_dir_all(&candidate);
            }
            if directory(&candidate).is_ok() {
                return Ok(Self::Deterministic {
                    path: candidate,
                    lock_path,
                    _lock: Some(lock),
                });
            }
        }
        let temp = tempfile::Builder::new()
            .prefix("native-private-task-")
            .tempdir_in(runner)
            .map_err(|_| "Private temporary directory unavailable")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))
                .map_err(|_| "Cannot secure release directory")?;
        }
        Ok(Self::Temporary(temp))
    }

    #[doc(hidden)]
    pub fn path(&self) -> &Path {
        match self {
            Self::Deterministic { path, .. } => path.as_path(),
            Self::Temporary(temp) => temp.path(),
        }
    }
}

impl Drop for PrivateTaskDir {
    fn drop(&mut self) {
        if let Self::Deterministic {
            path,
            lock_path,
            _lock,
        } = self
        {
            let _ = fs::remove_dir_all(path);
            let _ = fs::remove_file(lock_path);
            let _ = _lock.take();
        }
    }
}

pub fn run(command: &str) -> Result<()> {
    let mut env: Environment = std::env::vars().collect();
    if command == "publish-candidates" {
        if std::env::args().len() != 2 {
            return Err("Unexpected native publication arguments");
        }
        let plan = crate::private_final_archive::require_publication(&env)?;
        let directory = crate::publication_candidates::directory(&env)?;
        let mut github = crate::publication_candidates::GitHub::new_for_repo(
            &env,
            &directory,
            plan.source_repository(),
        )?;
        crate::publication_candidates::publish_to_staging(&plan, &mut github)?;
        println!("Verified private staging release publication completed.");
        return Ok(());
    }
    if command == "validate-request" {
        if std::env::args().len() != 2 {
            return Err("Unexpected native release arguments");
        }
        validate_authority(&env)?;
        let request = Request::parse(required(&env, "RELEASE_REQUEST")?)?;
        let builder = required(&env, "GITHUB_SHA")?;
        if !request.builder_sha.is_empty() && request.builder_sha != builder {
            return Err("Requested builder differs from workflow revision");
        }
        // No source credentials are used here. Empty source selects main in
        // the subsequent resolver; supplied SHAs retain ancestry validation.
        write_outputs(
            &env,
            &[
                ("source_sha", &request.source_sha),
                ("builder_sha", builder),
            ],
        )?;
        return Ok(());
    }
    if command == "approve-source" || command == "agent-source" {
        if std::env::args().len() != 2 {
            return Err("Unexpected native release arguments");
        }
        if command == "approve-source" {
            let source = required(&env, "REQUESTED_SOURCE_SHA")?.to_ascii_lowercase();
            let builder = required(&env, "REQUESTED_BUILDER_SHA")?;
            crate::input::validate_approval(&env, &source, builder)?;
            write_outputs(&env, &[("source_sha", &source), ("builder_sha", builder)])?;
        } else {
            let pin = crate::agent::approved_source()?;
            write_outputs(
                &env,
                &[
                    ("source_sha", &pin.source_sha),
                    ("source_branch", &pin.source_branch),
                    ("version", &pin.version),
                ],
            )?;
        }
        return Ok(());
    }
    if command == "verify-agent-handoff" {
        let mut values = Environment::new();
        let mut args = std::env::args().skip(2);
        while let Some(key) = args.next() {
            if !["--directory", "--version", "--platform"].contains(&key.as_str())
                || values.contains_key(&key)
            {
                return Err("Invalid handoff arguments");
            }
            values.insert(key, args.next().ok_or("Missing handoff argument")?);
        }
        if values.len() != 3 {
            return Err("Missing handoff arguments");
        }
        let count = crate::agent::verify_handoff(
            Path::new(&values["--directory"]),
            &values["--version"],
            &values["--platform"],
        )?;
        println!(
            "Verified {count} native package hashes; signing and installation remain separate gates."
        );
        return Ok(());
    }
    if command == "verify-source" {
        let mut args = std::env::args().skip(2);
        let mut values = Environment::new();
        while let Some(key) = args.next() {
            if !["--root", "--sha"].contains(&key.as_str()) || values.contains_key(&key) {
                return Err("Invalid verification arguments");
            }
            let value = args.next().ok_or("Missing verification value")?;
            values.insert(key, value);
        }
        if values.len() != 2 {
            return Err("Expected --root and --sha");
        }
        source::verify_source(Path::new(&values["--root"]), &values["--sha"])?;
        println!("Verified unchanged native source tree.");
        return Ok(());
    }
    if ![
        "resolve",
        "verify-ios",
        "run",
        "verify-build",
        "prepare-publication",
        "prepare-private-final-archive",
        "verify-private-final-archive",
        "sign-public-candidates",
        "agent-run",
        "windows-sdk",
        "retain-artifacts",
    ]
    .contains(&command)
    {
        return Err("Unsupported native command; no legacy fallback");
    }
    if std::env::args().len() != 2 {
        return Err("Unexpected native release arguments");
    }
    let mut request = validate_configuration(&env, command)?;
    if crate::private_final_archive::command(command) {
        crate::publication_candidates::verify_prepared(&env)?;
    }
    let retained = if command == "retain-artifacts" {
        let Some(artifact) = crate::retained_artifacts::artifact(&env, &request)? else {
            println!("No encrypted diagnostic produced by this job.");
            return Ok(());
        };
        if artifact.kind == "diagnostics" {
            crate::retained_artifacts::retain_diagnostics_direct(
                &env,
                &request.source_sha,
                &artifact.path,
                &artifact.scope,
            )?;
            println!("Encrypted diagnostic retained privately.");
            return Ok(());
        }
        Some(artifact)
    } else {
        None
    };
    if command == "verify-ios" && !cfg!(target_os = "macos") {
        return Err("Native iOS verification requires macOS");
    }
    let builder = required(&env, "GITHUB_SHA")?.to_owned();
    let key_data = required(&env, "SOURCE_DEPLOY_KEY")?;
    let hosts = required(&env, "SOURCE_KNOWN_HOSTS")?;
    if key_data.len() > 32768
        || !key_data.trim_start().starts_with("-----BEGIN ")
        || !key_data.contains("PRIVATE KEY-----")
        || hosts.len() > 65536
    {
        return Err("Invalid checkout credential format");
    }

    let runner = strip_verbatim(
        PathBuf::from(required(&env, "RUNNER_TEMP")?)
            .canonicalize()
            .map_err(|_| "Runner temporary directory missing")?,
    );
    let temp = PrivateTaskDir::create(&runner)?;
    let root = strip_verbatim(
        temp.path()
            .canonicalize()
            .map_err(|_| "Private temporary directory unavailable")?,
    );
    let key = root.join("identity");
    let known = root.join("known_hosts");
    let website_key = root.join("website-identity");
    let src = root.join("source");
    directory(&src)?;
    let mut bootstrap = private_file(&root.join("bootstrap.log"), b"")?;
    let _ = private_file(&root.join("task.log"), b"")?;
    private_file(
        &key,
        format!("{}\n", key_data.replace("\r\n", "\n").trim()).as_bytes(),
    )?;
    private_file(
        &known,
        format!("{}\n", hosts.replace("\r\n", "\n").trim()).as_bytes(),
    )?;
    let result = (|| {
        let mut acquisition = checkout_environment(&env, &key, &known)?;
        acquisition.insert(
            "NATIVE_GIT_LOG".into(),
            root.join("bootstrap.log").to_string_lossy().into_owned(),
        );
        let website = env
            .get("SOURCE_SUBMODULE_DEPLOY_KEY_BASE64")
            .filter(|s| !s.is_empty())
            .map(|value| -> Result<Environment> {
                private_file(&website_key, &decode_submodule_key(value)?)?;
                checkout_environment(&env, &website_key, &known)
            })
            .transpose()?;
        source::git(&src, &git_args(&["init", "-q"]), &acquisition)?;
        source::git(
            &src,
            &git_args(&["config", "core.autocrlf", "false"]),
            &acquisition,
        )?;
        let origin_url = format!(
            "ssh://git@ssh.github.com:443/{}.git",
            required(&env, "SOURCE_REPOSITORY")?
        );
        source::git(
            &src,
            &git_args(&["remote", "add", "origin", &origin_url]),
            &acquisition,
        )?;
        println!("Native release phase: private-checkout");
        let full_history = command == "resolve" && !request.source_sha.is_empty();
        request.source_sha = fetch_reviewed_branch(
            &src,
            required(&env, "SOURCE_BRANCH")?,
            &request.source_sha,
            full_history,
            1,
            &acquisition,
        )?;
        if command == "resolve" {
            let timestamp = utf8(process::run(
                Path::new("date"),
                &git_args(&["-u", "+%Y%m%d%H%M"]),
                &root,
                &clean_environment(&env),
                Duration::from_secs(15),
                None,
            )?)?
            .trim()
            .to_owned();
            if timestamp.len() != 12 || !timestamp.bytes().all(|b| b.is_ascii_digit()) {
                return Err("Invalid workflow timestamp");
            }
            write_outputs(
                &env,
                &[
                    ("source_sha", &request.source_sha),
                    ("version", &request.version),
                    ("build_number", &request.build_number),
                    ("workflow_id", &timestamp),
                ],
            )?;
            println!("Native release inputs resolved.");
            return Ok(());
        }
        // Capture the acquired immutable revision before any native child starts.
        env.insert("RESOLVED_SOURCE_SHA".into(), request.source_sha.clone());
        source::git(
            &src,
            &git_args(&["checkout", "--quiet", "--detach", &request.source_sha]),
            &acquisition,
        )?;
        println!("Native release phase: source-check");
        let checkout = clean_environment(&env);
        source::materialize_scoped(
            &src,
            &request.source_sha,
            if command == "agent-run"
                || (command == "retain-artifacts"
                    && crate::retained_artifacts::pipeline_kind(&env)? == "agent")
            {
                None
            } else {
                Some(builder.as_str())
            },
            env.get("SOURCE_SUBMODULE_TOKEN")
                .map(String::as_str)
                .unwrap_or(""),
            website.as_ref(),
            &checkout,
        )?;
        fs::remove_file(&key)
            .and_then(|_| fs::remove_file(&known))
            .map_err(|_| "Checkout credential cleanup failed")?;
        if website_key.exists() {
            fs::remove_file(&website_key).map_err(|_| "Checkout credential cleanup failed")?;
        }
        for key in [
            "SOURCE_DEPLOY_KEY",
            "SOURCE_KNOWN_HOSTS",
            "SOURCE_SUBMODULE_TOKEN",
            "SOURCE_SUBMODULE_DEPLOY_KEY_BASE64",
        ] {
            env.remove(key);
        }
        {
            use std::io::{Seek, SeekFrom};
            bootstrap
                .seek(SeekFrom::End(0))
                .map_err(|_| "Private build log unavailable")?;
        }
        if command == "windows-sdk" {
            run_windows_sdk(&src, &root, &mut env, &request, &mut bootstrap)?;
        } else if command == "retain-artifacts" {
            build_native_stage(
                &src,
                &root,
                &env,
                NativeStage::RetainedArtifacts(
                    &request,
                    retained.as_ref().ok_or("Encrypted artifact missing")?,
                ),
                &mut bootstrap,
            )?;
        } else {
            build_and_dispatch(&src, &root, &env, &request, command, &mut bootstrap)?;
        }
        println!("Native release task completed.");
        Ok(())
    })();
    drop(bootstrap);
    let _ = fs::remove_file(&key);
    let _ = fs::remove_file(&known);
    let _ = fs::remove_file(&website_key);
    if result.is_err() {
        eprintln!(
            "Checkout category: {}",
            checkout_failure(&root.join("bootstrap.log"))
        );
        eprint!("{}", diagnostic_phase(&root.join("status.json")));
    }
    if command != "retain-artifacts" && (result.is_err() || command != "resolve") {
        seal(&root, &env);
    }
    result
}
/// Called only after acquisition, ancestry and complete source closure verification.
pub fn build_and_dispatch(
    src: &Path,
    root: &Path,
    env: &Environment,
    request: &Request,
    command: &str,
    bootstrap: &mut fs::File,
) -> Result<()> {
    build_native_stage(
        src,
        root,
        env,
        NativeStage::Release(request, command),
        bootstrap,
    )
}

pub(crate) fn fetch_reviewed_branch(
    src: &Path,
    branch: &str,
    requested_sha: &str,
    full_history: bool,
    min_depth: usize,
    acquisition: &Environment,
) -> Result<String> {
    let refspec = format!("+refs/heads/{branch}:refs/remotes/origin/reviewed");
    if full_history {
        source::git_retry(
            src,
            &git_args(&[
                "-c",
                "protocol.ssh.allow=always",
                "fetch",
                "--quiet",
                "--no-tags",
                "origin",
                &refspec,
            ]),
            acquisition,
            Duration::from_secs(300),
            5,
        )?;
        return source::resolve_revision(src, requested_sha, acquisition);
    }
    let depth_arg = format!("--depth={}", min_depth.max(1));
    source::git_retry(
        src,
        &git_args(&[
            "-c",
            "protocol.ssh.allow=always",
            "fetch",
            "--quiet",
            "--no-tags",
            &depth_arg,
            "origin",
            &refspec,
        ]),
        acquisition,
        Duration::from_secs(180),
        5,
    )?;
    match source::resolve_revision(src, requested_sha, acquisition) {
        Ok(sha) => Ok(sha),
        Err(err) if requested_sha.is_empty() => Err(err),
        Err(_) => {
            let mut args = vec![
                "-c".into(),
                "protocol.ssh.allow=always".into(),
                "fetch".into(),
                "--quiet".into(),
                "--no-tags".into(),
            ];
            if src.join(".git/shallow").exists() {
                args.push("--unshallow".into());
            }
            args.push("origin".into());
            args.push(refspec);
            source::git_retry(src, &args, acquisition, Duration::from_secs(300), 5)?;
            source::resolve_revision(src, requested_sha, acquisition)
        }
    }
}

fn ensure_pinned_rust_toolchain(
    root: &Path,
    build: &Environment,
    bootstrap: &mut fs::File,
) -> Result<()> {
    println!("Native release phase: native-toolchain");
    if let Ok(installed) = process::run(
        Path::new("rustup"),
        &git_args(&["toolchain", "list"]),
        root,
        build,
        Duration::from_secs(30),
        None,
    ) && String::from_utf8_lossy(&installed)
        .lines()
        .any(|line| line.starts_with("1.95.0-"))
    {
        return Ok(());
    }
    process::run(
        Path::new("rustup"),
        &git_args(&[
            "toolchain",
            "install",
            "1.95.0",
            "--profile",
            "minimal",
            "--no-self-update",
        ]),
        root,
        build,
        Duration::from_secs(900),
        Some(bootstrap),
    )?;
    Ok(())
}

fn run_windows_sdk(
    src: &Path,
    root: &Path,
    env: &mut Environment,
    request: &Request,
    bootstrap: &mut fs::File,
) -> Result<()> {
    let checkout = clean_environment(env);
    let (binary, build_env) =
        build_release_cli(src, root, env, env, &request.source_sha, true, bootstrap)?;
    let runner = PathBuf::from(required(env, "RUNNER_TEMP")?)
        .canonicalize()
        .map_err(|_| "SDK runner directory invalid")?;
    let prefix = runner.join("windows-native-sdk");
    let sdk_key = crate::windows_sdk::cache_key(src, env)?;

    let mut sdk_env =
        crate::retained_artifacts::storage_environment(env, src, &request.source_sha)?;
    for key in [
        "HOME",
        "CARGO_HOME",
        "CARGO_TARGET_DIR",
        "RUSTUP_HOME",
        "CARGO_BUILD_JOBS",
    ] {
        sdk_env.insert(key.into(), build_env[key].clone());
    }
    sdk_env.insert(
        "LEAP_RELEASE_SOURCE_ROOT".into(),
        src.to_string_lossy().into_owned(),
    );
    sdk_env.insert("LEAP_WINDOWS_SDK_CACHE_KEY_SHA256".into(), sdk_key.clone());
    apply_stage_boundary_env(
        &NativeStage::WindowsSdk(request, "put"),
        env,
        src,
        root,
        &mut sdk_env,
    )?;

    if fs::symlink_metadata(&prefix).is_ok() {
        fs::remove_dir_all(&prefix)
            .map_err(|_| "Windows SDK stale directory could not be cleared")?;
    }

    println!("Native release phase: windows-sdk-r2-lookup");
    let mut from_r2_cache = false;
    let mut digest: Option<String> = None;
    if let Ok(out) = process::run(
        &binary,
        &[
            "helper".into(),
            "artifacts".into(),
            "windows-sdk-cache-get".into(),
            "--prefix".into(),
            prefix.to_string_lossy().into_owned(),
            "--key-sha256".into(),
            sdk_key.clone(),
        ],
        root,
        &sdk_env,
        Duration::from_secs(900),
        Some(bootstrap),
    ) && let Ok(parsed) = crate::json::parse(&out)
        && parsed["status"] == "hit"
        && let Some(expected_manifest) = parsed["manifest_sha256"]
            .as_str()
            .filter(|value| crate::source_api::hash(value))
    {
        match crate::windows_sdk::verify_prefix(
            src,
            env,
            &prefix,
            Some(expected_manifest),
            bootstrap,
        ) {
            Ok(verified) => {
                println!("Windows SDK R2 cache hit verified.");
                from_r2_cache = true;
                digest = Some(verified);
            }
            Err(_) => {
                eprintln!("Windows SDK R2 cache verification failed; rebuilding from source.");
                if fs::symlink_metadata(&prefix).is_ok() {
                    let _ = fs::remove_dir_all(&prefix);
                }
            }
        }
    }

    let digest = match digest {
        Some(verified) => verified,
        None => {
            if fs::symlink_metadata(&prefix).is_ok() {
                fs::remove_dir_all(&prefix)
                    .map_err(|_| "Windows SDK stale directory could not be cleared")?;
            }
            crate::windows_sdk::build(src, env, bootstrap)?
        }
    };

    source::verify_tools(src, &checkout)?;
    source::verify(src, &request.source_sha, &checkout, false, 0)?;
    env.insert(
        "LEAPTERM_WINDOWS_SDK_MANIFEST_SHA256".into(),
        digest.clone(),
    );

    if from_r2_cache {
        sdk_env.remove("LEAP_WINDOWS_SDK_CACHE_KEY_SHA256");
    }

    println!("Native release phase: private-task");
    process::run(
        &binary,
        &[
            "helper".into(),
            "artifacts".into(),
            "windows-sdk-put".into(),
            "--prefix".into(),
            prefix.to_string_lossy().into_owned(),
            "--manifest-sha256".into(),
            digest.clone(),
        ],
        root,
        &sdk_env,
        Duration::from_secs(10000),
        Some(bootstrap),
    )?;

    if !from_r2_cache
        && let Err(err) = process::run(
            &binary,
            &[
                "helper".into(),
                "artifacts".into(),
                "windows-sdk-cache-put".into(),
                "--prefix".into(),
                prefix.to_string_lossy().into_owned(),
                "--manifest-sha256".into(),
                digest.clone(),
                "--key-sha256".into(),
                sdk_key,
            ],
            root,
            &sdk_env,
            Duration::from_secs(900),
            Some(bootstrap),
        )
    {
        eprintln!("Windows SDK R2 cache store skipped: {err}");
    }

    source::verify_tools(src, &checkout)?;
    source::verify(src, &request.source_sha, &checkout, false, 0)?;
    write_outputs(
        env,
        &[
            ("manifest_sha256", &digest),
            ("source_sha", &request.source_sha),
        ],
    )
}

/// Build the verified `leap-release` CLI from a byte-checked source checkout
/// without exposing checkout credentials. Returns `(binary_path, build_env)`.
pub(crate) fn build_release_cli(
    src: &Path,
    root: &Path,
    env: &Environment,
    cache_env: &Environment,
    source_sha: &str,
    skip_tool_tests: bool,
    bootstrap: &mut fs::File,
) -> Result<(PathBuf, Environment)> {
    for name in ["identity", "known_hosts", "website-identity"] {
        if root.join(name).exists() {
            return Err("Checkout credential cleanup failed");
        }
    }
    let checkout = clean_environment(env);
    source::verify(src, source_sha, &checkout, false, 0)?;
    source::verify_tools(src, &checkout)?;
    let frozen = crate::guards::Frozen::tree(&src.join("tools"), false)?;
    frozen.verify()?;
    let mut build = clean_environment(env);
    let rustup = env
        .get("RUSTUP_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env.get("HOME").map(String::as_str).unwrap_or("")).join(".rustup")
        });
    if !rustup.is_absolute() {
        return Err("Rust toolchain location unavailable");
    }
    let build_home = root.join("build-home");
    directory(&build_home)?;
    build.insert("HOME".into(), build_home.to_string_lossy().into_owned());
    let cargo_home = crate::native_target_cache::resolve_native_cargo_home(root, env)?;
    build.insert(
        "CARGO_HOME".into(),
        cargo_home.to_string_lossy().into_owned(),
    );
    let target_dir = crate::native_target_cache::resolve_native_target_dir(root, env)?;
    build.insert(
        "CARGO_TARGET_DIR".into(),
        target_dir.to_string_lossy().into_owned(),
    );
    build.insert("RUSTUP_HOME".into(), rustup.to_string_lossy().into_owned());
    let cargo_jobs = env
        .get("CARGO_BUILD_JOBS")
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| (1..=64).contains(&n))
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get().clamp(1, 64))
                .unwrap_or(2)
        })
        .to_string();
    build.insert("CARGO_BUILD_JOBS".into(), cargo_jobs);
    build.insert("CARGO_PROFILE_RELEASE_OPT_LEVEL".into(), "0".into());
    build.insert("CARGO_PROFILE_RELEASE_CODEGEN_UNITS".into(), "256".into());
    build.insert("CARGO_PROFILE_RELEASE_STRIP".into(), "none".into());
    let manifest = src.join("tools/release-cli/Cargo.toml");
    if !manifest.is_file() || !src.join("tools/release-cli/Cargo.lock").is_file() {
        return Err("Pinned source does not contain native release tooling");
    }
    let binary_name = if cfg!(windows) {
        "leap-release.exe"
    } else {
        "leap-release"
    };
    let binary = target_dir.join("release").join(binary_name);
    ensure_pinned_rust_toolchain(root, &build, bootstrap)?;
    if !skip_tool_tests {
        println!("Native release phase: native-tool-tests");
        process::run(
            Path::new("cargo"),
            &[
                "+1.95.0".into(),
                "test".into(),
                "--locked".into(),
                "--manifest-path".into(),
                manifest.to_string_lossy().into_owned(),
            ],
            root,
            &build,
            Duration::from_secs(1800),
            Some(bootstrap),
        )?;
    }
    let binary_cache_lookup = if skip_tool_tests {
        let lookup = crate::native_binary_cache::restore(
            src,
            root,
            &target_dir,
            &binary,
            source_sha,
            &build,
            cache_env,
        );
        match &lookup {
            Ok(crate::native_target_cache::CacheLookup::Hit(_)) => {
                println!("Native release phase: native-binary-cache (hit)");
            }
            Ok(crate::native_target_cache::CacheLookup::Miss(_)) => {
                println!("Native release phase: native-binary-cache (miss)");
            }
            Ok(crate::native_target_cache::CacheLookup::Unavailable) => {}
            Err(err) => {
                eprintln!("Native release warning: native-binary-cache restore failed: {err}");
            }
        }
        Some(lookup)
    } else {
        None
    };
    let reused_cached_binary = matches!(
        binary_cache_lookup,
        Some(Ok(crate::native_target_cache::CacheLookup::Hit(_)))
    );
    let cache_lookup = if reused_cached_binary {
        Ok(crate::native_target_cache::CacheLookup::Unavailable)
    } else {
        let lookup = crate::native_target_cache::restore(
            src,
            &manifest,
            root,
            &target_dir,
            &build,
            cache_env,
        );
        log_native_cache_lookup(&lookup);
        println!("Native release phase: native-tool-build");
        process::run(
            Path::new("cargo"),
            &[
                "+1.95.0".into(),
                "build".into(),
                "--locked".into(),
                "--release".into(),
                "--manifest-path".into(),
                manifest.to_string_lossy().into_owned(),
            ],
            root,
            &build,
            Duration::from_secs(1800),
            Some(bootstrap),
        )?;
        lookup
    };
    frozen.verify()?;
    source::verify_tools(src, &checkout)?;
    source::verify(src, source_sha, &checkout, false, 0)?;
    if !fs::symlink_metadata(&binary).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()) {
        return Err("Native release executable missing");
    }
    if let Ok(crate::native_target_cache::CacheLookup::Miss(ref key)) = cache_lookup {
        log_native_cache_save(crate::native_target_cache::save(
            src,
            &manifest,
            root,
            &target_dir,
            &build,
            cache_env,
            key,
        ));
    }
    if let Some(Ok(crate::native_target_cache::CacheLookup::Miss(ref bin_key))) =
        binary_cache_lookup
    {
        match crate::native_binary_cache::save(root, &target_dir, &binary, cache_env, bin_key) {
            Ok(true) => println!("Native release phase: native-binary-cache (saved)"),
            Ok(false) => {}
            Err(err) => {
                eprintln!("Native release warning: native-binary-cache save failed: {err}");
            }
        }
    }
    Ok((binary, build))
}

fn log_native_cache_lookup(lookup: &Result<crate::native_target_cache::CacheLookup>) {
    match lookup {
        Ok(crate::native_target_cache::CacheLookup::Hit(_)) => {
            println!("Native release phase: native-target-cache (hit)");
        }
        Ok(crate::native_target_cache::CacheLookup::Miss(_)) => {
            println!("Native release phase: native-target-cache (miss)");
        }
        Ok(crate::native_target_cache::CacheLookup::Unavailable) => {}
        Err(err) => {
            eprintln!("Native release warning: native-target-cache restore failed: {err}");
        }
    }
}

fn log_native_cache_save(saved: Result<bool>) {
    match saved {
        Ok(true) => println!("Native release phase: native-target-cache (saved)"),
        Ok(false) => {}
        Err(err) => {
            eprintln!("Native release warning: native-target-cache save failed: {err}");
        }
    }
}

/// The caller must establish fresh CI authority and acquire the exact source
/// before entering this common byte-checked native compilation boundary.
pub fn build_and_dispatch_ci(
    src: &Path,
    root: &Path,
    env: &Environment,
    request: &crate::ci_request::SourceCiRequest,
    bootstrap: &mut fs::File,
) -> Result<()> {
    crate::ci_request::SourceCiRequest::parse(
        &serde_json::to_value(request).map_err(|_| "Invalid CI request encoding")?,
    )?;
    if request.identity.builder_sha != required(env, "GITHUB_SHA")? {
        return Err("CI builder differs from executing revision");
    }
    build_native_stage(src, root, env, NativeStage::Ci(request), bootstrap)
}

/// Execute a CI stage using a `leap-release` binary already compiled from the
/// exact verified `src` in the same scratch root.
pub(crate) fn dispatch_pre_built_ci(
    src: &Path,
    root: &Path,
    binary: &Path,
    build: &Environment,
    env: &Environment,
    request: &crate::ci_request::SourceCiRequest,
    bootstrap: &mut fs::File,
) -> Result<()> {
    crate::ci_request::SourceCiRequest::parse(
        &serde_json::to_value(request).map_err(|_| "Invalid CI request encoding")?,
    )?;
    if request.identity.builder_sha != required(env, "GITHUB_SHA")? {
        return Err("CI builder differs from executing revision");
    }
    for name in ["identity", "known_hosts", "website-identity"] {
        if root.join(name).exists() {
            return Err("Checkout credential cleanup failed");
        }
    }
    let checkout = clean_environment(env);
    source::verify(src, &request.identity.source_sha, &checkout, false, 0)?;
    source::verify_tools(src, &checkout)?;
    let frozen = crate::guards::Frozen::tree(&src.join("tools"), false)?;
    frozen.verify()?;
    if !fs::symlink_metadata(binary).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()) {
        return Err("Native release executable missing");
    }
    let work = root.join("release-work");
    directory(&work)?;
    let mut task = crate::ci_request::ci_child_environment(env, request)?;
    for key in [
        "HOME",
        "CARGO_HOME",
        "CARGO_TARGET_DIR",
        "RUSTUP_HOME",
        "CARGO_BUILD_JOBS",
    ] {
        task.insert(key.into(), build[key].clone());
    }
    let request_path = work.join("ci-request.json");
    let raw = serde_json::to_vec(request).map_err(|_| "Invalid CI request encoding")?;
    private_file(&request_path, &raw)?;
    task.insert(
        "CARGO_BUILD_JOBS".into(),
        crate::ci_request::ci_cargo_build_jobs(),
    );
    apply_stage_boundary_env(&NativeStage::Ci(request), env, src, root, &mut task)?;
    println!("Native release phase: private-task");
    let arguments = vec![
        "ci".into(),
        "--root".into(),
        src.to_string_lossy().into_owned(),
        "--work-dir".into(),
        work.to_string_lossy().into_owned(),
        "--request".into(),
        request_path.to_string_lossy().into_owned(),
    ];
    let outcome = process::run(
        binary,
        &arguments,
        root,
        &task,
        Duration::from_secs(18000),
        Some(bootstrap),
    );
    let task_log = root.join("task.log");
    let task_empty = fs::symlink_metadata(&task_log)
        .map(|meta| meta.len() == 0)
        .unwrap_or(true);
    if task_empty {
        for fallback in ["native-ios.log", "build.log"] {
            let log_path = work.join(fallback);
            if let Ok(meta) = fs::symlink_metadata(&log_path)
                && meta.is_file()
                && !meta.file_type().is_symlink()
                && meta.len() <= 8 * 1024 * 1024
            {
                let _ = fs::copy(&log_path, &task_log);
                break;
            }
        }
    }
    outcome.map_err(|error| match error {
        "Build command failed; inspect private diagnostics" => {
            "Private release task failed; native CLI compilation and tests passed; inspect private diagnostics"
        }
        _ => error,
    })?;
    frozen.verify()?;
    source::verify_tools(src, &checkout)?;
    source::verify(src, &request.identity.source_sha, &checkout, false, 0)?;
    Ok(())
}

enum NativeStage<'a> {
    Release(&'a Request, &'a str),
    Ci(&'a crate::ci_request::SourceCiRequest),
    WindowsSdk(&'a Request, &'a str),
    RetainedArtifacts(&'a Request, &'a crate::retained_artifacts::Artifact),
}

fn build_native_stage(
    src: &Path,
    root: &Path,
    env: &Environment,
    stage: NativeStage<'_>,
    bootstrap: &mut fs::File,
) -> Result<()> {
    let source_sha = match &stage {
        NativeStage::Release(request, _) => request.source_sha.as_str(),
        NativeStage::Ci(request) => request.identity.source_sha.as_str(),
        NativeStage::WindowsSdk(request, _) => request.source_sha.as_str(),
        NativeStage::RetainedArtifacts(request, _) => request.source_sha.as_str(),
    };
    for name in ["identity", "known_hosts", "website-identity"] {
        if root.join(name).exists() {
            return Err("Checkout credential cleanup failed");
        }
    }
    let checkout = clean_environment(env);
    source::verify(src, source_sha, &checkout, false, 0)?;
    source::verify_tools(src, &checkout)?;
    let frozen = crate::guards::Frozen::tree(&src.join("tools"), false)?;
    frozen.verify()?;
    let mut build = clean_environment(env);
    let rustup = env
        .get("RUSTUP_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env.get("HOME").map(String::as_str).unwrap_or("")).join(".rustup")
        });
    if !rustup.is_absolute() {
        return Err("Rust toolchain location unavailable");
    }
    let build_home = root.join("build-home");
    directory(&build_home)?;
    build.insert("HOME".into(), build_home.to_string_lossy().into_owned());
    let cargo_home = crate::native_target_cache::resolve_native_cargo_home(root, env)?;
    build.insert(
        "CARGO_HOME".into(),
        cargo_home.to_string_lossy().into_owned(),
    );
    let target_dir = crate::native_target_cache::resolve_native_target_dir(root, env)?;
    build.insert(
        "CARGO_TARGET_DIR".into(),
        target_dir.to_string_lossy().into_owned(),
    );
    build.insert("RUSTUP_HOME".into(), rustup.to_string_lossy().into_owned());
    let cargo_jobs = env
        .get("CARGO_BUILD_JOBS")
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| (1..=64).contains(&n))
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get().clamp(1, 64))
                .unwrap_or(2)
        })
        .to_string();
    build.insert("CARGO_BUILD_JOBS".into(), cargo_jobs);
    let manifest = src.join("tools/release-cli/Cargo.toml");
    if !manifest.is_file() || !src.join("tools/release-cli/Cargo.lock").is_file() {
        return Err("Pinned source does not contain native release tooling");
    }
    let skip_tool_tests = should_skip_native_tool_tests(&stage, env)?;
    // Compile the ephemeral `leap-release` orchestration tool quickly (without
    // forwarding CARGO_PROFILE_RELEASE_* into product builds).
    build.insert("CARGO_PROFILE_RELEASE_OPT_LEVEL".into(), "0".into());
    build.insert("CARGO_PROFILE_RELEASE_CODEGEN_UNITS".into(), "256".into());
    build.insert("CARGO_PROFILE_RELEASE_STRIP".into(), "none".into());
    let binary_name = if cfg!(windows) {
        "leap-release.exe"
    } else {
        "leap-release"
    };
    let binary = target_dir.join("release").join(binary_name);
    ensure_pinned_rust_toolchain(root, &build, bootstrap)?;
    if !skip_tool_tests {
        println!("Native release phase: native-tool-tests");
        process::run(
            Path::new("cargo"),
            &[
                "+1.95.0".into(),
                "test".into(),
                "--locked".into(),
                "--manifest-path".into(),
                manifest.to_string_lossy().into_owned(),
            ],
            root,
            &build,
            Duration::from_secs(1800),
            Some(bootstrap),
        )?;
    }
    let cache_lookup =
        crate::native_target_cache::restore(src, &manifest, root, &target_dir, &build, env);
    log_native_cache_lookup(&cache_lookup);
    println!("Native release phase: native-tool-build");
    process::run(
        Path::new("cargo"),
        &[
            "+1.95.0".into(),
            "build".into(),
            "--locked".into(),
            "--release".into(),
            "--manifest-path".into(),
            manifest.to_string_lossy().into_owned(),
        ],
        root,
        &build,
        Duration::from_secs(1800),
        Some(bootstrap),
    )?;
    frozen.verify()?;
    source::verify_tools(src, &checkout)?;
    source::verify(src, source_sha, &checkout, false, 0)?;
    let work = root.join("release-work");
    directory(&work)?;
    if !fs::symlink_metadata(&binary).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()) {
        return Err("Native release executable missing");
    }
    if let Ok(crate::native_target_cache::CacheLookup::Miss(ref key)) = cache_lookup {
        log_native_cache_save(crate::native_target_cache::save(
            src,
            &manifest,
            root,
            &target_dir,
            &build,
            env,
            key,
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = fs::symlink_metadata(&binary)
            && meta.nlink() > 1
        {
            let temp = binary.with_extension("single-link.tmp");
            fs::copy(&binary, &temp).map_err(|_| "Failed to copy native binary")?;
            fs::rename(&temp, &binary).map_err(|_| "Failed to replace native binary")?;
        }
    }
    let mut task = match &stage {
        NativeStage::Release(_, command)
            if [
                "verify-build",
                "prepare-publication",
                "prepare-private-final-archive",
                "verify-private-final-archive",
                "sign-public-candidates",
            ]
            .contains(command) =>
        {
            crate::publication_candidates::verification_environment(env)
        }
        NativeStage::Release(_, _) => task_environment(env),
        NativeStage::Ci(request) => crate::ci_request::ci_child_environment(env, request)?,
        NativeStage::WindowsSdk(_, _) | NativeStage::RetainedArtifacts(_, _) => {
            crate::retained_artifacts::storage_environment(env, src, source_sha)?
        }
    };
    for key in [
        "HOME",
        "CARGO_HOME",
        "CARGO_TARGET_DIR",
        "RUSTUP_HOME",
        "CARGO_BUILD_JOBS",
    ] {
        task.insert(key.into(), build[key].clone());
    }
    let (arguments, timeout) = match &stage {
        NativeStage::Release(request, command) => {
            task.remove("LEAP_DESKTOP_CHECK");
            if let Some(check) = desktop_check(env, command, request)? {
                task.insert("LEAP_DESKTOP_CHECK".into(), check.to_owned());
            }
            task.insert("RELEASE_REQUEST".into(), request.normalized()?);
            task.remove("WINDOWS_PREVIEW_OUTPUT_DIR");
            task.remove("LEAP_VERIFIED_PRE_RELEASE_CI");
            if request.verified_pre_release_ci && !request.build_only {
                task.insert("LEAP_VERIFIED_PRE_RELEASE_CI".into(), "1".into());
            }
            crate::private_final_archive::forward(
                env,
                request,
                required(env, "RELEASE_TARGET")?,
                command,
                &mut task,
            )?;
            if crate::private_final_archive::command(command) {
                task.remove("SIGNING_CONFIG");
                task.remove("IOS_WIDGET_PROVISIONING_PROFILE_BASE64");
                task.remove("APPLE_CONFIG");
            }
            if request.preview_windows_self_sign && required(env, "RELEASE_TARGET")? == "windows" {
                required(env, "DIAGNOSTICS_PUBLIC_KEY")?;
                task.insert(
                    "WINDOWS_PREVIEW_OUTPUT_DIR".into(),
                    crate::retained_artifacts::preview_directory(env)?
                        .to_string_lossy()
                        .into_owned(),
                );
            }
            task.insert(
                "RELEASE_INTEGRATION_SOURCE_REPOSITORY".into(),
                required(env, "SOURCE_REPOSITORY")?.into(),
            );
            task.insert(
                "RELEASE_INTEGRATION_SOURCE_REF".into(),
                format!("refs/heads/{}", required(env, "SOURCE_BRANCH")?),
            );
            let args = if crate::private_final_archive::command(command) {
                task.insert(
                    "LEAP_RELEASE_SOURCE_ROOT".into(),
                    src.to_string_lossy().into_owned(),
                );
                crate::private_final_archive::arguments(command, env, &work)?
            } else if *command == "sign-public-candidates" {
                crate::publication_candidates::request(env)?;
                task.insert(
                    "LEAP_RELEASE_SOURCE_ROOT".into(),
                    src.to_string_lossy().into_owned(),
                );
                vec![
                    "helper".into(),
                    "artifacts".into(),
                    "sign-public-candidates".into(),
                    "--input".into(),
                    required(env, "INPUT_PUBLIC_CANDIDATES_DIR")?.into(),
                    "--work".into(),
                    work.to_string_lossy().into_owned(),
                ]
            } else if *command == "prepare-publication" {
                crate::publication_candidates::request(env)?;
                task.remove("SIGNING_CONFIG");
                task.remove("IOS_WIDGET_PROVISIONING_PROFILE_BASE64");
                task.remove("APPLE_CONFIG");
                let publication = crate::publication_candidates::directory(env)?;
                if fs::symlink_metadata(&publication).is_ok() {
                    let _ = fs::remove_dir_all(&publication);
                }
                directory(&publication)?;
                task.insert(
                    "LEAP_RELEASE_SOURCE_ROOT".into(),
                    src.to_string_lossy().into_owned(),
                );
                vec![
                    "helper".into(),
                    "artifacts".into(),
                    "prepare-publication-candidates".into(),
                    "--input".into(),
                    required(env, "INPUT_PUBLIC_CANDIDATES_DIR")?.into(),
                    "--output".into(),
                    publication.join("files").to_string_lossy().into_owned(),
                    "--plan".into(),
                    publication.join("plan.json").to_string_lossy().into_owned(),
                    "--work".into(),
                    work.to_string_lossy().into_owned(),
                ]
            } else {
                vec![
                    if *command == "agent-run" {
                        "agent-run".into()
                    } else if *command == "verify-build" {
                        "verify-build".into()
                    } else {
                        "run".into()
                    },
                    "--root".into(),
                    src.to_string_lossy().into_owned(),
                    "--work-dir".into(),
                    work.to_string_lossy().into_owned(),
                ]
            };
            let timeout = match required(env, "RELEASE_TARGET")? {
                "integration" => 21600,
                "macos" | "windows" | "ios" => 18000,
                "installation" => 10800,
                _ => 10000,
            };
            (args, timeout)
        }
        NativeStage::Ci(request) => {
            let request_path = work.join("ci-request.json");
            let raw = serde_json::to_vec(request).map_err(|_| "Invalid CI request encoding")?;
            private_file(&request_path, &raw)?;
            task.insert(
                "CARGO_BUILD_JOBS".into(),
                crate::ci_request::ci_cargo_build_jobs(),
            );
            (
                vec![
                    "ci".into(),
                    "--root".into(),
                    src.to_string_lossy().into_owned(),
                    "--work-dir".into(),
                    work.to_string_lossy().into_owned(),
                    "--request".into(),
                    request_path.to_string_lossy().into_owned(),
                ],
                18000,
            )
        }
        NativeStage::WindowsSdk(_, operation) => {
            let runner = PathBuf::from(required(env, "RUNNER_TEMP")?)
                .canonicalize()
                .map_err(|_| "SDK runner directory invalid")?;
            let prefix = runner.join("windows-native-sdk");
            task.insert(
                "LEAP_RELEASE_SOURCE_ROOT".into(),
                src.to_string_lossy().into_owned(),
            );
            (
                vec![
                    "helper".into(),
                    "artifacts".into(),
                    format!("windows-sdk-{operation}"),
                    "--prefix".into(),
                    prefix.to_string_lossy().into_owned(),
                    "--manifest-sha256".into(),
                    required(env, "LEAPTERM_WINDOWS_SDK_MANIFEST_SHA256")?.into(),
                ],
                10000,
            )
        }
        NativeStage::RetainedArtifacts(request, artifact) => {
            task.insert("RELEASE_ARTIFACT_KIND".into(), artifact.kind.clone());
            task.insert("RELEASE_ARTIFACT_SCOPE".into(), artifact.scope.clone());
            if artifact.kind == "agent-packages" {
                (
                    vec![
                        "helper".into(),
                        "artifacts".into(),
                        "retain-agent-packages".into(),
                        "--directory".into(),
                        artifact.path.to_string_lossy().into_owned(),
                        "--platform".into(),
                        required(env, "LEAP_AGENT_PLATFORM")?.into(),
                        "--version".into(),
                        request.version.clone(),
                        "--scope".into(),
                        artifact.scope.clone(),
                    ],
                    900,
                )
            } else {
                (
                    vec![
                        "helper".into(),
                        "artifacts".into(),
                        "retain-build-artifacts".into(),
                        "--input".into(),
                        artifact.path.to_string_lossy().into_owned(),
                        "--kind".into(),
                        artifact.kind.clone(),
                        "--scope".into(),
                        artifact.scope.clone(),
                    ],
                    600,
                )
            }
        }
    };
    apply_stage_boundary_env(&stage, env, src, root, &mut task)?;
    println!("Native release phase: private-task");
    if matches!(&stage, NativeStage::Release(_, _))
        && cfg!(windows)
        && (required(env, "RELEASE_TARGET")? == "windows"
            || (required(env, "RELEASE_TARGET")? == "integration"
                && env.get("LEAP_INTEGRATION_PLATFORM").map(String::as_str) == Some("windows")))
    {
        let runner = PathBuf::from(required(env, "RUNNER_TEMP")?)
            .canonicalize()
            .map_err(|_| "SDK runner directory invalid")?;
        let prefix = runner.join("windows-native-sdk");
        let sdk_task = crate::retained_artifacts::storage_environment(env, src, source_sha)?;
        process::run(
            &binary,
            &[
                "helper".into(),
                "artifacts".into(),
                "windows-sdk-get".into(),
                "--prefix".into(),
                prefix.to_string_lossy().into_owned(),
                "--manifest-sha256".into(),
                required(env, "LEAPTERM_WINDOWS_SDK_MANIFEST_SHA256")?.into(),
            ],
            root,
            &sdk_task,
            Duration::from_secs(1000),
            Some(bootstrap),
        )?;
        task.insert(
            "LEAPTERM_FREERDP_PREFIX".into(),
            crate::retained_artifacts::ordinary(&prefix)?
                .to_string_lossy()
                .into_owned(),
        );
    }
    let outcome = process::run(
        &binary,
        &arguments,
        root,
        &task,
        Duration::from_secs(timeout),
        Some(bootstrap),
    );
    let task_log = root.join("task.log");
    let task_empty = fs::symlink_metadata(&task_log)
        .map(|meta| meta.len() == 0)
        .unwrap_or(true);
    if task_empty {
        for fallback in ["native-ios.log", "build.log"] {
            let log_path = work.join(fallback);
            if let Ok(meta) = fs::symlink_metadata(&log_path)
                && meta.is_file()
                && !meta.file_type().is_symlink()
                && meta.len() <= 8 * 1024 * 1024
            {
                let _ = fs::copy(&log_path, &task_log);
                break;
            }
        }
    }
    outcome.map_err(|error| match error {
        "Build command failed; inspect private diagnostics" => {
            "Private release task failed; native CLI compilation and tests passed; inspect private diagnostics"
        }
        _ => error,
    })?;
    frozen.verify()?;
    source::verify_tools(src, &checkout)?;
    source::verify(src, source_sha, &checkout, false, 0)?;
    if matches!(&stage, NativeStage::Ci(_)) {
        // The authenticated source-CI parent owns its exact receipt handoff.
        // This compiler boundary has no release output mirror or upload role.
        return Ok(());
    }
    if let NativeStage::Release(_, operation) = &stage
        && crate::private_final_archive::command(operation)
    {
        let proof = crate::private_final_archive::capture(env, &work, operation)?;
        write_outputs(env, &[("private_archive_proof_sha256", &proof)])?;
    }
    if let NativeStage::Release(_, "prepare-publication") = &stage {
        let (verifier, plan) = crate::publication_candidates::retain_verifier(env, &binary)?;
        write_outputs(
            env,
            &[
                ("native_verifier_sha256", &verifier),
                ("publication_plan_sha256", &plan),
            ],
        )?;
    }
    if let NativeStage::Release(request, _) = &stage
        && request.preview_windows_self_sign
        && required(env, "RELEASE_TARGET")? == "windows"
    {
        crate::retained_artifacts::seal_evaluation(env, request, root, bootstrap)?;
    }
    let workspace =
        std::env::current_dir().map_err(|_| "Workspace output directory unavailable")?;
    export_workspace_outputs(&work, &workspace)
}

fn apply_stage_boundary_env(
    stage: &NativeStage<'_>,
    env: &Environment,
    src: &Path,
    root: &Path,
    task: &mut Environment,
) -> Result<()> {
    task.insert(
        "PUBLIC_BUILDER_SHA".into(),
        required(env, "GITHUB_SHA")?.into(),
    );
    task.insert(
        "PRIVATE_DIAGNOSTIC_LOG".into(),
        root.join("task.log").to_string_lossy().into_owned(),
    );
    if !matches!(stage, NativeStage::Ci(_)) {
        task.insert("SOURCE".into(), src.to_string_lossy().into_owned());
        for (key, name) in [
            ("PRIVATE_BOOTSTRAP_LOG", "bootstrap.log"),
            ("RELEASE_STATUS_FILE", "status.json"),
        ] {
            task.insert(key.into(), root.join(name).to_string_lossy().into_owned());
        }
    }
    Ok(())
}

#[cfg(test)]
mod stage_boundary_env_tests {
    use super::*;
    use crate::ci_request::{BUILDER_REPOSITORY, PipelineIdentity, SourceCiRequest};

    fn sample_ci_request(builder_sha: &str) -> SourceCiRequest {
        SourceCiRequest {
            identity: PipelineIdentity {
                source_repository: "example-org/private-source".into(),
                source_sha: "a".repeat(40),
                builder_repository: BUILDER_REPOSITORY.into(),
                builder_sha: builder_sha.into(),
                run_id: "45001234567".into(),
                attempt: "1".into(),
            },
            source_ref: "refs/heads/main".into(),
            stage: "source".into(),
            shard_index: 0,
            shard_count: 1,
        }
    }

    #[test]
    fn ci_stage_boundary_env_omits_private_release_layout_keys() {
        let builder_sha = "b".repeat(40);
        let ci_req = sample_ci_request(&builder_sha);
        let stage = NativeStage::Ci(&ci_req);
        let env = Environment::from([("GITHUB_SHA".into(), builder_sha.clone())]);
        let src = Path::new("/tmp/private-ci/source");
        let root = Path::new("/tmp/private-ci");
        let mut task = Environment::new();
        apply_stage_boundary_env(&stage, &env, src, root, &mut task).unwrap();
        assert_eq!(task.get("PUBLIC_BUILDER_SHA"), Some(&builder_sha));
        assert_eq!(
            task.get("PRIVATE_DIAGNOSTIC_LOG").map(PathBuf::from),
            Some(root.join("task.log"))
        );
        for omitted in ["SOURCE", "PRIVATE_BOOTSTRAP_LOG", "RELEASE_STATUS_FILE"] {
            assert!(
                !task.contains_key(omitted),
                "{omitted} must stay absent for NativeStage::Ci"
            );
        }
    }

    #[test]
    fn release_stage_boundary_env_keeps_release_layout_keys() {
        let builder_sha = "b".repeat(40);
        let req: Request = serde_json::from_str(r#"{"build_number":"42"}"#).unwrap();
        let stage = NativeStage::Release(&req, "run");
        let env = Environment::from([("GITHUB_SHA".into(), builder_sha.clone())]);
        let src = Path::new("/tmp/private-release/source");
        let root = Path::new("/tmp/private-release");
        let mut task = Environment::new();
        apply_stage_boundary_env(&stage, &env, src, root, &mut task).unwrap();
        assert_eq!(task.get("PUBLIC_BUILDER_SHA"), Some(&builder_sha));
        assert_eq!(
            task.get("SOURCE").map(PathBuf::from),
            Some(src.to_path_buf())
        );
        assert_eq!(
            task.get("PRIVATE_BOOTSTRAP_LOG").map(PathBuf::from),
            Some(root.join("bootstrap.log"))
        );
        assert_eq!(
            task.get("PRIVATE_DIAGNOSTIC_LOG").map(PathBuf::from),
            Some(root.join("task.log"))
        );
        assert_eq!(
            task.get("RELEASE_STATUS_FILE").map(PathBuf::from),
            Some(root.join("status.json"))
        );
    }
}

fn export_workspace_outputs(work: &Path, workspace: &Path) -> Result<()> {
    let outputs_dir = work.join("outputs");
    match fs::symlink_metadata(&outputs_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("Native workspace outputs unavailable"),
        Ok(_) => crate::guards::directory(&outputs_dir)?,
    }
    let dest = workspace.join("release-work/outputs");
    fs::create_dir_all(&dest).map_err(|_| "Native workspace output directory unavailable")?;
    crate::guards::directory(&dest)?;
    // Public candidate custody belongs to the native catalog exporter. This
    // workspace mirror includes private updater handoffs and is never its input.
    for entry in fs::read_dir(&outputs_dir).map_err(|_| "Native workspace outputs unreadable")? {
        let entry = entry.map_err(|_| "Native workspace output entry unreadable")?;
        if entry
            .file_type()
            .map_err(|_| "Native workspace output entry unavailable")?
            .is_file()
        {
            fs::copy(entry.path(), dest.join(entry.file_name()))
                .map_err(|_| "Native workspace output copy failed")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod workspace_output_tests {
    use super::*;
    use std::collections::BTreeMap;

    struct Fixture {
        _temporary: tempfile::TempDir,
        work: PathBuf,
        workspace: PathBuf,
        runner: PathBuf,
        target: String,
    }
    impl Fixture {
        fn new(target: &str, mode: &str) -> Self {
            let temporary =
                tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
            let work = temporary.path().join("private-task");
            let workspace = temporary.path().join("workspace");
            let runner = temporary.path().join("runner");
            for path in [work.join("outputs"), workspace.clone(), runner.clone()] {
                fs::create_dir_all(path).unwrap();
            }
            let suffixes: &[&str] = match target {
                "linux" => &[
                    "linux-x64.tar.gz",
                    "services-linux-x64.tar.gz",
                    "agent-linux-amd64.deb",
                    "agent-linux-x86_64.rpm",
                ],
                "windows" => &["windows-x64.zip", "services-windows-x64.zip"],
                "macos" => &["macos-arm64.zip", "services-macos-arm64.tar.gz"],
                _ => panic!("unknown fixture target"),
            };
            let handoff = runner.join("reviewed-public-candidates").join(target);
            if mode == "option1" {
                fs::create_dir_all(&handoff).unwrap();
            }
            for suffix in suffixes {
                let name = format!("leapterm-1.2.3-{suffix}");
                let bytes = format!("public package fixture {name}").into_bytes();
                fs::write(work.join("outputs").join(&name), &bytes).unwrap();
                if mode == "option1" {
                    fs::write(handoff.join(&name), &bytes).unwrap();
                    fs::write(
                        handoff.join(format!("{name}.sha256")),
                        b"native sidecar fixture",
                    )
                    .unwrap();
                }
            }
            if mode != "build-only" {
                let architecture = if target == "macos" { "arm64" } else { "x64" };
                fs::write(
                    work.join("outputs").join(format!(
                        "leapterm-1.2.3-updates-{target}-{architecture}.zip"
                    )),
                    b"private updater fixture",
                )
                .unwrap();
            }
            if mode == "option1" {
                // Opaque native handoff bytes: these file-boundary fixtures do
                // not establish producer or package-signing authority.
                fs::write(
                    handoff.join("candidate-manifest.json"),
                    b"native manifest fixture",
                )
                .unwrap();
            }
            Self {
                _temporary: temporary,
                work,
                workspace,
                runner,
                target: target.into(),
            }
        }
        fn handoff(&self) -> PathBuf {
            self.runner
                .join("reviewed-public-candidates")
                .join(&self.target)
        }
        fn export(&self) -> Result<()> {
            export_workspace_outputs(&self.work, &self.workspace)
        }
        fn assert_workspace_mirror(&self) {
            assert_eq!(
                inventory(&self.workspace.join("release-work/outputs")),
                inventory(&self.work.join("outputs"))
            );
            assert!(!self.work.join("release-work/outputs").exists());
        }
    }
    fn inventory(path: &Path) -> BTreeMap<String, Vec<u8>> {
        fs::read_dir(path)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    entry.file_name().into_string().unwrap(),
                    fs::read(entry.path()).unwrap(),
                )
            })
            .collect()
    }
    fn desktop_handoff(target: &str) {
        let fixture = Fixture::new(target, "option1");
        let before = inventory(&fixture.handoff());
        assert!(before.contains_key("candidate-manifest.json"));
        assert!(before.keys().any(|name| name.ends_with(".sha256")));
        assert!(!before.keys().any(|name| name.contains("-updates-")));
        fixture.export().unwrap();
        fixture.assert_workspace_mirror();
        assert_eq!(inventory(&fixture.handoff()), before);
    }
    #[test]
    fn full_option1_linux_workspace_export_keeps_exact_public_handoff() {
        desktop_handoff("linux");
    }
    #[test]
    fn full_option1_windows_workspace_export_keeps_exact_public_handoff() {
        desktop_handoff("windows");
    }
    #[test]
    fn full_option1_macos_workspace_export_keeps_exact_public_handoff() {
        desktop_handoff("macos");
    }
    #[test]
    fn build_only_and_legacy_workspace_exports_do_not_create_public_handoffs() {
        for mode in ["build-only", "legacy-acceptance"] {
            for target in ["linux", "windows", "macos"] {
                let fixture = Fixture::new(target, mode);
                assert!(!fixture.handoff().exists());
                fixture.export().unwrap();
                fixture.assert_workspace_mirror();
                assert!(!fixture.handoff().exists());
            }
        }
    }
    #[test]
    fn workspace_export_reports_a_blocked_destination() {
        let fixture = Fixture::new("linux", "build-only");
        fs::create_dir(fixture.workspace.join("release-work")).unwrap();
        fs::write(
            fixture.workspace.join("release-work/outputs"),
            b"occupied destination",
        )
        .unwrap();
        assert!(fixture.export().is_err());
    }
    #[test]
    fn stages_without_native_outputs_do_not_create_a_workspace_mirror() {
        let fixture = Fixture::new("linux", "build-only");
        fs::remove_dir_all(fixture.work.join("outputs")).unwrap();
        fixture.export().unwrap();
        assert!(!fixture.workspace.join("release-work").exists());
        assert!(!fixture.handoff().exists());
    }
}
