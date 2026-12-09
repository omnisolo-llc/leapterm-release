//! Cross-build only after the existing private source authority is verified.
use crate::{Environment, Result, clean_environment, guards, input, process, source};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, io::Read, path::Path, time::Duration};

const EXPECTED_PUBLIC_CI_DISPATCH_SHA256: &str =
    "262fb0e8dcbf7b2c54725cf5ad2bc01accd81cc2bd11082bc64fcac78b09eb11";
const EXPECTED_WINDOWS_SDK_RECIPE_SHA256: &str =
    "5e4e0df96365cdce0212bbf0df6319fb668fa398b5f9fbe01a2cf60c3587a797";

/// SHA-256 digests of the tracked private-source Windows SDK recipe, helper,
/// notice, and patch relative paths. Matching by path digest avoids embedding
/// private repository paths in the public builder while invalidating the cache
/// whenever any SDK recipe, helper, or patch changes.
const WINDOWS_SDK_INPUT_PATH_SHA256S: [&str; 17] = [
    "09c39161af638117476c08ae471ce5f3bc2d38560befb64038279517638ad577",
    "1e0c982a374b4583bdd7ad44ab3b710e2c4c89e5981148094d1ea91aac5086e9",
    "44a01b14a25e18b39641d5aced0a12d27b78bba51e45bc1d2209c4a0b7fb6dd1",
    "45c04d07b7a71e96b0a60b6afe226b133df87dc6a20c86b772601a2905f4f261",
    "4691693be63ca5160aa33b7d154c1a0b94597a940eafebbc4350dad105ef1308",
    "59705fe3a51c7c62b71213437bfd56658e78e608c3ecc1dcda4a4f0398b8b8b7",
    "5e4e0df96365cdce0212bbf0df6319fb668fa398b5f9fbe01a2cf60c3587a797",
    "863f1ec50179b08ff10b9c1b3f919775835a8e6479d4d0a141fa38f726983dad",
    "8b04f41efc21ad2605519ca4a2b893026f5cae60a22d4e51f7b090b5e0700bf7",
    "9c757476ff3a7dcd048009d04dce1f1761fa5be4468b9614652058c1942f3255",
    "a0879f38ae009896c18128b710261b691228fb0a8b66faaa5c14cae9fa1bcea8",
    "a19c6f12dacc90ef1a7ef29d06c8ea49ca281150ba501407925fb91c39594fe6",
    "a3e1eee25413512f10204c29254c81d92f75f9f5bb0494d25091fd26f5ece6d9",
    "dfd77286010c4ebd1fa31511da3272d959e572083263d17d0a6b9b6fc8ff08b3",
    "ea1bb75261d196d395d7d2a567e8bf4b794763c590b731b32b8a5dfee0cce4b7",
    "ea46526b11b6987fd6a7b8ae4af1bdef76b3b4758734510bedb24d26e7ca6618",
    "fbfc37d05b6a72fb2150363b4079b3cea48e54a6c79792d8a92a007fd224d6d6",
];

fn tool_version_line(program: &str, cwd: &Path, env: &Environment) -> String {
    let Ok(out) = process::run(
        Path::new(program),
        &["--version".into()],
        cwd,
        env,
        Duration::from_secs(15),
        None,
    ) else {
        return "unavailable".into();
    };
    String::from_utf8_lossy(&out)
        .lines()
        .next()
        .unwrap_or("unavailable")
        .trim()
        .to_owned()
}

/// Deterministic content-addressed 64-hex cache key covering the Windows SDK
/// recipe/patch inputs and host cross-compilation toolchain versions.
pub fn cache_key(src: &Path, env: &Environment) -> Result<String> {
    let safe = clean_environment(env);
    let entries = source::tree(src, &safe)?;
    let mut matched = BTreeMap::<String, String>::new();
    for entry in &entries {
        if entry.kind != "blob" {
            continue;
        }
        let path_digest = format!("{:x}", Sha256::digest(entry.path.as_bytes()));
        if WINDOWS_SDK_INPUT_PATH_SHA256S.contains(&path_digest.as_str()) {
            let mut file = guards::open_regular(&src.join(&entry.path), 16 * 1024 * 1024)?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)
                .map_err(|_| "Windows SDK cache input unreadable")?;
            let content_digest = format!("{:x}", Sha256::digest(&bytes));
            matched.insert(path_digest, content_digest);
        }
    }
    if matched.is_empty() {
        let (_, args) = resolve_sdk_runner(src, env, &safe)?;
        let script = Path::new(
            args.first()
                .ok_or("Windows SDK runner script missing for cache key")?,
        );
        let mut file = guards::open_regular(script, 16 * 1024 * 1024)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|_| "Windows SDK runner script unreadable")?;
        matched.insert("runner".into(), format!("{:x}", Sha256::digest(&bytes)));
    }
    let mut hasher = Sha256::new();
    hasher.update(b"windows-sdk-cache-v1\n");
    hasher.update(
        format!(
            "os={}\narch={}\n",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
        .as_bytes(),
    );
    if let Ok(os_release) = fs::read_to_string("/etc/os-release") {
        for line in os_release.lines() {
            if line.starts_with("ID=") || line.starts_with("VERSION_ID=") {
                hasher.update(line.as_bytes());
                hasher.update(b"\n");
            }
        }
    }
    for tool in ["x86_64-w64-mingw32-gcc", "cmake", "ninja"] {
        let ver = tool_version_line(tool, src, &safe);
        hasher.update(format!("tool:{tool}={ver}\n").as_bytes());
    }
    for (path_digest, content_digest) in &matched {
        hasher.update(format!("input:{path_digest}={content_digest}\n").as_bytes());
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn resolve_sdk_runner(
    src: &Path,
    env: &Environment,
    safe: &Environment,
) -> Result<(&'static str, Vec<String>)> {
    if let Some(dispatch) = env
        .get("PUBLIC_CI_DISPATCH")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        if !guards::safe_path(dispatch) {
            return Err("Invalid Windows SDK dispatcher path");
        }
        let script = src.join(dispatch);
        let _ = guards::open_regular(&script, 8 * 1024 * 1024)?;
        return Ok((
            "bash",
            vec![
                script.to_string_lossy().into_owned(),
                "prepare-windows-sdk".into(),
            ],
        ));
    }
    if let Some(recipe) = env
        .get("LEAP_WINDOWS_SDK_RECIPE")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        if !guards::safe_path(recipe) {
            return Err("Invalid Windows SDK recipe path");
        }
        let script = src.join(recipe);
        let _ = guards::open_regular(&script, 8 * 1024 * 1024)?;
        return Ok(("node", vec![script.to_string_lossy().into_owned()]));
    }
    let entries = source::tree(src, safe)?;
    let mut dispatch_path: Option<String> = None;
    let mut recipe_path: Option<String> = None;
    for entry in &entries {
        if entry.kind != "blob" {
            continue;
        }
        let digest = format!("{:x}", Sha256::digest(entry.path.as_bytes()));
        if digest == EXPECTED_PUBLIC_CI_DISPATCH_SHA256 {
            dispatch_path = Some(entry.path.clone());
        } else if digest == EXPECTED_WINDOWS_SDK_RECIPE_SHA256 {
            recipe_path = Some(entry.path.clone());
        }
    }
    if let Some(rel) = dispatch_path {
        let script = src.join(rel);
        let _ = guards::open_regular(&script, 8 * 1024 * 1024)?;
        return Ok((
            "bash",
            vec![
                script.to_string_lossy().into_owned(),
                "prepare-windows-sdk".into(),
            ],
        ));
    }
    if let Some(rel) = recipe_path {
        let script = src.join(rel);
        let _ = guards::open_regular(&script, 8 * 1024 * 1024)?;
        return Ok(("node", vec![script.to_string_lossy().into_owned()]));
    }
    Err("Windows SDK builder entrypoint missing in pinned source")
}

fn read_and_verify_manifest(
    prefix: &Path,
    env: &Environment,
    expected_manifest_sha256: Option<&str>,
) -> Result<String> {
    let manifest = prefix.join("windows-sdk-source-manifest.json");
    let mut file = guards::open_regular(&manifest, 8 * 1024 * 1024)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|_| "Windows SDK source manifest unreadable")?;
    let value = crate::json::parse(&bytes)?;
    if value["target"] != "x86_64-pc-windows-gnu"
        || value["verification"]["complete_windows_target_build"] != true
        || value["verification"]["imports_closed"] != true
    {
        return Err("Incomplete Windows SDK source producer output");
    }
    let digest = format!("{:x}", Sha256::digest(&bytes));
    if let Some(expected) = expected_manifest_sha256
        && digest != expected
    {
        return Err("Restored Windows SDK manifest digest mismatch");
    }
    let source_sha = env
        .get("RESOLVED_SOURCE_SHA")
        .ok_or("SDK source revision missing")?;
    if !input::valid_sha(source_sha) {
        return Err("Invalid Windows SDK source revision");
    }
    Ok(digest)
}

/// Verify an existing Windows SDK prefix (for example after a private R2 cache
/// restore) using the pinned source's `--verify-only` check and manifest check.
pub fn verify_prefix(
    src: &Path,
    env: &Environment,
    prefix: &Path,
    expected_manifest_sha256: Option<&str>,
    log: &mut fs::File,
) -> Result<String> {
    if !cfg!(target_os = "linux") {
        return Err("Windows SDK source production requires its reviewed Linux cross worker");
    }
    let safe = clean_environment(env);
    source::verify_tools(src, &safe)?;
    let runner = env
        .get("RUNNER_TEMP")
        .ok_or("SDK runner directory missing")?;
    let runner = Path::new(runner)
        .canonicalize()
        .map_err(|_| "SDK runner directory invalid")?;
    let cache = runner.join("windows-native-sdk-source");
    let (program, mut verification) = resolve_sdk_runner(src, env, &safe)?;
    let jobs = std::thread::available_parallelism()
        .map(|n| n.get().to_string())
        .unwrap_or_else(|_| "4".into());
    verification.extend([
        "--prefix".into(),
        prefix.to_string_lossy().into_owned(),
        "--cache".into(),
        cache.to_string_lossy().into_owned(),
        "--jobs".into(),
        jobs,
        "--verify-only".into(),
    ]);
    process::run(
        Path::new(program),
        &verification,
        src,
        &safe,
        Duration::from_secs(300),
        Some(log),
    )?;
    read_and_verify_manifest(prefix, env, expected_manifest_sha256)
}

pub fn build(src: &Path, env: &Environment, log: &mut fs::File) -> Result<String> {
    if !cfg!(target_os = "linux") {
        return Err("Windows SDK source production requires its reviewed Linux cross worker");
    }
    let safe = clean_environment(env);
    source::verify_tools(src, &safe)?;
    let runner = env
        .get("RUNNER_TEMP")
        .ok_or("SDK runner directory missing")?;
    let runner = Path::new(runner)
        .canonicalize()
        .map_err(|_| "SDK runner directory invalid")?;
    let prefix = runner.join("windows-native-sdk");
    let cache = runner.join("windows-native-sdk-source");
    let (program, mut arguments) = resolve_sdk_runner(src, env, &safe)?;
    let jobs = std::thread::available_parallelism()
        .map(|n| n.get().to_string())
        .unwrap_or_else(|_| "4".into());
    arguments.extend([
        "--prefix".into(),
        prefix.to_string_lossy().into_owned(),
        "--cache".into(),
        cache.to_string_lossy().into_owned(),
        "--jobs".into(),
        jobs,
    ]);
    let mut verification = arguments.clone();
    verification.push("--verify-only".into());
    let manifest = prefix.join("windows-sdk-source-manifest.json");
    let cached_valid = manifest.is_file()
        && process::run(
            Path::new(program),
            &verification,
            src,
            &safe,
            Duration::from_secs(300),
            Some(log),
        )
        .is_ok();
    if !cached_valid {
        if fs::symlink_metadata(&prefix).is_ok() {
            fs::remove_dir_all(&prefix)
                .map_err(|_| "Windows SDK stale cache directory could not be cleared")?;
        }
        process::run(
            Path::new(program),
            &arguments,
            src,
            &safe,
            Duration::from_secs(3600),
            Some(log),
        )?;
        process::run(
            Path::new(program),
            &verification,
            src,
            &safe,
            Duration::from_secs(300),
            Some(log),
        )?;
    }
    read_and_verify_manifest(&prefix, env, None)
}
