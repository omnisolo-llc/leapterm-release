//! Cross-build only after the existing private source authority is verified.
use crate::{Environment, Result, clean_environment, guards, input, process, source};
use sha2::{Digest, Sha256};
use std::{fs, io::Read, path::Path, time::Duration};

const EXPECTED_PUBLIC_CI_DISPATCH_SHA256: &str =
    "262fb0e8dcbf7b2c54725cf5ad2bc01accd81cc2bd11082bc64fcac78b09eb11";
const EXPECTED_WINDOWS_SDK_RECIPE_SHA256: &str =
    "5e4e0df96365cdce0212bbf0df6319fb668fa398b5f9fbe01a2cf60c3587a797";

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
    let source_sha = env
        .get("RESOLVED_SOURCE_SHA")
        .ok_or("SDK source revision missing")?;
    if !input::valid_sha(source_sha) {
        return Err("Invalid Windows SDK source revision");
    }
    Ok(digest)
}
