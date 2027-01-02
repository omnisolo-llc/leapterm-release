pub mod agent;
pub mod ci_request;
pub mod direct_storage;
pub(crate) mod direct_storage_github;
pub(crate) mod direct_storage_s3;
pub mod guards;
pub mod hosted_inputs;
pub mod input;
pub mod json;
pub mod launch;
pub mod native_binary_cache;
pub mod native_target_cache;
pub(crate) mod native_target_cache_github;
pub mod pre_release_ci;
pub mod prerequisites;
pub mod process;
pub mod publication_candidates;
pub mod release_pages;
pub mod retained_artifacts;
pub mod runner_policy;
pub mod source;
pub mod source_api;
pub mod source_ci;
pub mod source_discovery;
pub mod source_handoff;
pub mod source_report;
pub mod windows_sdk;
pub type Environment = std::collections::BTreeMap<String, String>;
pub type Result<T> = std::result::Result<T, &'static str>;
pub use input::{validate_authority, validate_request};
pub use source::verify_source;

pub const PUBLIC_TOOLCHAIN_CACHE_ENV_SPECS: &[(&str, &str)] = &[
    ("LEAP_PUBLIC_FLUTTER_SDK_CACHE_DIR", "flutter-sdk"),
    ("LEAP_PUBLIC_ANDROID_NDK_CACHE_DIR", "android-ndk"),
    ("LEAP_PUBLIC_PLAYWRIGHT_CACHE_DIR", "playwright-chromium"),
];

fn clean_control_free_absolute(raw: &str) -> Option<&std::path::Path> {
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return None;
    }
    let path = std::path::Path::new(raw);
    if !path.is_absolute()
        || !path.components().all(|part| {
            matches!(
                part,
                std::path::Component::Prefix(_)
                    | std::path::Component::RootDir
                    | std::path::Component::Normal(_)
            )
        })
    {
        return None;
    }
    Some(path)
}

fn verified_non_symlink_cache_node(
    path: &std::path::Path,
    expected_canonical: &std::path::Path,
) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.is_dir() || guards::reparse(&meta) {
                return false;
            }
            let Ok(canon) = path.canonicalize() else {
                return false;
            };
            let Ok(canon) = retained_artifacts::ordinary(&canon) else {
                return false;
            };
            canon == expected_canonical
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

/// Forward ONLY canonicalized, non-symlink directories strictly under
/// `$RUNNER_TEMP/public-toolchain-cache/{flutter-sdk,android-ndk,playwright-chromium}`.
/// Private/compiler cache vars stay stripped via `clean_environment`.
pub fn forward_public_toolchain_caches(parent: &Environment, target: &mut Environment) {
    for (key, _) in PUBLIC_TOOLCHAIN_CACHE_ENV_SPECS {
        target.remove(*key);
    }
    let Some(runner_raw) = parent.get("RUNNER_TEMP").map(String::as_str) else {
        return;
    };
    let Some(runner_path) = clean_control_free_absolute(runner_raw) else {
        return;
    };
    if guards::directory(runner_path).is_err() {
        return;
    }
    let Ok(runner_canon_raw) = runner_path.canonicalize() else {
        return;
    };
    let Ok(canonical_runner) = retained_artifacts::ordinary(&runner_canon_raw) else {
        return;
    };
    let expected_root = canonical_runner.join("public-toolchain-cache");

    for (key, leaf) in PUBLIC_TOOLCHAIN_CACHE_ENV_SPECS {
        let Some(raw) = parent.get(*key).map(String::as_str) else {
            continue;
        };
        let Some(path) = clean_control_free_absolute(raw) else {
            continue;
        };
        if path.file_name().and_then(|s| s.to_str()) != Some(*leaf) {
            continue;
        }
        let Some(cache_root) = path.parent() else {
            continue;
        };
        if cache_root.file_name().and_then(|s| s.to_str()) != Some("public-toolchain-cache") {
            continue;
        }
        let Some(base) = cache_root.parent() else {
            continue;
        };
        if guards::directory(base).is_err() {
            continue;
        }
        let Ok(base_canon_raw) = base.canonicalize() else {
            continue;
        };
        let Ok(base_canon) = retained_artifacts::ordinary(&base_canon_raw) else {
            continue;
        };
        if base_canon != canonical_runner {
            continue;
        }
        let expected_leaf = expected_root.join(leaf);
        if !verified_non_symlink_cache_node(cache_root, &expected_root)
            || !verified_non_symlink_cache_node(path, &expected_leaf)
        {
            continue;
        }
        target.insert((*key).into(), expected_leaf.to_string_lossy().into_owned());
    }
}
/// Only OS/tool locations; never implicit credentials, compiler wrappers, or Actions caches.
pub fn clean_environment(parent: &Environment) -> Environment {
    let mut env: Environment = parent
        .iter()
        .filter(|(k, v)| {
            if v.contains('\0') {
                return false;
            }
            matches!(
                k.to_ascii_uppercase().as_str(),
                "PATH"
                    | "HOME"
                    | "USER"
                    | "LOGNAME"
                    | "TMP"
                    | "TEMP"
                    | "TMPDIR"
                    | "SYSTEMROOT"
                    | "SYSTEMDRIVE"
                    | "WINDIR"
                    | "USERPROFILE"
                    | "LANG"
                    | "LC_ALL"
                    | "RUSTUP_HOME"
                    | "JAVA_HOME"
                    | "JAVA_HOME_21_X64"
                    | "ANDROID_HOME"
                    | "ANDROID_SDK_ROOT"
                    | "DEVELOPER_DIR"
                    | "SDKROOT"
                    | "NUMBER_OF_PROCESSORS"
                    | "PROGRAMFILES"
                    | "PROGRAMFILES(X86)"
                    | "PROGRAMDATA"
                    | "PROGRAMW6432"
                    | "COMSPEC"
                    | "LOCALAPPDATA"
                    | "APPDATA"
                    | "COMMONPROGRAMFILES"
                    | "COMMONPROGRAMFILES(X86)"
            )
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (key, value) in [
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_SYSTEM", std::env::consts::OS),
        ("GIT_CONFIG_GLOBAL", std::env::consts::OS),
        ("GIT_NO_REPLACE_OBJECTS", "1"),
        ("GIT_TERMINAL_PROMPT", "0"),
    ] {
        env.insert(
            key.into(),
            if key == "GIT_CONFIG_SYSTEM" || key == "GIT_CONFIG_GLOBAL" {
                null_device().into()
            } else {
                value.into()
            },
        );
    }
    env
}
pub fn null_device() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

pub mod private_final_archive;
