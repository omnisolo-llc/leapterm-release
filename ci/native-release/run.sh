#!/usr/bin/env bash
# Build the small public launcher without exposing release secrets to Cargo.
set -euo pipefail
umask 077
caller="$(pwd -P)"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
default_tmp=/tmp
[[ -d /var/tmp && -w /var/tmp ]] && default_tmp=/var/tmp
base="${RUNNER_TEMP:-${TMPDIR:-$default_tmp}}"
if [[ -n "${RUNNER_TEMP:-}" ]] && mkdir "$base/leap-native-launcher" 2>/dev/null; then
  chmod 700 "$base/leap-native-launcher"
  scratch="$base/leap-native-launcher"
else
  scratch="$(mktemp -d "$base/leap-native-launcher.XXXXXXXX")"
fi
scratch="$(cd "$scratch" && pwd -P)"
trap 'rm -rf -- "$scratch" 2>/dev/null || { sleep 1; rm -rf -- "$scratch" 2>/dev/null; } || true' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
mkdir "$scratch/home" "$scratch/cargo" "$scratch/target"
rustup_home="${RUSTUP_HOME:-${HOME:?HOME is required}/.rustup}"
cd "$scratch"
manifest="$here/Cargo.toml"
native_scratch="$scratch"
if [[ "${OS:-}" == Windows_NT ]]; then
  manifest="$(cygpath -m "$manifest")"
  native_scratch="$(cygpath -m "$scratch")"
  rustup_home="$(cygpath -m "$rustup_home")"
fi
failed() {
  echo 'Public native launcher compilation failed; output is confined to private diagnostics.' >&2
  if [[ -n "${DIAGNOSTICS_PUBLIC_KEY:-}" ]]; then
    touch "$scratch/task.log"
    sealed_out="${RUNNER_TEMP:?}/encrypted-diagnostics/diagnostics.sealed"
    if [[ "${OS:-}" == Windows_NT ]]; then
      sealed_out="$(cygpath -m "$sealed_out")"
    fi
    env -i PATH="$PATH" DIAGNOSTICS_PUBLIC_KEY="$DIAGNOSTICS_PUBLIC_KEY" \
      node "$here/../seal_diagnostics.cjs" "$native_scratch" "$sealed_out" \
      >/dev/null 2>&1 || true
  fi
  exit 1
}
sha256_stdin() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | awk '{print $1}'
  else
    shasum -a 256 | awk '{print $1}'
  fi
}
sha256_file() {
  sha256_stdin < "$1"
}
jobs="${CARGO_BUILD_JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo "${NUMBER_OF_PROCESSORS:-2}")}"
case "$jobs" in
  [1-9]|[1-5][0-9]|6[0-4]) ;;
  [6-9][0-9]|[1-9][0-9][0-9]*) jobs=64 ;;
  *) jobs=2 ;;
esac

rustc_ver=""
if rustc_ver="$(env -i PATH="$PATH" HOME="$native_scratch/home" USERPROFILE="$native_scratch/home" RUSTUP_HOME="$rustup_home" \
  SYSTEMROOT="${SYSTEMROOT:-${SystemRoot:-}}" WINDIR="${WINDIR:-}" \
  SYSTEMDRIVE="${SYSTEMDRIVE:-${SystemDrive:-}}" COMSPEC="${COMSPEC:-${ComSpec:-}}" \
  TEMP="$native_scratch" TMP="$native_scratch" TMPDIR="$native_scratch" \
  CARGO_HOME="$native_scratch/cargo" \
  rustup run 1.95.0 rustc --version 2>>"$scratch/bootstrap.log")" && [[ -n "$rustc_ver" ]]; then
  :
else
  env -i PATH="$PATH" HOME="$native_scratch/home" USERPROFILE="$native_scratch/home" RUSTUP_HOME="$rustup_home" \
    SYSTEMROOT="${SYSTEMROOT:-${SystemRoot:-}}" WINDIR="${WINDIR:-}" \
    SYSTEMDRIVE="${SYSTEMDRIVE:-${SystemDrive:-}}" COMSPEC="${COMSPEC:-${ComSpec:-}}" \
    TEMP="$native_scratch" TMP="$native_scratch" TMPDIR="$native_scratch" \
    CARGO_HOME="$native_scratch/cargo" CARGO_TARGET_DIR="$native_scratch/target" \
    CARGO_NET_RETRY=5 CARGO_BUILD_JOBS="$jobs" rustup toolchain install 1.95.0 --profile minimal --no-self-update \
    >>"$scratch/bootstrap.log" 2>&1 || failed
  rustc_ver="$(env -i PATH="$PATH" HOME="$native_scratch/home" USERPROFILE="$native_scratch/home" RUSTUP_HOME="$rustup_home" \
    SYSTEMROOT="${SYSTEMROOT:-${SystemRoot:-}}" WINDIR="${WINDIR:-}" \
    SYSTEMDRIVE="${SYSTEMDRIVE:-${SystemDrive:-}}" COMSPEC="${COMSPEC:-${ComSpec:-}}" \
    TEMP="$native_scratch" TMP="$native_scratch" TMPDIR="$native_scratch" \
    CARGO_HOME="$native_scratch/cargo" \
    rustup run 1.95.0 rustc --version 2>>"$scratch/bootstrap.log")" || failed
fi

source_key=""
if [[ -n "${RUNNER_TEMP:-}" && -d "$RUNNER_TEMP" && ! -L "$RUNNER_TEMP" ]]; then
  source_key="$({
    printf 'v1\n%s\n%s\n%s\n%s\n' "$rustc_ver" "$(uname -s 2>/dev/null || true)" "$(uname -m 2>/dev/null || true)" "${OS:-}"
    printf 'Cargo.toml %s\n' "$(sha256_file "$here/Cargo.toml")"
    printf 'Cargo.lock %s\n' "$(sha256_file "$here/Cargo.lock")"
    while IFS= read -r rel; do
      [[ -n "$rel" ]] || continue
      printf '%s %s\n' "$rel" "$(sha256_file "$here/$rel")"
    done < <(cd "$here" && find src -type f | LC_ALL=C sort)
  } | sha256_stdin)" || source_key=""
  if [[ ! "$source_key" =~ ^[0-9a-f]{64}$ ]]; then
    source_key=""
  fi
fi

launcher=""
bin_cache_dir=""
cached_bin=""
cached_sha=""
if [[ -n "$source_key" ]]; then
  runner_tmp_canon="$(cd "$RUNNER_TEMP" && pwd -P)"
  bin_cache_dir="$runner_tmp_canon/leap-native-launcher-bin"
  exe_ext=""
  if [[ "${OS:-}" == Windows_NT ]]; then
    exe_ext=".exe"
  fi
  cached_bin="$bin_cache_dir/leap-release-launcher-${source_key}${exe_ext}"
  cached_sha="$bin_cache_dir/leap-release-launcher-${source_key}.sha256"
  if [[ -d "$bin_cache_dir" && ! -L "$bin_cache_dir" && -f "$cached_bin" && ! -L "$cached_bin" && -x "$cached_bin" && -f "$cached_sha" && ! -L "$cached_sha" ]]; then
    owner_ok=1
    if [[ "${OS:-}" != Windows_NT ]]; then
      if [[ ! -O "$bin_cache_dir" || ! -O "$cached_bin" || ! -O "$cached_sha" ]]; then
        owner_ok=0
      fi
    fi
    if [[ "$owner_ok" == "1" ]]; then
      expected_bin_sha="$(tr -d '[:space:]' < "$cached_sha" 2>/dev/null || true)"
      if [[ "$expected_bin_sha" =~ ^[0-9a-f]{64}$ ]]; then
        actual_bin_sha="$(sha256_file "$cached_bin" 2>/dev/null || true)"
        if [[ "$actual_bin_sha" == "$expected_bin_sha" ]]; then
          launcher="$cached_bin"
        fi
      fi
    fi
  fi
fi

if [[ -z "$launcher" ]]; then
  env -i PATH="$PATH" HOME="$native_scratch/home" USERPROFILE="$native_scratch/home" RUSTUP_HOME="$rustup_home" \
    SYSTEMROOT="${SYSTEMROOT:-${SystemRoot:-}}" WINDIR="${WINDIR:-}" \
    SYSTEMDRIVE="${SYSTEMDRIVE:-${SystemDrive:-}}" COMSPEC="${COMSPEC:-${ComSpec:-}}" \
    TEMP="$native_scratch" TMP="$native_scratch" TMPDIR="$native_scratch" \
    CARGO_HOME="$native_scratch/cargo" CARGO_TARGET_DIR="$native_scratch/target" \
    CARGO_NET_RETRY=5 CARGO_BUILD_JOBS="$jobs" cargo +1.95.0 build --locked --release \
    --bin leap-release-launcher --manifest-path "$manifest" \
    >>"$scratch/bootstrap.log" 2>&1 || failed
  launcher="$scratch/target/release/leap-release-launcher"
  if [[ -f "$launcher.exe" ]]; then
    launcher="$launcher.exe"
  fi
  if [[ -n "$source_key" && -n "$bin_cache_dir" ]]; then
    if [[ ! -e "$bin_cache_dir" ]]; then
      mkdir -p "$bin_cache_dir" 2>/dev/null && chmod 700 "$bin_cache_dir" 2>/dev/null || true
    fi
    if [[ -d "$bin_cache_dir" && ! -L "$bin_cache_dir" ]]; then
      owner_ok=1
      if [[ "${OS:-}" != Windows_NT && ! -O "$bin_cache_dir" ]]; then
        owner_ok=0
      fi
      if [[ "$owner_ok" == "1" ]]; then
        built_sha="$(sha256_file "$launcher" 2>/dev/null || true)"
        if [[ "$built_sha" =~ ^[0-9a-f]{64}$ ]]; then
          tmp_bin="$bin_cache_dir/.launcher-${source_key}.tmp.$$"
          tmp_sha="$bin_cache_dir/.launcher-${source_key}.sha.tmp.$$"
          if cp -- "$launcher" "$tmp_bin" 2>/dev/null \
            && chmod 500 "$tmp_bin" 2>/dev/null \
            && printf '%s\n' "$built_sha" > "$tmp_sha" 2>/dev/null \
            && chmod 400 "$tmp_sha" 2>/dev/null; then
            if [[ -f "$cached_bin" ]]; then
              chmod u+w "$cached_bin" 2>/dev/null || true
            fi
            if [[ -f "$cached_sha" ]]; then
              chmod u+w "$cached_sha" 2>/dev/null || true
            fi
            if mv -f -- "$tmp_bin" "$cached_bin" 2>/dev/null \
              && mv -f -- "$tmp_sha" "$cached_sha" 2>/dev/null \
              && [[ -f "$cached_bin" && ! -L "$cached_bin" && -x "$cached_bin" ]]; then
              launcher="$cached_bin"
            else
              rm -f -- "$tmp_bin" "$tmp_sha" 2>/dev/null || true
            fi
          else
            rm -f -- "$tmp_bin" "$tmp_sha" 2>/dev/null || true
          fi
        fi
      fi
    fi
  fi
fi

# Only this reviewed executable receives the original protected step environment.
# Compilation stays isolated above; caller-relative CLI inputs must retain the
# same meaning they had at the workflow boundary.
cd "$caller"
"$launcher" "$@"
