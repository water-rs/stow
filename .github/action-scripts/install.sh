#!/usr/bin/env bash
set -euo pipefail

if [ "$(uname -s)" = Darwin ]; then
  config_dir="$HOME/Library/Application Support/stow"
elif [ -n "${XDG_CONFIG_HOME:-}" ] && [ "${XDG_CONFIG_HOME#/}" != "$XDG_CONFIG_HOME" ]; then
  config_dir="$XDG_CONFIG_HOME/stow"
else
  config_dir="$HOME/.config/stow"
fi
config_file="$config_dir/config.toml"
wanted=$'# managed by water-rs/stow/local\n[cache]\nremote = false\n'

if [ "${STOW_LOCAL_ONLY:-0}" = "1" ]; then
  if [ -e "$config_file" ] && ! printf '%s' "$wanted" | cmp -s - "$config_file"; then
    echo "::error::$config_file already exists with custom contents; refusing to overwrite it" >&2
    exit 1
  fi
  mkdir -p "$config_dir"
  printf '%s' "$wanted" > "$config_file"
elif [ -f "$config_file" ] && [ ! -L "$config_file" ] && printf '%s' "$wanted" | cmp -s - "$config_file"; then
  # Clear the local-only file left by an earlier `water-rs/stow/local` job on
  # a reused self-hosted runner without touching any operator-authored config.
  rm -f "$config_file"
fi

version="$STOW_VERSION"
if [ "$version" = latest ]; then
  # The newest installable release: release-plz pushes the tag before
  # cargo-dist has attached the archives, so a release without assets
  # is still in flight and is skipped.
  release_json="$(gh api 'repos/water-rs/stow/releases?per_page=100' \
    --jq '[.[] | select(.draft == false and .prerelease == false) | select(any(.assets[]; .name | startswith("stow-cli-"))) | select(.tag_name | test("^stow-cli/v[0-9]+\\.[0-9]+\\.[0-9]+$"))] | max_by(.tag_name | ltrimstr("stow-cli/v") | split(".") | map(tonumber)) // empty')"
  if [ -z "$release_json" ]; then
    echo "::error::no installable stow-cli/v<version> release found on water-rs/stow" >&2
    exit 1
  fi
  tag="$(jq -r '.tag_name' <<<"$release_json")"
  assets="$(jq -r '.assets[].name' <<<"$release_json")"
else
  version="${version#stow-cli/}"
  version="${version#v}"
  tag="stow-cli/v${version}"
  assets="$(gh release view "$tag" --repo water-rs/stow --json assets --jq '.assets[].name')"
fi
version="${tag#stow-cli/v}"

case "${RUNNER_OS}-${RUNNER_ARCH}" in
  Linux-X64)
    if grep -Fxq "stow-cli-x86_64-unknown-linux-musl.tar.xz" <<<"$assets"; then
      target=x86_64-unknown-linux-musl
    else
      target=x86_64-unknown-linux-gnu
    fi
    ;;
  Linux-ARM64)
    if grep -Fxq "stow-cli-aarch64-unknown-linux-musl.tar.xz" <<<"$assets"; then
      target=aarch64-unknown-linux-musl
    else
      target=aarch64-unknown-linux-gnu
    fi
    ;;
  macOS-ARM64) target=aarch64-apple-darwin ;;
  *)
    echo "::error::no stow-cli release target for ${RUNNER_OS}-${RUNNER_ARCH}" >&2
    exit 1
    ;;
esac

archive="stow-cli-${target}.tar.xz"
workdir="$(mktemp -d)"
gh release download "$tag" --repo water-rs/stow --dir "$workdir" \
  --pattern "$archive" --pattern "${archive}.sha256"

# A corrupt binary is not a fallback case: abort on mismatch.
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$workdir" && sha256sum -c "${archive}.sha256")
else
  (cd "$workdir" && shasum -a 256 -c "${archive}.sha256")
fi

dest="${RUNNER_TOOL_CACHE:?RUNNER_TOOL_CACHE is not set on this runner}/stow/${version}/${target}"
extract="$(mktemp -d)"
tar -xJf "${workdir}/${archive}" -C "$extract"
binary="$(find "$extract" -type f -name stow-cli -print -quit)"
if [ -z "$binary" ]; then
  echo "::error::${archive} contains no stow-cli binary" >&2
  exit 1
fi
mkdir -p "$dest"
cp -R "$(dirname "$binary")/." "${dest}/"
echo "$dest" >> "$GITHUB_PATH"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  echo "stow-bin=${dest}/stow" >> "$GITHUB_OUTPUT"
fi

"$dest/stow" setup --github-env >> "$GITHUB_ENV"
# The linker selection cannot ride in the job environment (env
# rustflags would replace a project's configured rustflags
# wholesale), so setup also writes it into the runner's global
# cargo config — including the managed mold install on Linux —
# while leaving Cargo's standard `target/` layout untouched.
"$dest/stow" setup --no-build-dir --no-install-skill
