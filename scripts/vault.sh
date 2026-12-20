#!/bin/bash
set -euo pipefail
umask 077
export GH_TOKEN=$PRIVATE_VAULT_TOKEN
unset PRIVATE_VAULT_TOKEN
repo=$PRIVATE_VAULT_REPO
fail_stage() {
  local code='' line pattern='(HTTP |status[^0-9]*)([0-9]{3})([^0-9]|$)'
  if [[ -f "${2:-}" ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
      if [[ "$line" =~ $pattern ]]; then
        code=" HTTP=${BASH_REMATCH[2]}"
        break
      fi
    done < "$2"
  fi
  printf 'VAULT_STAGE_FAILED=%s%s\n' "$1" "$code" >&2
  exit 1
}

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
[[ "$repo" =~ ^[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+$ ]] || fail_stage visibility_check
visibility=$(gh api "repos/$repo" --jq .visibility 2>"$tmp") || fail_stage visibility_check "$tmp"
[[ "$visibility" == private ]] || fail_stage visibility_check "$tmp"
case "$1" in
  download)
    [[ "${TAG:-}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || fail_stage release_lookup
    mkdir "${IMPORT_DIR:-}" 2>"$tmp" || fail_stage import_dir
    asset_url=$(gh api "repos/$repo/releases/tags/$TAG" --jq \
      '[.assets[] | select(.name | endswith(".tar.gz")) | .url] | if length == 1 then .[0] else error("expected 1 tar.gz asset") end' \
      2>"$tmp") || fail_stage release_lookup "$tmp"
    [[ "$asset_url" == "https://api.github.com/repos/$repo/releases/assets/"* ]] || fail_stage release_lookup
    gh api -H "Accept: application/octet-stream" "$asset_url" 2>"$tmp" > "$IMPORT_DIR/policies.tar.gz" || fail_stage asset_download "$tmp"
    python3 -I - 2>"$tmp" <<'PY' || fail_stage tar_extract "$tmp"
import os, tarfile, pathlib
root = pathlib.Path(os.environ['IMPORT_DIR'])
archive, = root.glob('*.tar.gz')
with tarfile.open(archive) as tar:
    for m in tar:
        if not (m.isfile() or m.isdir()):
            raise ValueError('unsupported member')
        tar.extract(m, root, filter='data')
PY
    ;;
  publish)
    tag="v2-$MODE-run-$GITHUB_RUN_ID"
    files=(artifacts/*)
    if [[ "$BUILD_ROOT_STORAGE" == true ]]; then
      tar -czf "$RUNNER_TEMP/bundle.tar.gz" -C policy-artifact .
      files+=("$RUNNER_TEMP/bundle.tar.gz")
    fi
    gh release create "$tag" -R "$repo" --notes "Private build" "${files[@]}" > /dev/null 2>"$tmp" || fail_stage publish "$tmp"
    ;;
  failure)
    tag="v2-$MODE-run-$GITHUB_RUN_ID"
    shopt -s nullglob
    logs=("$RUNNER_TEMP"/logs/*.log)
    if (( ${#logs[@]} == 0 )); then
      echo "::notice::No build logs found. Skipping private diagnostics."
      exit 0
    fi
    gh release create "$tag-failure-$GITHUB_RUN_ATTEMPT" -R "$repo" --draft --notes "Private diagnostics" "${logs[@]}"
    ;;
  *) exit 2 ;;
esac
