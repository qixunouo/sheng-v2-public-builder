#!/bin/bash
set -euo pipefail
umask 077
export GH_TOKEN=$PRIVATE_VAULT_TOKEN
unset PRIVATE_VAULT_TOKEN
repo=$PRIVATE_VAULT_REPO
[[ "$repo" =~ ^[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+$ ]]
[[ "$(gh api "repos/$repo" --jq .visibility)" == private ]]
tag="v2-$MODE-run-$GITHUB_RUN_ID"
case "$1" in
  download)
    [[ "$TAG" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]
    mkdir "$IMPORT_DIR"
    gh release download "$TAG" -R "$repo" -p '*.tar.gz' -D "$IMPORT_DIR"
    python3 -I - <<'PY'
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
    files=(artifacts/*)
    if [[ "$BUILD_ROOT_STORAGE" == true ]]; then
      tar -czf "$RUNNER_TEMP/bundle.tar.gz" -C policy-artifact .
      files+=("$RUNNER_TEMP/bundle.tar.gz")
    fi
    gh release create "$tag" -R "$repo" --notes "Private build" "${files[@]}"
    ;;
  failure)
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
