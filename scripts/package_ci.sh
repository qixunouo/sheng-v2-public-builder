set -euo pipefail
if [[ "$REUSE_POLICIES" == true ]]; then
  python3 scripts/build_v2_artifacts.py restore
fi
export UNIXNU_ROOT="$PWD/UniXNU"
cd device
: "${UNIXNU_UNIQUE_CHIP_ID:?Missing device identity}"
if [[ "$BUILD_ROOT_STORAGE" == true && "$REUSE_POLICIES" == false ]]; then
  : "${UNIXNU_LAB_PASSWORD:?Missing installation password}"
  (cd ../UniXNU && ./unixnu fetch -D ../device --os macos-27)
  python3 scripts/prepare-macos-install.py
  args=(--init-data)
else
  test -s "$TARGET/runtime/data.dbr"
  args=(-- --data-ramdisk "$TARGET/runtime/data.dbr")
fi
scripts/package.sh --os macos --page-size "$PAGE_SIZE" --ram 16gb --gpu-backend native --unixnu ../UniXNU --uefi ../uefi-sheng "${args[@]}"
[[ "$(git -C drivers/Ath12kWifi rev-parse HEAD)" == "$WIFI_SHA" ]]
cd ..
if [[ "$BUILD_ROOT_STORAGE" == true ]]; then
  python3 scripts/build_v2_artifacts.py userdata
fi
python3 scripts/build_v2_artifacts.py export
cmp artifacts/boot-16gb.img artifacts/boot-v4.img
python3 scripts/verify_v2_ci.py --boot-image artifacts/boot-v4.img \
  --out-root "$TARGET" --payload-img "$TARGET/payload/payload.img" \
  --unixnu-dir UniXNU --expect-camera "$CAMERA" --expect-install-entry "$INSTALL_ENTRY"
