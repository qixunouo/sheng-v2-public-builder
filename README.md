# Sheng v2 builder

Build scripts for a 16 GB Sheng with 16K pages, NativeMetal #85, an OC-like boot menu and the Bluetooth LE data length adjustment. Revisions live in manifest/v2-pins.json. No ROMs, device state or upstream history are included.

## Operation

Use an individually owned public repository with protected main and no other writers. Audit workflow changes, submodules, tool installers and downloaded build scripts before enabling Actions. Disable debug logging. Use single-line Actions secrets.

* Set PRIVATE_VAULT_REPO to the private owner/repository and PRIVATE_VAULT_TOKEN to a short-lived fine-grained token for that repository alone with Contents read and write. Keep the repository private throughout and after the run.
* Provide UNIXNU_UNIQUE_CHIP_ID as 1–16 nonzero-value hexadecimal digits. For reuse set PRIVATE_STAGE1_RUN_ID and PRIVATE_POLICIES_TAG. Leave both corresponding public inputs blank. The private release must have one trusted tar.gz with build.json, SHA256SUMS.txt, data.dbr and policies at its root. Include vroot tables for root reuse. Verify provenance separately. Internal checksums detect corruption only.
* Dispatch on main. All inputs are public. Supply partition bytes, first LBA and Data GiB in decimal only if safe to disclose. Match the original bundle exactly. Phase 1 requires userdata, reuse and no installation or root generation. Phase 2 requires unixnu. Only fresh Phase 2 root generation needs UNIXNU_LAB_PASSWORD.
* Retrieve outputs from the private release. Policy trees travel as one archive. Use a fresh dispatch for retries to avoid tag collisions. Check asset size limits and runner free space before root generation. Verify checksums and layout independently before any device use.

There is no Actions cache. Archives stay under runner temporary storage. Restore copies required working inputs into the build tree. Private build output is suppressed and a scrubbed log is attempted on a private draft after failure. Early failures can have no log. Cleanup is best effort. Same-runner code can read working data, alter scripts or send data over the network. Use synthetic inputs first.

Run tests from a source-only checkout with Python 3.12 using
`python3 -m unittest discover -s tests -v`. The scanner reads even ignored files outside Git internals. Local imports default to imported/ or use IMPORT_DIR.

## Licensing

Respect upstream BSD-2-Clause-Patent terms and preserve applicable notices. Confirm rights for each component separately. No permission to redistribute Apple binaries, firmware, policy bundles or generated images is granted here.
