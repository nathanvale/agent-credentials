#!/usr/bin/env bash
set -euo pipefail

refuse() {
  printf 'release-keychain-provisioner: %s Repair: %s\n' "$1" "$2" >&2
  exit "${3:-1}"
}
acl_repair="sign bin-reader and prov-reader with the .bin and .provisioner identifiers, provision item-a with --launcher /usr/local/bin/credentials, and rerun verify."

mode="${1:-}"
case "$mode" in
  setup)
    umask 077
    mkdir -p "$SIBLING_TMP/src" "$SIBLING_TMP/stage" "$SIBLING_TMP/workdir" "$SIBLING_TMP/state"
    chmod 0700 "$SIBLING_TMP/state"
    ARCHIVE_NAME="agent-credentials-v${RELEASE_VERSION}-darwin-arm64.tar.gz"
    cp "$DIST_DIR/$ARCHIVE_NAME" "$DIST_DIR/SHA256SUMS.txt" "$SIBLING_TMP/src/"
    cp scripts/host-installer.sh "$SIBLING_TMP/src/host-installer.sh"
    SHA="$(awk -v name="$ARCHIVE_NAME" '$2 == name { print $1; exit }' "$DIST_DIR/SHA256SUMS.txt")"
    [ -n "$SHA" ] || refuse "SHA256SUMS.txt has no digest for $ARCHIVE_NAME." "rerun bun run release:archive so SHA256SUMS.txt lists $ARCHIVE_NAME, then rerun setup."
    sh scripts/host-installer.sh stage \
      --version "v${RELEASE_VERSION}" \
      --from-dir "$SIBLING_TMP/src" \
      --out-dir "$SIBLING_TMP/stage" \
      --skip-attestation \
      --sha256 "$SHA"
    sudo sh scripts/host-installer.sh install \
      --version "v${RELEASE_VERSION}" \
      --sha256 "$SHA" \
      --from-dir "$SIBLING_TMP/stage"
    sh scripts/host-installer.sh check --version "$RELEASE_VERSION"

    SIBLING_PASS="$(openssl rand -base64 32)"
    security create-keychain -p "$SIBLING_PASS" "$SIBLING_KC"
    security set-keychain-settings -lut 3600 "$SIBLING_KC"
    security unlock-keychain -p "$SIBLING_PASS" "$SIBLING_KC"
    existing_kcs=()
    while IFS= read -r kc; do
      if [ -n "$kc" ]; then
        existing_kcs+=("$kc")
      fi
    done < "$ORIG_SEARCH_LIST"
    security list-keychains -d user -s "$SIBLING_KC" "$BUILD_KC" "${existing_kcs[@]}"

    sudo mkdir -p /private/etc/agent-credentials
    sudo chown root:wheel /private/etc/agent-credentials
    sudo chmod 0755 /private/etc/agent-credentials
    bun - <<'EOF'
      import { realpathSync } from "node:fs";
      const siblingRoot = realpathSync(process.env.SIBLING_TMP ?? "");
      const policy = {
        scopes: {
          "sibling-proof": { adapter: "keychain", service: "ac7.release.sibling.acl" },
        },
        rules: [
          {
            label: "sibling-item-a",
            name: "Live Developer ID sibling ACL proof item A",
            program: "/bin/sh",
            args: ["-c", 'test "$(cat)" = "ITEM_A_DEV_ID_SECRET"'],
            cwd: `${siblingRoot}/workdir`,
            secrets: [
              {
                scope: "sibling-proof",
                reference: "keychain://ac7.release.sibling.acl/item-a",
                delivery: { kind: "stdin" },
              },
            ],
            timeoutMs: 30_000,
          },
        ],
      };
      const anchor = {
        kind: "local-macos",
        policyPath: "/private/etc/agent-credentials/sibling-proof-policy.json",
        stateRoot: `${siblingRoot}/state`,
      };
      await Bun.write(`${siblingRoot}/policy.json`, JSON.stringify(policy));
      await Bun.write(`${siblingRoot}/trust-anchor.json`, JSON.stringify(anchor));
EOF
    sudo install -o root -g "$(id -gn)" -m 0640 "$SIBLING_TMP/policy.json" /private/etc/agent-credentials/sibling-proof-policy.json
    sudo install -o root -g wheel -m 0644 "$SIBLING_TMP/trust-anchor.json" /private/etc/agent-credentials/trust-anchor.json

    bun -e '
      import { writeFileSync } from "node:fs";
      import { keychainProvisionerSource } from "./tests/support/native-launcher-sources.ts";
      writeFileSync(process.env.SIBLING_TMP + "/reader.c", keychainProvisionerSource);
    '
    clang -O2 "$SIBLING_TMP/reader.c" -framework Security -framework CoreFoundation -o "$SIBLING_TMP/bin-reader"
    clang -O2 "$SIBLING_TMP/reader.c" -framework Security -framework CoreFoundation -o "$SIBLING_TMP/prov-reader"
    ;;
  provision)
    printf '%s' "ITEM_A_DEV_ID_SECRET" | /usr/local/libexec/agent-credentials/credentials-provisioner \
      --service ac7.release.sibling.acl \
      --account item-a \
      --launcher /usr/local/bin/credentials \
      --keychain "$SIBLING_KC"
    set +e
    exec_out="$(/usr/local/bin/credentials exec --label sibling-item-a --program /bin/sh --arg -c --arg "test \"\$(cat)\" = \"ITEM_A_DEV_ID_SECRET\"" --json)"
    exec_rc=$?
    set -e
    if [ "$exec_rc" -ne 0 ]; then
      exec_cause="$(printf '%s' "$exec_out" | bun -e 'try { const d = JSON.parse(await Bun.stdin.text()); console.log(String(d.result?.causeCode ?? "no cause") + ": " + String(d.message ?? "no message") + " " + String(d.result?.repairAction ?? "")); } catch { console.log("no JSON envelope"); }')"
      refuse "credentials exec of sibling-item-a exited $exec_rc ($exec_cause)." "fix the cause it names in the proof policy or the provisioned item-a, then rerun provision."
    fi
    ;;
  verify)
    expected_denied="${2:--25293}"
    set +e
    bin_a_out="$("$SIBLING_TMP/bin-reader" read-value "$SIBLING_KC" ac7.release.sibling.acl item-a unused)"
    bin_a_rc=$?
    prov_a_out="$("$SIBLING_TMP/prov-reader" read-value "$SIBLING_KC" ac7.release.sibling.acl item-a unused)"
    prov_a_rc=$?
    set -e
    [ "$bin_a_rc" -eq 1 ] || refuse "bin-reader read of item-a exited $bin_a_rc, expected 1." "$acl_repair"
    [ "$bin_a_out" = "$expected_denied" ] || refuse "bin-reader read of item-a did not return $expected_denied." "$acl_repair"
    [ "$prov_a_rc" -eq 1 ] || refuse "prov-reader read of item-a exited $prov_a_rc, expected 1." "$acl_repair"
    [ "$prov_a_out" = "$expected_denied" ] || refuse "prov-reader read of item-a did not return $expected_denied." "$acl_repair"

    sudo install -o root -g wheel -m 0755 "$SIBLING_TMP/bin-reader" /usr/local/libexec/agent-credentials/sibling-bin-reader
    printf '%s' "ITEM_B_BIN_SECRET" | /usr/local/libexec/agent-credentials/credentials-provisioner \
      --service ac7.release.sibling.acl \
      --account item-b \
      --launcher /usr/local/libexec/agent-credentials/sibling-bin-reader \
      --keychain "$SIBLING_KC"
    set +e
    bin_b_out="$(/usr/local/libexec/agent-credentials/sibling-bin-reader read-value "$SIBLING_KC" ac7.release.sibling.acl item-b unused)"
    bin_b_rc=$?
    set -e
    [ "$bin_b_rc" -eq 0 ] || refuse "sibling-bin-reader read of item-b exited $bin_b_rc, expected 0." "check that credentials-provisioner bound item-b to sibling-bin-reader, then rerun verify."
    [ "$bin_b_out" = "ITEM_B_BIN_SECRET" ] || refuse "sibling-bin-reader read of item-b did not return the provisioned value." "check that credentials-provisioner bound item-b to sibling-bin-reader, then rerun verify."

    set +e
    prov_b_out="$("$SIBLING_TMP/prov-reader" read-value "$SIBLING_KC" ac7.release.sibling.acl item-b unused)"
    prov_b_rc=$?
    set -e
    [ "$prov_b_rc" -eq 1 ] || refuse "prov-reader read of item-b exited $prov_b_rc, expected 1." "check that item-b's ACL trusts only sibling-bin-reader, then rerun verify."
    [ "$prov_b_out" = "$expected_denied" ] || refuse "prov-reader read of item-b did not return $expected_denied." "check that item-b's ACL trusts only sibling-bin-reader, then rerun verify."
    ;;
  cleanup)
    rm -rf "$SIBLING_TMP" || true
    sudo rm -f \
      /private/etc/agent-credentials/trust-anchor.json \
      /private/etc/agent-credentials/sibling-proof-policy.json \
      /usr/local/bin/credentials \
      /usr/local/libexec/agent-credentials/credentials-bin \
      /usr/local/libexec/agent-credentials/credentials-provisioner \
      /usr/local/libexec/agent-credentials/host-installer.sh \
      /usr/local/libexec/agent-credentials/sibling-bin-reader || true
    ;;
  *)
    refuse "unknown mode '$mode'." "run scripts/release-keychain-provisioner.sh <setup|provision|verify|cleanup>." 2
    ;;
esac
