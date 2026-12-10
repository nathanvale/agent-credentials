#!/usr/bin/env bash
set -euo pipefail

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
    test -n "$SHA"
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
            scope: "sibling-proof",
            reference: "keychain://ac7.release.sibling.acl/item-a",
            program: "/bin/sh",
            args: ["-c", 'test "$(cat)" = "ITEM_A_DEV_ID_SECRET"'],
            cwd: `${siblingRoot}/workdir`,
            delivery: { kind: "stdin" },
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
  verify)
    expected_denied="${2:--25293}"
    set +e
    bin_a_out="$("$SIBLING_TMP/bin-reader" read-value "$SIBLING_KC" ac7.release.sibling.acl item-a unused)"
    bin_a_rc=$?
    prov_a_out="$("$SIBLING_TMP/prov-reader" read-value "$SIBLING_KC" ac7.release.sibling.acl item-a unused)"
    prov_a_rc=$?
    set -e
    test "$bin_a_rc" -eq 1
    test "$bin_a_out" = "$expected_denied"
    test "$prov_a_rc" -eq 1
    test "$prov_a_out" = "$expected_denied"

    sudo install -o root -g wheel -m 0755 "$SIBLING_TMP/bin-reader" /usr/local/libexec/agent-credentials/sibling-bin-reader
    printf '%s' "ITEM_B_BIN_SECRET" | /usr/local/libexec/agent-credentials/credentials-provisioner \
      --service ac7.release.sibling.acl \
      --account item-b \
      --launcher /usr/local/libexec/agent-credentials/sibling-bin-reader \
      --keychain "$SIBLING_KC"
    bin_b_out="$(/usr/local/libexec/agent-credentials/sibling-bin-reader read-value "$SIBLING_KC" ac7.release.sibling.acl item-b unused)"
    test "$bin_b_out" = "ITEM_B_BIN_SECRET"

    set +e
    prov_b_out="$("$SIBLING_TMP/prov-reader" read-value "$SIBLING_KC" ac7.release.sibling.acl item-b unused)"
    prov_b_rc=$?
    set -e
    test "$prov_b_rc" -eq 1
    test "$prov_b_out" = "$expected_denied"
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
    echo "Usage: scripts/release-keychain-provisioner.sh <setup|verify|cleanup>" >&2
    exit 2
    ;;
esac
