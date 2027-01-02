#!/usr/bin/env bash
# CI smoke for bloodstack-sso: the package's own test suite run for
# real from a clean copy (verdict cache bypassed, one worker, so a
# green result means the tests executed in this run), example
# output pinned (deterministic SCIM lines verbatim; the SAML
# request ID is random per run, so its shape and header/XML match
# are pinned instead of the value), and a clean consumer package
# running the README quick-start snippet through a path dependency.
# Everything runs in a unique tmp dir; nothing is written into the
# package itself. Note: this package's SAML verification fails
# closed by design (see README limits) and the smoke pins that
# statement rather than pretending sign-in works.
set -u
export PATH="$HOME/.blood/bin:$PATH"
BLOOD_BIN="${BLOOD_BIN:-blood}"
cd "$(dirname "$0")" || exit 1
TMP="$(mktemp -d /tmp/bloodstack-sso-smoke.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT
fails=0

cp -r "$PWD" "$TMP/pkg"

# Own suite, no verdict cache: executed>=1, failed=0, no cached=.
(cd "$TMP/pkg" && BLOOD_NO_VERDICT_CACHE=1 BLOOD_JOBS=1 timeout 600 "$BLOOD_BIN" test) \
  > "$TMP/suite.txt" 2>&1
rc=$?
[ "$rc" -eq 0 ] || { echo "SMOKE FAIL: blood test exit $rc"; cat "$TMP/suite.txt"; fails=$((fails+1)); }
grep -Eq "executed=[1-9][0-9]* passed=[1-9][0-9]* failed=0 skipped=0 refused=0" "$TMP/suite.txt" \
  || { echo "SMOKE FAIL: blood test did not execute cleanly"; cat "$TMP/suite.txt"; fails=$((fails+1)); }
grep -q "cached=" "$TMP/suite.txt" \
  && { echo "SMOKE FAIL: verdict cache was used despite BLOOD_NO_VERDICT_CACHE=1"; cat "$TMP/suite.txt"; fails=$((fails+1)); }

# Example: SCIM half verbatim, SAML half shape-pinned.
(cd "$TMP/pkg/examples" && timeout 300 "$BLOOD_BIN" run) > "$TMP/example.txt" 2>&1
rc=$?
[ "$rc" -eq 0 ] || { echo "SMOKE FAIL: example exit $rc"; cat "$TMP/example.txt"; fails=$((fails+1)); }
head -n 8 "$TMP/example.txt" > "$TMP/example-head.txt"
cat > "$TMP/expected-head.txt" <<'EOF'
SCIM user (application/scim+json):
{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"2819c223-7f76-453a-919d-413861904646","externalId":"701984","userName":"bjensen@example.com","name":{"givenName":"Barbara","familyName":"Jensen"},"displayName":"Barbara Jensen","active":true,"emails":[{"value":"bjensen@example.com","type":"work","primary":true},{"value":"babs@home.example.com","type":"home"}],"meta":{"resourceType":"User","created":"2010-01-23T04:56:22Z","location":"https://example.com/v2/Users/2819c223-7f76-453a-919d-413861904646"}}

filter (emails[(type eq "work" and value co "@example.com")] and active eq true) matches bjensen@example.com: true

SCIM group list:
{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":1,"startIndex":1,"itemsPerPage":1,"Resources":[{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"id":"5c8ee283-08c4-47b2-b29f-0571a5a335b8","displayName":"Tour Guides","members":[{"value":"2819c223-7f76-453a-919d-413861904646","$ref":"https://example.com/v2/Users/2819c223-7f76-453a-919d-413861904646","display":"Barbara Jensen","type":"User"}]}]}

EOF
diff -u "$TMP/expected-head.txt" "$TMP/example-head.txt" \
  || { echo "SMOKE FAIL: example SCIM output drifted"; fails=$((fails+1)); }
# The write-only password must never appear in public output.
grep -q "example-password-change-me" "$TMP/example.txt" \
  && { echo "SMOKE FAIL: write-only password leaked into example output"; fails=$((fails+1)); }
grep -Eq '^SAML AuthnRequest _[A-Za-z0-9_-]+ \(expires 1893456600\):$' "$TMP/example.txt" \
  || { echo "SMOKE FAIL: SAML AuthnRequest header shape"; cat "$TMP/example.txt"; fails=$((fails+1)); }
req_id="$(sed -n 's/^SAML AuthnRequest \(_[A-Za-z0-9_-]*\) .*/\1/p' "$TMP/example.txt")"
[ -n "$req_id" ] && grep -q "ID=\"$req_id\"" "$TMP/example.txt" \
  || { echo "SMOKE FAIL: SAML XML ID does not match header ID"; fails=$((fails+1)); }
grep -q 'Destination="https://idp.example.com/sso"' "$TMP/example.txt" \
  && grep -q 'AssertionConsumerServiceURL="https://app.example.com/saml/acs"' "$TMP/example.txt" \
  && grep -q 'AllowCreate="false"' "$TMP/example.txt" \
  || { echo "SMOKE FAIL: SAML AuthnRequest XML fields"; fails=$((fails+1)); }
grep -qx 'POST form field: SAMLRequest to https://idp.example.com/sso' "$TMP/example.txt" \
  || { echo "SMOKE FAIL: POST form line"; fails=$((fails+1)); }
grep -qx 'Response verification fails closed in this stage: XML Signature verification is not implemented, so no response is accepted for sign-in yet.' "$TMP/example.txt" \
  || { echo "SMOKE FAIL: fail-closed statement missing"; fails=$((fails+1)); }

# Replay-store example: first run records, second run in the
# same directory refuses the replay, a corrupt store file
# fails closed instead of restarting empty.
(cd "$TMP/pkg/examples/replay" && timeout 300 "$BLOOD_BIN" run) > "$TMP/replay1.txt" 2>&1
rc=$?
[ "$rc" -eq 0 ] || { echo "SMOKE FAIL: replay example exit $rc"; cat "$TMP/replay1.txt"; fails=$((fails+1)); }
grep -qx 'pending consumed once: true, second consume empty: true' "$TMP/replay1.txt" \
  && grep -qx 'first presentation recorded in saml-replay-store.example.txt' "$TMP/replay1.txt" \
  || { echo "SMOKE FAIL: replay example first run"; cat "$TMP/replay1.txt"; fails=$((fails+1)); }
(cd "$TMP/pkg/examples/replay" && timeout 300 "$BLOOD_BIN" run) > "$TMP/replay2.txt" 2>&1
rc=$?
[ "$rc" -eq 0 ] || { echo "SMOKE FAIL: replay example second exit $rc"; cat "$TMP/replay2.txt"; fails=$((fails+1)); }
grep -qx 'replay refused: assertion already recorded' "$TMP/replay2.txt" \
  || { echo "SMOKE FAIL: replay example second run"; cat "$TMP/replay2.txt"; fails=$((fails+1)); }
printf 'corrupt\n' > "$TMP/pkg/examples/replay/saml-replay-store.example.txt"
(cd "$TMP/pkg/examples/replay" && timeout 300 "$BLOOD_BIN" run) > "$TMP/replay3.txt" 2>&1
grep -q '^replay store refused (fail closed):' "$TMP/replay3.txt" \
  || { echo "SMOKE FAIL: replay example corrupt store"; cat "$TMP/replay3.txt"; fails=$((fails+1)); }
rm -f "$TMP/pkg/examples/replay/saml-replay-store.example.txt"

# Clean consumer: fresh package, path dependency on this library,
# README quick-start snippet (decode, filter, public encode) with a
# concrete request body, plus a malformed-filter refusal probe.
mkdir -p "$TMP/ws/consumer"
cp -r "$PWD" "$TMP/ws/bloodstack-sso"
cat > "$TMP/ws/workspace.blood" <<'EOF'
Workspace {
    members: ["consumer", "bloodstack-sso"]
    toolchain: "0.0.30"
}
EOF
cat > "$TMP/ws/consumer/package.blood" <<'EOF'
Package {
    name: "sso_consumer"
    version: "0.1.0"
    entry: "app.main"
    caps: [.Stdio, .Random]
    deps: [
        Dep { name: "bloodstack_sso", source: .Path { path: "../bloodstack-sso" }, caps: [.Random] }
    ]
}
EOF
cat > "$TMP/ws/consumer/main.blood" <<'EOF'
namespace app

pub fn main() needs { std.sys.Stdio } fails { std.sys.IoError } {
    let request_body = "{\"schemas\":[\"urn:ietf:params:scim:schemas:core:2.0:User\"],\"userName\":\"bjensen@example.com\",\"displayName\":\"Barbara Jensen\",\"active\":true,\"password\":\"example-password-change-me\",\"emails\":[{\"value\":\"bjensen@example.com\",\"type\":\"work\",\"primary\":true}]}"
    let user = match bloodstack_sso.scim_user_decode(request_body) {
        .Ok(v) => v,
        .Err(m) => {
            std.sys.Stdio.write_out("decode failed: ${m}\n")?
            return
        },
    }
    let filter = match bloodstack_sso.scim_filter_parse(
        "emails[type eq \"work\"] and active eq true") {
        .Ok(v) => v,
        .Err(m) => {
            std.sys.Stdio.write_out("filter failed: ${m}\n")?
            return
        },
    }
    if bloodstack_sso.scim_filter_matches_user(filter, user) {
        let body = match bloodstack_sso.scim_user_encode_public(user) {
            .Ok(v) => v,
            .Err(m) => {
                std.sys.Stdio.write_out("encode failed: ${m}\n")?
                return
            },
        }
        std.sys.Stdio.write_out("matched=true body=${body}\n")?
    } else {
        std.sys.Stdio.write_out("matched=false\n")?
    }
    let bad = bloodstack_sso.scim_filter_parse("emails[type eq")
    std.sys.Stdio.write_out("bad_filter_refused=${bad is .Err}\n")?
}
EOF
(cd "$TMP/ws/consumer" && timeout 300 "$BLOOD_BIN" run) > "$TMP/consumer.txt" 2>&1
rc=$?
[ "$rc" -eq 0 ] || { echo "SMOKE FAIL: consumer exit $rc"; cat "$TMP/consumer.txt"; fails=$((fails+1)); }
cat > "$TMP/expected-consumer.txt" <<'EOF'
matched=true body={"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"bjensen@example.com","displayName":"Barbara Jensen","active":true,"emails":[{"value":"bjensen@example.com","type":"work","primary":true}]}
bad_filter_refused=true
EOF
diff -u "$TMP/expected-consumer.txt" "$TMP/consumer.txt" \
  || { echo "SMOKE FAIL: consumer quick-start output"; fails=$((fails+1)); }
grep -q "example-password-change-me" "$TMP/consumer.txt" \
  && { echo "SMOKE FAIL: write-only password leaked into consumer output"; fails=$((fails+1)); }

echo "sso smoke: $fails failure(s)"
[ "$fails" -eq 0 ]
