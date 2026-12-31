# Ethical checklist — SSO/SAML local lane

Defensive work only. Checked for the replay-store,
double-unescape, and interop-documentation change:

- [x] Scope is this package (`bloodstack-sso`) only; the
      production verifier in `bloodstack-auth` was not read
      for modification, edited, or weakened.
- [x] No live IdP, tenant, account, or third-party system was
      contacted; all fixtures are synthetic `example.com`
      values already used by the suite.
- [x] No credentials, keys, session ids, or personal data in
      code, tests, examples, or docs; example keys are fixed
      synthetic hex, labelled as such.
- [x] Verification still fails closed: no response is
      accepted for sign-in by this package, and the new
      stores refuse (never evict, never restart empty) on
      full/corrupt state.
- [x] Attack-shaped inputs (double-encoding, replay, torn
      store files) are used only as refusal tests against
      this package's own parser and stores.
- [x] No bypass, downgrade, or silent fallback was added;
      interop gaps are documented as refusals in
      `docs/INTEROP.md`, not worked around.
- [x] Local only: no push, commit, tag, release, registry
      submission, or approval was performed or requested.
- [x] Claims are limited to what the suite and example runs
      actually executed; multi-host atomicity is explicitly
      not claimed for the reference stores.

## Differential continuation (store races / keys / metadata)

- [x] Scope stayed in this package; `bloodstack-auth` was
      not read for modification, edited, or weakened, and
      no c14n rendering or signature verification was added
      here.
- [x] Probes ran first in a `/tmp` copy against synthetic
      `example.com` fixtures; only confirmed refusals-that-
      weren't became fixes, each with a negative test.
- [x] Race coverage is sequential interleavings on one
      store plus the pinned snapshot-divergence limit;
      multi-process atomicity is explicitly not claimed.
- [x] Cursor key rotation is documented as a hard cutover
      (no key id); no fallback acceptance was added.
- [x] Local only: no push, commit, tag, release, registry
      submission, or approval.

## Differential continuation (SCIM key aliases / filter password)

- [x] Scope stayed in this package; `bloodstack-auth` was
      not read for modification, edited, or weakened.
- [x] Probes ran first in a `/tmp` copy against synthetic
      fixtures; only confirmed acceptances (whitespace/
      format/separator/fullwidth key spellings, the multibyte
      key trap, filterable password) became fixes, each with
      a negative test and a legitimate-shape test beside it.
- [x] SAML XML shapes probed in the same copy (multibyte
      text, duplicate expanded attributes, attribute
      normalization) were already refused or correct; no
      SAML change was made on speculation.
- [x] No bypass or silent fallback was added; refused
      spellings fail closed and legitimate multibyte /
      extension keys keep working.
- [x] Local only: no push, commit, tag, release, registry
      submission, or approval.
