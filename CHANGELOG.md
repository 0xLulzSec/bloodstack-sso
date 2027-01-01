# Changelog

All notable changes to this package are documented in this file.
The format follows Keep a Changelog, and versions follow semantic versioning.

## [Unreleased]

### Added

- SAML XML Signature verification in pure Blood (`xmldsig.blood`):
  exclusive canonicalization with `InclusiveNamespaces` support,
  enveloped-signature transform, SHA-256/384/512 digests, RSA
  PKCS#1 v1.5 (2048-4096 bit) and ECDSA P-256/P-384 verification
  against a caller-pinned IdP key via
  `verify_saml_response_with_key` /
  `verify_saml_response_with_key_and_context`. Pinned-key
  constructors: `saml_idp_key_rsa`, `saml_idp_key_ec_p256`,
  `saml_idp_key_ec_p384`, `saml_idp_key_from_spki_b64`,
  `saml_idp_key_from_certificate_b64`. `XmlNode` gains ordered
  `text_segments` (mixed-content order for canonicalization).
  The keyless `verify_saml_response` still always returns `Err`.

## [0.1.2] - 2027-01-01

### Changed

- Workspace toolchain pin moved from Blood 0.0.28 to Blood 0.0.29; package patch version bumped for the 0.0.29 retest. SHA256SUMS regenerated (workflow file excluded; it is landed separately).

## [0.1.1] - 2027-01-01

### Added

- NOTICE file with copyright and license attribution, added after the v0.1.0 tag; patch release so the tagged tree carries it.


## [0.1.0] - 2027-01-01

- Audit fixes: SAML ECDSA `SignatureMethod` allowlist uses the
  assigned `2001/04/xmldsig-more#ecdsa-*` URIs (the
  `2009/xmldsig11#ecdsa-*` spellings refuse); the non-base64
  `SignatureValue` test carries `Transforms` so it reaches the
  check it names; SCIM PatchOp readOnly/password refusal covers
  URN-qualified paths and nested alias keys, and duplicate-key
  identity is canonical (case variants and plain vs
  core-URN-qualified spellings of one attribute refuse) at
  every decoded object level.

### Added

- Reference one-time stores for the ACS protocol
  (`replay.blood`, defensive, local): pending-request
  put/consume-once by browser-session hash (no overwrite of a
  live record, expired records burned by consume) and replay
  check-and-insert with a strict file form
  (`saml_replay_store_encode` / `saml_replay_store_decode`).
  Both fail closed: malformed keys, already-expired inserts,
  retention past one day, a full store (never evict
  unexpired), and a torn/corrupt store file (never restart
  empty) all refuse. `examples/replay` runs the file form
  under an exclusive lock with a durable write (first run
  records, second refuses the replay); single-host reference
  only, multi-host needs a shared database unique constraint
  plus atomic delete-and-return. Double-unescape vectors pin
  decode-exactly-once per layer (XML entities, form
  percent-decoding, base64): double-encoded identity,
  issuer, audience, Destination/Recipient, format, status,
  InResponseTo, Reference URI, RelayState, and field names
  stay literal and fail the exact-match checks.
  `docs/INTEROP.md` documents the interop gaps (exclusive
  c14n only, no c14n rendering here, POST binding only,
  encrypted assertion/ID/attribute refusal, window and
  RelayState caps, caller-owned consume/replay races).
  Suite 57/57.

### Security

- Differential continuation (store races, key constructors
  and rotation, metadata, interop without c14n/auth):
  bracket URL hosts are validated as IPv6 literals by
  grammar (`[not-an-ip]`, `[]`, IPvFuture, zone ids, and
  bracketed IPv4 refuse; alternate IPv4 spellings such as
  `0x7f.0.0.1`, `2130706433`, and `127.000.0.1` refuse as
  hosts); entity IDs, NameID formats, and AuthnContext
  classes must carry a real URI scheme (script/data/file
  schemes, a bare colon, and backslashes refuse, while
  query-bearing and URN entity IDs stay legal); the replay
  store encode enforces the same invariants as decode
  (capacity, duplicate live keys, one-day retention) so a
  hand-built store cannot write a file its decoder refuses,
  duplicate pending records burn and refuse on consume,
  store clocks are bounded above as well as below and
  pruning on a malformed clock drops nothing, and the
  store file expiry is canonical decimal; SCIM
  `meta.lastModified` before `meta.created` refuses. The
  previously untested SCIM cursor tokens
  (`scim_cursor_encode` / `scim_cursor_decode`) now have
  key-bound, rotation, tamper, binding, and lifetime
  refusal tests: rotation is a hard cutover (no key id),
  documented in `docs/INTEROP.md`.

- Differential continuation (SCIM key aliases, filter
  password): the refused-key scan trimmed only space/tab and
  split only on `./\:`, so `password\n`, `password\u{a0}`,
  `password;`, `x-password`, a fullwidth spelling, and an
  extension-URN key ending `groups\n` rode through patch
  values and `ListResponse` resources verbatim; segment
  splitting also sliced keys byte by byte, trapping on the
  UTF-8 boundary for any multibyte nested key (a legitimate
  `café` extension key included). Key segments are now
  sliced between ASCII separators and canonicalized
  (whitespace/control/format characters stripped, fullwidth
  and long-s folded) for refused, core-alias, and duplicate
  comparison, and extension-URN final segments are judged
  canonically. The write-only `password` attribute is no
  longer filterable: `password eq null` / `not (password
  pr)` previously matched every user because the evaluator
  document omits it; the parser and hand-built graph check
  both refuse it now. Suite 66/66, ci-smoke 0 failures.

- Luna wave5 SAML atomic protocol (Y08/Y09, defensive, local):
  pending records are bound to the pre-login browser session by
  hash and carry `created_at`/`force_authn`, lifetimes are
  60-900s, request IDs must be in generated form, and a versioned
  store form refuses tampered rehydration. Verify takes the
  presented RelayState as an `Option` (absent/empty/token) plus
  the browser-session hash; `verify_saml_response_with_relay_state`
  is removed. Conditions/subject windows cap at 600s, clock skew
  at 120s, IssueInstant must not predate the pending request, and
  ForceAuthn requires a fresh AuthnInstant. Audience caps
  (8 restrictions, 32 audiences, 512 bytes), exact
  Destination/Recipient matching, both InResponseTo values
  required, signature shape checked before profile semantics, and
  error messages no longer reflect attacker substrings.
  `SamlResponse` optional fields are now `Option` (absent is not
  empty) and NameID qualifiers are exposed and checked.
  `xml:lang`/`xml:space` parse with bounded values; other `xml:*`
  refuse typed. Encrypted ID/attribute refuse at any position.
  New `parse_saml_acs_post` (duplicate/unknown fields refused,
  body capped before decode), Redirect query input fails as
  `unsupported_binding`, and `saml_replay_key` /
  `saml_replay_expires_at` supply the caller's atomic replay
  store. Breaking: begin/verify signatures, pending/response
  fields. Suite 54/54.

### Security

- Ethical-hacking checklist review (defensive, local): a
  sub-status with missing/empty `Value` or deeper nesting no
  longer reads as clean Success, `SessionNotOnOrAfter` is capped
  at the 8h AuthnInstant horizon, RelayState URL-path shapes
  (`/admin`, `../admin`, `.`, `a/../b`) are refused,
  `verify_saml_response_with_context` enforces an expected
  AuthnContextClassRef (no silent MFA downgrade), X509Data
  children are allowlisted with strict-base64 certificate text,
  and unknown attributes on core SAML elements are refused.
  AudienceRestriction AND semantics and exclusive-c14n-only
  policy re-verified by probe. Suite 43/43.

- Differential review round 3: `xml:base` refused (fragment
  Reference rebasing), KeyInfo children allowlisted with
  `RetrievalMethod` (external key fetch) refused, non-whitespace
  text in element-only containers refused, non-zero fractional
  seconds in SAML timestamps refused (truncation made a future
  NotBefore cover now; `.000` stays legal), zone offsets past
  +14:00 refused, one UTF-8 BOM accepted as an encoding
  signature, identity format characters (zero-width, bidi,
  C1, tag/variation-selector) refused anywhere in identity
  leaves, Audience, attribute names/values, and SessionIndex,
  unknown Attribute `NameFormat` refused, Success carrying a
  sub-status refused, and `SessionNotOnOrAfter` /
  SubjectConfirmationData `Address` no longer ignored (new
  `SamlResponse` fields `session_not_on_or_after` /
  `subject_address`; an Address restriction fails the profile
  check, an expired session bound is refused). Comment, CDATA,
  processing-instruction, DOCTYPE/entity-expansion smuggling
  and Reference URI variants were probed and already refused
  by exact-match policy. SCIM: filter number comparisons no
  longer coerce string identities through f64
  (`externalId eq 9007199254740993` matched `...992`),
  type-mismatched `ne` matches nothing, `meta.created` /
  `meta.lastModified` compare chronologically across zone
  offsets, `name`/`meta`/`addresses` presence and `schemas`
  evaluate, and cyclic or dangling hand-built filter graphs
  are refused instead of overflowing the stack (evaluation and
  canonical rendering). ListResponse pages must lie inside
  `totalResults`, `itemsPerPage: 0` cannot carry resources,
  and `startIndex` is capped. `meta.version` must be a
  well-formed entity-tag (quoted, optionally weak); bare,
  wildcard, list, and CR/LF-bearing versions are refused.
  Suite 42/42.

- Differential review round 2: SAML wrapping by position
  (`Assertion`/`Signature` nested in `StatusMessage`/`ds:KeyInfo`
  refused), `xml:id` via an alias prefix bound to the XML
  namespace and binding that namespace to any other prefix or
  the default refused, namespaced security-attribute shadows,
  schema child order, `NameQualifier`/`SPNameQualifier`/
  `SPProvidedID` scoping, non-entity Issuer `Format`, attribute
  value edge whitespace, case-variant duplicate attribute
  names, non-string `xsi:type`, duplicate/out-of-order XML
  declaration pseudo-attributes, and U+FFFE/U+FFFF refused.
  RelayState is now an opaque-token charset (leading-space,
  percent-encoded, fragment/query, and `//` smuggling refused).
  SCIM: patch path spelling variants (`groups `, `groups/x`),
  refused names at deeper path segments, foreign-URN/dotted/
  padded pathless keys (extension URNs naming a core attribute
  refused), readOnly/`password` keys nested in patch values,
  patch value type confusion, `ListResponse` nested duplicate
  keys and carried `password`, duplicate members/groups/emails,
  group self-membership, multi-`@` emails, duplicate schema
  URNs, Unicode-space identities, and percent-encoded
  protocol-relative `$ref`/`meta.location` refused. Suite 33/33.

- Differential review (independent cross-check): foreign-namespace
  `Audience`/`AuthnContextClassRef` and stray children in
  `AudienceRestriction`/`AuthnContext`/`SubjectConfirmationData`
  refused; empty/malformed element IDs and `xml:id` shadows
  refused; QName/attribute-separator/`&#X`/`]]>`/literal-control
  parser differentials closed with XML normalization; identity
  edge-whitespace and `xsi:nil` values refused; signature
  children/order/`Reference@Type`/digest-and-signature lengths
  enforced; pending records bound to IdP/SP/ACS as well as tenant
  (new fields on `SamlAuthnRequest`/`SamlPendingRequest`,
  `SamlSignatureInfo` gained value lengths), RelayState URL
  shapes refused with a generator helper, `ForceAuthn`+`IsPassive`
  refused, pending expiry boundary exclusive. SCIM: case-variant
  duplicate keys refused and known-field lookup case-insensitive
  (no silent drop), PatchOp readOnly/`password` refused as
  sub-attribute/value-path tail/value-filter attribute, only core
  schema URNs qualify filter/patch paths and a Group path never
  matches a User, unknown protocol-message keys refused,
  identity-field controls/edge space refused. Suite 30/30.

- Cross-check verdict documented: production SAML/OIDC sign-in is
  `bloodstack-auth` (signed SAML verification, OIDC/JWKS); this
  package stays SCIM + fail-closed SAML shape/profile checks.
- SAML: namespace-URI binding with child allowlists, duplicate
  expanded-attribute/ID/attribute refusal, total XML element
  budget, strict XML declaration, AudienceRestriction AND
  semantics, validated tenant-bound pending records, constant-time
  InResponseTo/RelayState (`verify_saml_response_with_relay_state`),
  IssueInstant/AuthnInstant freshness, one-hour Conditions cap,
  NameID-format check, assertion-signature requirement, exact
  Reference and transform order, exclusive-c14n only,
  `AllowCreate` default `false` with an options builder for
  AuthnContext requests. `SamlSpConfig`/`SamlPendingRequest`/
  `SamlAuthnRequest` gained `tenant_id`; `SamlResponse` gained
  `assertion_issue_instant` and `audience_restrictions`;
  `XmlNode` gained namespace fields.
- SCIM: server-stamped `tenant_id` on User/Group with
  tenant-scoped keys and filter evaluation; client decode
  refusing readOnly `id`/`meta`/`groups`; unknown attributes
  refused instead of dropped; PatchOp path parsing with
  readOnly/`password` refusal and recursive duplicate-key
  checks; safe `$ref`/`meta.location` (secure URL or same-origin
  path only); default user encoding strips the password, with
  `scim_user_encode_with_password_for_storage` as the explicit
  storage variant.

- Library shape for registry listing (bloodbank): removed `entry` from the
  library manifest, declared `caps: []` (smallest true set; see manifest),
  moved the example program to the `examples/` workspace member, and pinned
  the toolchain in `workspace.blood`.

### Added

- SCIM 2.0 User and Group resource encode/decode (RFC 7643 core
  schema) with strict type, duplicate-key, required-attribute,
  and primary-value validation, plus a public user encoding
  that strips the write-only password attribute.
- SCIM ListResponse, Error, and PatchOp messages (RFC 7644).
- SCIM filter parser (RFC 7644 section 3.4.2.2) with canonical
  re-encoding and evaluation over decoded users and groups.
- SAML 2.0 AuthnRequest generation for the HTTP-POST binding
  with pending-request records and RelayState handling.
- SAML 2.0 response structural parsing over a strict XML
  parser, Web Browser SSO profile checks, and XML Signature
  presence and shape policy. Signature verification is not
  implemented in this stage and response verification fails
  closed; see the README limits.

### Honest limits

- XML Signature verification is not implemented: canonicalization
  and cryptographic verification do not happen here,
  `verify_saml_response` always returns `Err` after its profile
  and presence checks, and unverified parse output must never be
  trusted for sign-in. Do not build a login on this stage yet.
  POST binding only (no HTTP-Redirect), encrypted assertions
  refused, SCIM core User/Group only; transport, client
  authentication, tenant stamping, uniqueness, and storage are
  the caller's, and the replay stores are single-host references.
  Unaudited; review before use.

Tested with Blood toolchain 0.0.28.
