# bloodstack-sso

> **Production sign-in path: `bloodstack-auth`, not this package.**
> Cross-checked 2026-12-31: `bloodstack-auth` implements OIDC
> discovery/JWKS ID-token verification, refresh-token handling,
> WebAuthn, and SAML XML Signature verification against a pinned
> IdP key (`verify_saml_response_signed`). This package is the
> SCIM provisioning library plus SAML AuthnRequest generation and
> fail-closed response shape/profile checks, and -- since the
> P0 hardening lane -- its own XML Signature verification
> (`verify_saml_response_with_key`, pure Blood) against a
> caller-pinned IdP key. The keyless `verify_saml_response`
> still always returns `Err`. OIDC/JWKS stays in
> `bloodstack-auth`; do not duplicate it here.

Enterprise single sign-on and provisioning for Blood
applications: SCIM 2.0 user and group resources with the RFC
7644 filter language, and SAML 2.0 Web Browser SSO
service-provider messages. Pure Blood, no dependencies beyond
the standard library, and no network I/O of its own: the
package builds and validates every message, and the caller
moves bytes over HTTPS, authenticates the provisioning client,
stores state, and supplies the clock.

## What it covers

- **SCIM 2.0 resources (RFC 7643).** `ScimUser` and `ScimGroup`
  encode/decode with the core schema attributes: name,
  multi-valued emails, phone numbers, addresses, and groups,
  group members, and `meta`. Decoding refuses duplicate keys,
  wrong types, absent required attributes (`userName`,
  `displayName`), more than one primary value, malformed
  emails, and a `meta.resourceType` that disagrees with the
  resource. Encoding omits empty optional attributes and
  refuses anything the decoder would refuse, so resources
  round-trip byte for byte. The write-only `password`
  attribute is stripped by `scim_user_encode_public`.
- **SCIM protocol messages (RFC 7644).** `ListResponse` with
  pagination validation (the page must lie inside
  `totalResults`, `startIndex` is capped, `itemsPerPage: 0`
  carries no resources; `meta.version` must be a well-formed
  entity-tag), `Error` with the registered `scimType`
  values, and `PatchOp` with add/remove/replace operations
  whose values are validated as JSON and carried verbatim, so
  extension attributes patch without a schema here. Patch paths
  are parsed and validated: readOnly roots (`id`, `meta`,
  `groups`, `schemas`) and `password` are refused as roots,
  sub-attributes, value-path tails, and value-filter
  attributes, at every path segment (spelling variants such as
  `groups ` or `groups/admins` are malformed, not roots);
  pathless values get the same key check, with extension-URN
  keys allowed only when they name no core attribute;
  readOnly/`password` keys nested at any depth of a patch value
  and value type confusion on known attributes (`active:
  "false"`) are refused, under whitespace/control/format-char,
  separator, fullwidth, and extension-URN spellings of the
  refused name as well (`password\n`, `x-password`,
  `urn:evil:User:groups;`); duplicate JSON keys (including case
  variants, since SCIM attribute names are case-insensitive)
  are refused at every level of the value and of `ListResponse`
  resources, which also never carry a `password` key; unknown
  keys in protocol messages are refused. Duplicate group
  members, self-membership, duplicate group/email values,
  multi-`@` emails, duplicate schema URNs, and Unicode-space
  identity spellings are refused. Attribute-name lookup is case-insensitive, so a
  known field is never silently dropped for its casing.
- **SCIM filter language (RFC 7644 section 3.4.2.2).** A
  strict parser for attribute expressions (`eq`, `ne`, `co`,
  `sw`, `ew`, `gt`, `lt`, `ge`, `le`, `pr`), `and` / `or` /
  `not` with the RFC precedence, parentheses, value paths such
  as `emails[type eq "work" and value co "@example.com"]`,
  core-schema URN-qualified attribute paths (a foreign or
  other-resource schema URN never addresses a core attribute),
  and string, number, boolean,
  and null comparison values. Filters re-encode to a canonical
  text form and evaluate over decoded users and groups with
  case-insensitive string comparison, any-value matching on
  multi-valued attributes, chronological `meta.created` /
  `meta.lastModified` comparison, and `eq null` for absent
  attributes. Number comparisons never coerce string
  identities, type-mismatched `ne` matches nothing, cyclic
  hand-built filter graphs are refused, and the write-only
  `password` attribute is not filterable in any spelling
  (parsed or hand-built), so it cannot act as an enumeration
  oracle.
- **SCIM cursor pagination tokens.** `scim_cursor_encode` /
  `scim_cursor_decode` mint MAC-bound (keyed BLAKE3) opaque
  `nextCursor` / `previousCursor` tokens bound to tenant,
  resource type, and a caller-supplied scope naming the
  filter/sort, so a cursor cannot be edited, replayed
  across tenants or queries, or used past 24 hours. Key
  material is a server secret of 32-1024 bytes; there is no
  key id in the token, so rotation is a hard cutover (a
  caller needing an overlap window tries both keys itself).
- **SAML 2.0 AuthnRequest (HTTP-POST binding).** Request
  generation with a 256-bit request ID, `ForceAuthn` /
  `IsPassive` (never both), NameID policy, an auto-submit POST
  form with an 80-byte-capped opaque RelayState (an opaque-token
  charset only: whitespace, percent-encoding, scheme, fragment,
  and `//` shapes are refused; `saml_relay_state_from_entropy`
  mints one), and a pending-request record bound to tenant, IdP, SP,
  ACS, and the pre-login browser session (by SHA-256 hash,
  `saml_browser_session_hash`), with a 60-900 second lifetime, a
  generated-form request ID (`_` + 43 base64url characters), and a
  versioned store form (`saml_pending_to_store` /
  `saml_pending_from_store`) that refuses tampered rehydration.
  Consume the record atomically by browser-session hash before
  verifying; a failed verify still burns it.
- **SAML 2.0 response parsing, fail-closed.** A strict XML
  parser with no DTD, comments, CDATA, processing instructions,
  or entity expansion, namespace-URI binding (element matching
  is never by local name alone, including `Audience` and
  `AuthnContextClassRef`), strict QNames, attribute-value and
  line-ending normalization, duplicate expanded-attribute and
  duplicate/malformed-ID refusal (including `xml:id` under any
  prefix bound to the XML namespace, which no other prefix or
  the default namespace may bind), namespaced shadows of
  security attributes, identity leaves and attribute values
  refused with edge whitespace (ASCII or Unicode), a total
  element budget, and a strict XML 1.0/UTF-8 declaration
  (pseudo-attributes once, in order); structural response
  parsing with child-element allowlists and schema sequence
  order at every level, `Assertion`/`Signature` refused outside
  their one schema position (no nesting in `StatusMessage` or
  `ds:KeyInfo`), `NameID` qualifier scoping, non-entity Issuer
  formats, case-variant duplicate attribute names, and
  non-string `xsi:type` values refused; and the Web Browser SSO profile
  checks that do not need a signature: issuer pinning,
  Destination and Recipient as exact byte matches against the ACS
  URL (no normalization), both InResponseTo values present and
  constant-time matched, presented RelayState as an `Option`
  (absent, empty, and token are three states) and the browser
  session hash matched against a validated, tenant-bound pending
  request, bearer subject-confirmation recipient and expiry (an
  `Address` restriction is refused rather than ignored, as is an
  expired `SessionNotOnOrAfter`), Conditions and
  subject-confirmation windows capped at 600 seconds, clock skew
  capped at 120 seconds, non-zero fractional seconds refused,
  AudienceRestriction AND semantics with restriction/audience
  caps, IssueInstant freshness bounded by the pending request,
  ForceAuthn honoured against AuthnInstant, NameID format and
  qualifiers (exposed as `Option` fields; absent never flattened
  to empty), status (Success with a sub-status is refused),
  `xml:lang`/`xml:space` accepted with bounded values and every
  other `xml:*` refused typed, and encrypted
  assertion/ID/attribute refusal at any position. The ACS POST
  body splits strictly (`parse_saml_acs_post`): exactly one
  `SAMLResponse`, at most one `RelayState`, duplicates and unknown
  fields refused, body capped before decoding; a Redirect-binding
  query string fed to the POST parser fails as
  `unsupported_binding`. Error messages never reflect attacker
  substrings.
  refusal. `AllowCreate` defaults to `false`;
  `saml_authn_request_xml_with_options` can opt in and request an
  AuthnContext class (e.g. MFA), and
  `verify_saml_response_with_context` enforces that class on the
  response so it cannot be silently downgraded.
- **XML Signature presence and shape checks.** A response
  carrying no signature is refused. Every present `Signature`
  must be structurally complete (SignedInfo, one Reference,
  DigestValue, SignatureValue), name allowlisted
  canonicalization (exclusive only), signature, and digest
  algorithms (SHA-1, DSA, and HMAC methods are refused), the
  assertion itself must be signed, the Reference must name
  exactly the element that carries it (no `Type` attribute),
  SignedInfo must be exactly canonicalization, method, and
  Reference in order with no extra children anywhere in the
  signature, transforms must be exactly enveloped-signature
  then exclusive-canonicalization (an `InclusiveNamespaces`
  `PrefixList` child is the one allowed transform/
  canonicalization child), and digest/signature values must be
  base64 of the length their algorithms require.
  `saml_signature_presence` reports which scopes are signed.
- **SAML XML Signature verification, pinned key.**
  `verify_saml_response_with_key` (and the `_and_context`
  variant) runs every profile check plus real XML-DSig
  verification in pure Blood (`xmldsig.blood`): exclusive
  canonicalization with `InclusiveNamespaces` support,
  enveloped-signature transform, SHA-256/384/512 digests, and
  RSA PKCS#1 v1.5 (2048-4096 bit) / ECDSA P-256 / P-384
  signature verification. Pin the IdP key with
  `saml_idp_key_rsa`, `saml_idp_key_ec_p256`/`_p384`,
  `saml_idp_key_from_spki_b64`, or
  `saml_idp_key_from_certificate_b64` (key extraction from a
  pinned certificate; no chain validation -- the pin is the
  trust anchor). The assertion signature must verify, a
  response signature must verify when present, and no
  `Signature` element in the document goes unverified.
  `KeyInfo` is never trusted or fetched.

## Limits, stated plainly

- **Verification needs the pinned-key entry point.**
  `verify_saml_response` has no trust anchor, runs every
  profile and presence check, and then always returns `Err`;
  `parse_saml_response_unverified` returns data that must
  never be trusted for sign-in. Sign-in goes through
  `verify_saml_response_with_key` only. The verifier is pure
  Blood (the standard library offers no RSA/ECDSA verify),
  is not constant-time (it runs on public data only), accepts
  exclusive c14n without comments only, and refuses SHA-1,
  DSA, HMAC, RSA below 2048 bits, and EC curves other than
  P-256/P-384. Certificate pinning extracts the key without
  chain/expiry/name validation; rotation and expiry policy
  are the caller's.
- The SAML HTTP-Redirect binding is not generated; it needs
  raw DEFLATE. The POST binding carries the same AuthnRequest
  without compression. Encrypted assertions are refused.
- SCIM covers the core User and Group schemas. Extension
  schema attributes are not modelled and are refused on decode
  rather than silently dropped; PatchOp values are carried
  verbatim after path/readOnly/duplicate-key validation. The
  caller owns transport, client authentication, tenant stamping,
  uniqueness checks, and storage semantics. There is no OIDC,
  OAuth2, JWKS, or refresh-token support in this package; that
  production path is `bloodstack-auth` (see the banner above).
  Replay defence belongs to the caller store; this package
  supplies the material and protocol:
  `saml_replay_key` (SHA-256 over issuer, SP entity, assertion ID)
  and `saml_replay_expires_at`. Consume the pending record by
  browser-session hash atomically before verify, check-and-insert
  the replay key atomically after a successful production
  verification and before creating the (rotated) session, retain
  it until its expiry, insert nothing on a failed verify, and
  share the store across instances -- a per-process cache behind a
  load balancer is a replay waiting for the second instance.
  `replay.blood` ships reference in-memory stores for both
  halves (pending consume and replay check-and-insert, with a
  strict file form) and `examples/replay` runs the file form
  under an exclusive lock; both are single-host references,
  and `docs/INTEROP.md` lists the interop gaps (exclusive
  c14n only, POST binding only, encrypted assertions refused,
  window/RelayState caps) as refusals, not fallbacks.
  Encrypted assertions, the Redirect binding, single logout, and
  signed AuthnRequests are non-goals; AuthnRequests use unsigned
  HTTP-POST.
- Unaudited; review before use.

## Install

No release tag exists yet for this package (local development version 0.1.0), so there is no pinned `blood pkg add github:…@vX.Y.Z` install to copy today. Clone the repository next to your project and vendor it as a path dependency in `package.blood`, granting the `Random` capability, which SAML request IDs draw from:

```blood
Package {
    name: "my_app"
    version: "0.1.0"
    caps: [.Stdio, .Random, .Net, .Clock]
    deps: [
        Dep { name: "bloodstack_sso", source: .Path { path: "../bloodstack-sso" }, caps: [.Random] }
    ]
}
```

Path dependencies must be workspace members: put a `workspace.blood`
at the common ancestor of your project and the clone, declaring both
(a bare `../bloodstack-sso` path dependency without it is refused by the
toolchain):

```blood
Workspace {
    members: ["app", "bloodstack-sso"]
    toolchain: "0.0.28"
}
```

That is, `app/` (your project; replace `app` with its directory name)
sits next to `bloodstack-sso/` under that ancestor, and the `Dep` above goes in
`app/package.blood`. If your layout differs, adjust the member names
and the `Dep` path together so both still resolve to workspace members.


## Quick start

Provisioning: decode a create-user request, store the user,
and answer with the public encoding. Serve SCIM over HTTPS
with the `application/scim+json` content type
(`bloodstack_sso.SCIM_CONTENT_TYPE`) and authenticate the
provisioning client before trusting any of it.

```blood
// Each call returns Result<_, str>; match on it and answer the
// client with scim_error_encode on Err. The ? below is
// shorthand for that handling.
let user = bloodstack_sso.scim_user_decode(request_body)?
let filter = bloodstack_sso.scim_filter_parse(
    "emails[type eq \"work\"] and active eq true")?
if bloodstack_sso.scim_filter_matches_user(filter, user) {
    let body = bloodstack_sso.scim_user_encode_public(user)?
}
```

SAML: begin SP-initiated SSO, store the pending request
server-side bound to the browser session, serve the POST form,
and match the response against the pending record exactly
once.

```blood
let sp = bloodstack_sso.SamlSpConfig {
    tenant_id: "tenant-a",
    entity_id: "https://app.example.com/saml",
    acs_url: "https://app.example.com/saml/acs",
    name_id_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
}
let idp = bloodstack_sso.SamlIdpConfig {
    entity_id: "https://idp.example.com/entity",
    sso_url: "https://idp.example.com/sso",
}
let session_hash = bloodstack_sso.saml_browser_session_hash(
    pre_login_session_id)?
let request = bloodstack_sso.saml_begin_authn_request_random(
    sp, idp, now, 600, relay_state, session_hash, false, false)??
let pending = bloodstack_sso.saml_pending_from_request(request)
// Serve request.post_form_html; store pending keyed by
// session_hash. On the ACS POST, split the body with
// parse_saml_acs_post, consume pending atomically by
// session_hash, then verify once against the pinned IdP key
// (from IdP metadata, configured out of band).
let idp_key = bloodstack_sso.saml_idp_key_from_certificate_b64(
    idp_signing_cert_b64)?
let response = bloodstack_sso.verify_saml_response_with_key(
    response_xml, sp, idp, idp_key, pending,
    presented_relay_state, session_hash, now, 60)?
```

`now` is Unix seconds from the caller's clock. Functions that
draw randomness declare `needs { std.sys.Random }` and can fail
with `std.os.Errno`; everything else returns `Result<_, str>`
and performs no I/O, which keeps the whole flow deterministic
under test.

A complete runnable walkthrough lives in `main.blood`
(`blood run`) and is explained in `examples/README.md`.

## Layout

- `core.blood` — encoding primitives, URL validation, strict
  JSON object access.
- `scim.blood` — User/Group resources, ListResponse, Error,
  PatchOp.
- `filter.blood` — filter parser, canonical form, evaluator.
- `saml.blood` — ISO 8601 timestamps, strict XML parser,
  AuthnRequest generation, response parsing, signature
  presence policy, profile verification.
- `xmldsig.blood` — exclusive canonicalization, enveloped
  transform, SHA-2 digests, pure-Blood RSA/ECDSA verification,
  pinned-key constructors (raw, SPKI, certificate).
- `replay.blood` — reference pending-consume and replay
  stores (in-memory, strict file form, fail-closed).
- `docs/INTEROP.md` — SAML interop gaps stated as refusals.
- `main.blood` — runnable example. `tests.blood` — the suite.

## License

MIT. See `LICENSE`.
