# SAML interop gaps, stated plainly

This package is the SCIM provisioning library plus SAML
AuthnRequest generation, fail-closed response shape/profile
checks, and XML Signature verification against a caller-pinned
IdP key (`verify_saml_response_with_key`). The keyless
`verify_saml_response` always returns `Err`. The gaps below
are shapes this package refuses and work the caller still
owns. Nothing here is a silent fallback: every gap refuses
typed or fails closed, never downgrades.

## Canonicalization and signature shape

- Exclusive canonicalization without comments
  (`http://www.w3.org/2001/10/xml-exc-c14n#`) is the only
  accepted `CanonicalizationMethod` and the only accepted
  second transform, after enveloped-signature, in that order.
  An `InclusiveNamespaces` `PrefixList` child is accepted on
  either and honored. Inclusive c14n and `#WithComments` on
  either side refuse. An IdP configured for inclusive c14n
  will not interoperate until it is switched to exclusive.
- Canonicalization is rendered here (`xmldsig.blood`):
  visibly-utilized namespaces only, default-namespace
  undeclaration, attributes sorted by namespace URI then
  local name, mixed-content order preserved. Ancestor
  `xml:lang`/`xml:space` are not inherited at the apex, per
  exclusive c14n; an IdP signer that inherits them (inclusive
  behavior) will fail digest/signature verification and
  refuse, never silently pass.
- `xml:lang` and `xml:space` parse with bounded values (they
  are c14n-visible attributes); every other `xml:*` attribute,
  `xml:id` under any prefix, and binding the XML namespace to
  a foreign prefix or the default namespace refuse.
- The assertion itself must be signed; a response-only
  signature refuses. Exactly one `Reference`, naming exactly
  the enclosing element (`#<id>`, no `Type`, no URI variants:
  percent-encoded, xpointer, external, and padded spellings
  refuse). RSA/ECDSA with SHA-256/384/512 and SHA-256/384/512
  digests only; SHA-1, DSA, and HMAC methods refuse.
  `KeyInfo` is shape-checked and never trusted; the key is
  pinned by the caller (raw components, SPKI, or a pinned
  certificate whose key is extracted without chain
  validation), and `RetrievalMethod` (external key fetch)
  refuses. RSA below 2048 bits and EC curves other than
  P-256/P-384 refuse at key construction and at verify.

## Message and profile shape

- HTTP-POST binding only. The Redirect binding is not
  generated (it needs raw DEFLATE), and a Redirect query
  string fed to the POST parser fails as
  `unsupported_binding`. Signed AuthnRequests, single logout,
  and IdP metadata parsing/generation are not implemented;
  configure entity IDs and URLs out of band.
- SP-initiated only: both `InResponseTo` values (Response and
  `SubjectConfirmationData`) are required and must match the
  pending request, so IdP-initiated (unsolicited) responses
  refuse. `Destination` is required and, with `Recipient`,
  must byte-match the ACS URL exactly; trailing-slash, case,
  port, and percent-encoding variants refuse rather than
  normalize.
- Encrypted assertions, `EncryptedID`, and
  `EncryptedAttribute` refuse typed at any position.
- Conditions and subject-confirmation windows cap at 600
  seconds, clock skew at 120 seconds, pending-request
  lifetime at 60-900 seconds. IdPs issuing longer-lived
  assertions refuse; shorten the IdP assertion lifetime
  instead of widening these caps. Non-zero fractional seconds
  in timestamps refuse (`.000` is legal); zone offsets past
  +14:00 refuse.
- `OneTimeUse` and `ProxyRestriction` conditions, and a
  subject-confirmation `Address` restriction, refuse rather
  than being ignored. Audience restrictions use AND
  semantics with caps (8 restrictions, 32 audiences).
- The `NameID` format must equal the configured format
  exactly; absent format is `None`, never flattened to empty,
  and a mismatched `SPNameQualifier` refuses. Configure the
  format the IdP actually sends (emailAddress, persistent,
  transient, unspecified) rather than accepting any.
- Strict XML: no DTD, comments, CDATA, processing
  instructions, or entity expansion; namespace-URI binding,
  never local-name matching; duplicate IDs and duplicate
  expanded attributes refuse. Pretty-printed IdP output is
  fine; comment- or CDATA-bearing output is not.
- RelayState is an opaque token of at most 80 bytes
  (unreserved plus base64 marks; URL, path, fragment, query,
  whitespace, and percent-encoded shapes refuse). IdPs echo
  RelayState verbatim, so mint it with
  `saml_relay_state_from_entropy` and keep return URLs
  server-side; a RelayState carrying a return URL will not
  round-trip.
- Decoding happens exactly once per layer (form
  percent-decoding, base64, XML entities). Double-encoded
  values stay literal single-decoded text and then fail the
  exact-match comparisons; they are never decoded a second
  time into a pinned value. The
  `saml double unescape vectors decode exactly once` test
  pins this per layer.

## Caller-owned state: consume, replay, races

- Pending requests and replay keys are caller state.
  `replay.blood` ships reference in-memory stores
  (`saml_pending_store_put` / `saml_pending_store_consume`,
  `saml_replay_check_and_insert`) and a strict file form
  (`saml_replay_store_encode` / `saml_replay_store_decode`);
  `examples/replay` shows the file form under an exclusive
  lock with a durable write. Both are single-host references.
- Order matters: consume the pending record by
  browser-session hash atomically **before** verifying (a
  failed verify still burns it); check-and-insert the replay
  key atomically **after** a successful production
  verification and before creating the rotated session;
  insert nothing on a failed verify.
- Multi-host deployments must replace the reference stores
  with a shared database: unique constraint on the replay key
  (conflict = replay, no session) and atomic
  delete-and-return for the pending record. A per-process or
  per-host store behind a load balancer is a replay waiting
  for the second instance.
- Stores fail closed: a full store refuses instead of
  evicting unexpired entries, a torn or corrupt replay file
  refuses instead of restarting empty, and retention is
  bounded (replay expiry from `saml_replay_expires_at`, at
  most one day in the reference store). On a store error,
  refuse sign-in and alert; do not proceed without recording.

## Configuration and metadata shapes

- Entity IDs, the NameID format, and AuthnContext classes
  must be URIs with a real scheme: script, data, and
  local-file schemes, a bare colon, an empty remainder, and
  backslashes refuse at construction. Query-bearing entity
  IDs (Google-style `...?idpid=...`) and URN entity IDs stay
  legal. SAML metadata parsing/generation is still not
  implemented (see above); configure entity IDs and URLs
  out of band.
- ACS, SSO, form-action, profile, and SCIM reference URLs
  validate the host by grammar: a bracket host must be an
  IPv6 literal (zone ids and IPvFuture refuse), alternate
  IPv4 spellings (`0x7f.0.0.1`, `2130706433`, `127.1`,
  leading-zero octets) refuse, and plain `http` is
  loopback-exact (`localhost`, `127.0.0.1`, `[::1]`; an
  expanded loopback spelling refuses rather than being
  normalized). A query on the SSO URL is legal; on the ACS
  URL it refuses.
- SCIM `meta.lastModified` earlier than `meta.created`
  refuses on encode and decode (instants compared, offsets
  included).

## SCIM cursor keys and rotation

`scim_cursor_encode` / `scim_cursor_decode` mint MAC-bound
(keyed BLAKE3) pagination tokens bound to tenant, resource
type, and a caller-supplied scope naming the filter/sort;
key material must be 32-1024 bytes and tokens expire
within 24 hours at decode. There is no key id in the
token, so rotation is a hard cutover: a token minted under
the old key refuses under the new key. A caller that needs
an overlap window tries the new key, then the old key,
itself; there is no unsigned fallback either way. Encode
has no clock, so a token minted already expired or
over-long is refused at decode, never accepted.

## Not gaps

SCIM extension schemas are refused on decode rather than
dropped, and there is no OIDC/OAuth2/JWKS in this package;
that production path is `bloodstack-auth`. See the README
limits for the full list.
