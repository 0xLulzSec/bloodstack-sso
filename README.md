# bloodstack-sso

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
  pagination validation, `Error` with the registered `scimType`
  values, and `PatchOp` with add/remove/replace operations
  whose values are validated as JSON and carried verbatim, so
  extension attributes patch without a schema here.
- **SCIM filter language (RFC 7644 section 3.4.2.2).** A
  strict parser for attribute expressions (`eq`, `ne`, `co`,
  `sw`, `ew`, `gt`, `lt`, `ge`, `le`, `pr`), `and` / `or` /
  `not` with the RFC precedence, parentheses, value paths such
  as `emails[type eq "work" and value co "@example.com"]`,
  URN-qualified attribute paths, and string, number, boolean,
  and null comparison values. Filters re-encode to a canonical
  text form and evaluate over decoded users and groups with
  case-insensitive string comparison, any-value matching on
  multi-valued attributes, and `eq null` for absent
  attributes.
- **SAML 2.0 AuthnRequest (HTTP-POST binding).** Request
  generation with a 256-bit request ID, `ForceAuthn` /
  `IsPassive`, NameID policy, an auto-submit POST form with an
  80-byte-capped opaque RelayState, and a pending-request
  record to store server-side bound to the browser session.
- **SAML 2.0 response parsing, fail-closed.** A strict XML
  parser with no DTD, comments, CDATA, processing instructions,
  or entity expansion; structural response parsing; and the
  Web Browser SSO profile checks that do not need a signature:
  issuer pinning, Destination, InResponseTo against the
  pending request, bearer SubjectConfirmationData recipient
  and expiry, Conditions window, AudienceRestriction, status,
  and encrypted-assertion refusal.
- **XML Signature presence and shape checks.** A response
  carrying no signature is refused. Every present `Signature`
  must be structurally complete (SignedInfo, one Reference,
  DigestValue, SignatureValue), name allowlisted
  canonicalization, signature, and digest algorithms (SHA-1
  and HMAC methods are refused), reference the element that
  carries it, use only enveloped-signature and
  exclusive-canonicalization transforms, and carry base64
  digest and signature values. `saml_signature_presence`
  reports which scopes are signed.

## Limits, stated plainly

- **XML Signature verification is not implemented in this
  stage.** Canonicalization and cryptographic verification
  (XML-DSig) do not happen here, and the standard library
  crypto module offers no RSA or ECDSA verification for the
  signature algorithms IdPs use. Presence and shape checks are
  not verification: `verify_saml_response` runs every profile
  and presence check and then always returns `Err`, and
  `parse_saml_response_unverified` returns data that must
  never be trusted for sign-in. Do not build a login on this
  stage yet; it exists so request generation, response shape
  handling, and signature presence policy can be reviewed and
  tested before verification lands.
- The SAML HTTP-Redirect binding is not generated; it needs
  raw DEFLATE. The POST binding carries the same AuthnRequest
  without compression. Encrypted assertions are refused.
- SCIM covers the core User and Group schemas. Extension
  schema attributes are tolerated on decode and carried
  through PatchOp values, but they are not modelled as typed
  fields. The caller owns transport, client authentication,
  uniqueness checks, and storage semantics.
- Unaudited; review before use.

## Install

Vendor the package and add it as a path dependency in
`package.blood`, granting the `Random` capability, which SAML
request IDs draw from:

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
    entity_id: "https://app.example.com/saml",
    acs_url: "https://app.example.com/saml/acs",
    name_id_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
}
let idp = bloodstack_sso.SamlIdpConfig {
    entity_id: "https://idp.example.com/entity",
    sso_url: "https://idp.example.com/sso",
}
let request = bloodstack_sso.saml_begin_authn_request_random(
    sp, idp, now, 600, relay_state, false, false)??
let pending = bloodstack_sso.saml_pending_from_request(request)
// Serve request.post_form_html; on the ACS POST, verify once
// and discard pending. Verification fails closed in this
// stage (see Limits), so this refuses every response today.
let response = bloodstack_sso.verify_saml_response(
    response_xml, sp, idp, pending, now, 60)?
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
  presence policy, fail-closed verification.
- `main.blood` — runnable example. `tests.blood` — the suite.

## License

MIT. See `LICENSE`.
