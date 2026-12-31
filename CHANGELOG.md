# Changelog

All notable changes to this package are documented in this file.
The format follows Keep a Changelog, and versions follow semantic versioning.

## Unreleased

- Library shape for registry listing (bloodbank): removed `entry` from the
  library manifest, declared `caps: []` (smallest true set; see manifest),
  moved the example program to the `examples/` workspace member, and pinned
  the toolchain in `workspace.blood`.

## [0.1.0] - 2026-12-31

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

Tested with Blood toolchain 0.0.28.
