# Security Policy

`bloodstack-sso` (`bloodstack_sso`) — SCIM 2.0 provisioning resources and filters, and SAML 2.0 Web Browser SSO message handling for Blood applications.

This package follows the
[Bloodstack umbrella security policy](https://github.com/0xLulzSec/bloodstack/blob/main/SECURITY.md).
Where this file is stricter, this file wins for this package.

Blood is early pre-alpha, and this package inherits that reality.
This package uses no TLS; nothing here is audited or certified.
Its SAML signature verification runs only against a caller-pinned
IdP key (see below); the keyless path always returns `Err`.
Do not treat a green test or lint result from this package as a
security audit of your own code.

## Reporting a vulnerability

**Do not open a public issue for a security vulnerability.**

Report it privately through GitHub private vulnerability reporting
for this repository:
<https://github.com/0xLulzSec/bloodstack-sso/security/advisories/new>
or by email to <anonymous@rebirth666.com>.

A useful report includes:

- the package name and exact version, and the Blood toolchain version
  (`blood --version`);
- the affected component and the security property that fails;
- a minimal reproduction: code, configuration, and steps;
- the impact you observed, and the conditions needed to trigger it.

Please do not include real credentials, tokens, or private data from
third parties. Redact secrets and use synthetic values.

## Responsible disclosure

- Coordinated-disclosure window: **90 days** from the private report,
  or until a fix is released, whichever comes first. If a fix needs
  longer, maintainers will say so in the private thread and agree a
  new date with the reporter.
- Do not access, modify, or exfiltrate data that is not yours while
  testing. Test against your own installation and your own data.
- Do not run denial-of-service tests against infrastructure you do
  not own.
- Good-faith reporters are credited in the advisory and changelog,
  unless they ask not to be named.
- There is currently **no paid bug-bounty program**.

## What to expect from maintainers

Targets for an independently maintained project, not an SLA:

| Step | Target |
|---|---|
| Acknowledge a private report | within 7 days |
| Confirm or dispute the issue, with reasoning | within 14 days |
| Fix released, or a dated plan shared with the reporter | within 90 days |
| Public advisory with the fix | together with the fixed release |

## Supported versions

| Scope | Supported |
|---|---|
| This package | The **latest released version**, on the Blood toolchain version stated in its release notes. |
| Older releases | **Not supported.** Security fixes land in a new release; upgrade to the latest. |
| Unreleased branches and forks | Not supported. |
| Before the first tag | Only the current `main`; no version is labeled shipped. |
| Blood itself | Upstream — report toolchain vulnerabilities to the Blood project. |

## Declared surface

- Capabilities (`caps`): none (`caps: []`) — request-ID generation declares
  `needs { std.sys.Random }` at the function level for the caller
  to grant
- FFI / native bridges: none
- Dependencies: none (`deps: []`)
- External services / data leaving the machine: none of its own — SCIM resources/filters and SAML messages are
  values the caller transports to/from its IdP and provisioning
  endpoints over the caller's TLS

**Log in only through `verify_saml_response_with_key`.**
XML Signature verification (exclusive c14n, enveloped transform,
SHA-2 digests, RSA PKCS#1 v1.5 / ECDSA P-256/P-384 in pure Blood)
runs against a caller-pinned IdP key; `KeyInfo` in the message is
never trusted. The keyless `verify_saml_response` always returns
`Err`, and data from `parse_saml_response_unverified` must never
be trusted for sign-in. Certificate pinning extracts the key
without chain/expiry/name validation -- the pin is the trust
anchor and rotation is the caller's job. The verifier is not
constant-time and runs on public data only. SCIM
provisioning endpoints built on this package still need the caller's
authentication, authorization, and tenant isolation on every
operation — a well-formed SCIM resource is not an authorized one.

Anything beyond this declared surface is a defect; report it as above.

## Scope

In scope: this package's code and its published release artifacts.
Out of scope: the Blood toolchain itself (report upstream),
third-party services this package merely connects to, and
vulnerabilities that require an attacker to already control the
machine, the deployment environment, or the application's own
secrets. When in doubt, report privately and let maintainers triage.
