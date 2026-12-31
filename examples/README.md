# Example

`main.blood` in the package root walks both halves of the
package offline. Run it from the package root:

```sh
cd examples && blood run
```

It prints a SCIM user encoded with the public encoding (the
write-only password stripped), decodes it back and evaluates a
value-path filter over it, encodes a group inside a
ListResponse, and begins SAML SP-initiated SSO with a fresh
256-bit request ID, printing the AuthnRequest XML and the POST
form destination.

Two steps belong to the caller in a real application: SCIM
messages travel over HTTPS with `application/scim+json` behind
provisioning-client authentication, and the SAML pending
request from `saml_begin_authn_request_random` must be stored
server-side, bound to the browser session, used once, and
discarded after the response. Response verification fails
closed in this stage: XML Signature verification is not
implemented, so no response is accepted for sign-in yet. See
the package README limits.
