# Security policy

This is a research and demonstration project. If you find a security issue in
the code, report it privately through GitHub's "Report a vulnerability" flow on
this repository rather than opening a public issue.

Please include a description, the affected file and function, and the smallest
input that reproduces the behaviour. There is no bounty; this is a personal
project maintained on a best-effort basis.

## Scope of the decision function

`Decide` is a pure function over one request and one policy. It verifies a
credential's signature, expiry, audience, subject, and scope, and it records the
credential `ID` in the audit trail. It keeps no state between calls, so it does
not detect a credential presented more than once. A credential is a bearer
grant, valid for any number of calls until it expires. Replay protection
(tracking credential ids or nonces) belongs to the issuer or to the gateway that
calls the broker, together with short expiries.
