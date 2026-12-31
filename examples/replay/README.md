# Replay-store example

`main.blood` demonstrates the two one-time stores the SAML ACS
protocol needs from the caller, offline and deterministically:

1. **Pending-request consume (in-memory).** A pending request
   is stored under its browser-session hash and consumed
   exactly once (delete-and-return); the second consume is
   empty. In a real ACS handler this consume happens
   atomically *before* verifying the response, so a failed
   verify still burns the pending request.
2. **Assertion replay defence (file-backed).** The replay key
   is recorded in `saml-replay-store.example.txt` under an
   exclusive file lock held across read, strict decode,
   check-and-insert, and durable write. The first run prints
   `first presentation recorded`; a second run in the same
   directory prints `replay refused`. A corrupt store file
   prints a fail-closed refusal instead of restarting empty.

Run it from this directory:

```sh
cd examples/replay && blood run
```

The clock and key are fixed so the example is deterministic.
A real caller passes its own clock,
`saml_replay_key(sp_entity_id, response)`, and
`saml_replay_expires_at(response, skew)`, and records the key
only after a successful production signature verification
(this package never accepts a response; see the package
README limits and `docs/INTEROP.md`).

The file lock serializes processes on one host only. Behind a
load balancer, replace the file with a shared database: a
unique constraint on the replay key (conflict = replay, no
session) and atomic delete-and-return for the pending record.
