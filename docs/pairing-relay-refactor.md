# Pairing and relay complexity cleanup

This is an internal control-flow refactor, not a protocol revision. The
SonarCloud scope is four S3776 findings: the client pairing loop and its
scripted joiner fixture, and the relay control dispatcher and routing function.

## Order to preserve

- Client: process one wake, establish the peer and commitment protection,
  start SPAKE2, reveal only when the peer message has arrived, derive keys,
  confirm and request the local SAS decision, and send a binding only after
  local approval. Persist only after the pre-existing binding and completion
  checks. The biased timeout/decision/frame/commitment selection, abort flush,
  and blocking storage boundary do not change.
- Fixture: keep the original wire modes, awaited frame order, early frame
  probe, rejection collection, and release/drop behavior. The fixture must
  exercise the same production checks before and after the refactor.
- Relay: preserve authentication and handshake precedence, pairing versus room
  routing, role/side authorization, rate/expiry checks, and the ordering of
  forwarding, state mutation, and completion messages. Do not extend or move
  a lock across an await or make sends concurrent.

## Verification and rollout

1. Review the moved conditions and side effects against the pre-change source.
2. Run pairing transcript, legacy fallback, strict commitment, timeout/SAS,
   persistence, and relay integration regressions. Run formatter and Clippy.
3. Open a separately reviewable pull request behind the preceding SonarCloud
   cleanup. Use protected-branch checks before merging.
4. Verify SonarCloud analyzed the merged revision. Record the four dispositions
   from the analyzer; an open issue is not counted as fixed. If an ordering
   regression appears, keep the follow-up unmerged (or revert it).
