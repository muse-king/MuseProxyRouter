# V2.3.0 Accept reset candidate

## Confirmed incident chain

The installed `fad3b163` build recorded Listener / Accept / SocketException
ConnectionReset (10054) at 2026-10-17 20:43:52.920 and 21:27:20.815 Beijing.
The second fault canceled 25 relays; Xray did not stop until manual cleanup at
22:05:07. The failure path is the same. There is no captured stack trace or
SO_ACCEPTCONN snapshot proving whether either historical socket could recover.
No claim is made about the original reset's cause or RDP causality.

## Minimal change

Only ConnectionReset is eligible for retry. Before and after each delay, the
same listener must remain bound and SO_ACCEPTCONN must report listening, with a
valid socket handle, active capture, no cancellation and no signaled core fault.
There are at most four retries (50, 100, 200, 400 ms); a fifth consecutive reset
faults the generation. A successful accept resets the counter. Other errors,
failed socket validation and exhausted retries retain the existing core-fault
containment. No listener/capture recreation, route fallback or UI change occurs.
Metadata logs record error code, listening state, port, count, delay and recovery.

## Isolated validation

Run the Release test DLL with `--accept-recovery-tests` and
`--capture-lifecycle-tests`. Captures are in-memory fakes; sockets bind to
loopback ephemeral ports. These commands never load WinDivert, start Xray or
access a Gateway. Tests include an existing STRICT relay forwarding across an
injected Accept reset, bounded retries, listener closure during backoff,
unclassified failures, cancellation, fault cleanup, manual restart, and STRICT
proxy refusal with a reachable direct-target canary. Desktop lifecycle fixtures
substitute the core, driver, job and lease. This is not live capture acceptance.

## STRICT boundary addressed by the subsequent integration

The original owner-lookup exception handler returned DIRECT before RuleEngine
could match a STRICT rule. That was an independent unresolved issue in 584b2b0.
The subsequent authorized STRICT integration replaces it with bounded identity
verification and per-flow rejection. See STRICT-IDENTITY-FIX.md for its additional
checks, compatibility boundaries and tests. The Accept-reset policy itself is
unchanged.

## Candidate and production boundary

The candidate is an independent binary release. It contains no production
rules, credentials or automatic cutover/stop scripts. Existing production
configuration, credential stores, desktop shortcuts and recovery entry remain
untouched. Any future configuration import, SAC launch and live capture
acceptance require a separately scheduled Owner-controlled step. Do not
overwrite or start alongside the running capture instance.
