# STRICT identity and Accept-reset integration

Historical a2142c1 TCP scope is documented below. For the subsequent UDP candidate, see [UDP-ROUTING-CANDIDATE.md](UDP-ROUTING-CANDIDATE.md).

## Audited runtime paths

The desktop uses one shared NETWORK queue with `ip and tcp and not fragment and
not impostor and outbound and not loopback`. Its Router owns a FlowTracker with
strict admission enabled. Previously the owner-lookup catch returned DIRECT;
preexisting/midstream unknown flows could bypass lookup; executable-name and
private-destination exceptions could precede configured application rules.

The capture now admits DIRECT only after verified owner classification. Lookup
checks the exact TCP four-tuple twice and reads the process image and creation
time through limited-query/synchronize process handles, checking exit state.
PID, lifetime and path must agree across the two observations. It does not use
WMI or an executable-name/PID cache. Failures receive at most three attempts,
with two 2ms waits. Synchronous OS query latency is not a hard-time guarantee.
Unknown rejects that flow; it does not core-fault the Router.

All captured proxy decisions use STRICT regardless of legacy default fields.
ConnectTunnel still has its explicit legacy fail-open API for compatibility;
the desktop's verified proxy decisions cannot select it. FlowTracker's legacy
default mode also remains available to old isolated fixtures, but the desktop
always uses strict mode. Capacity/collision paths preserve strict rejection.
New SYNs revalidate identity even when their sequence equals an older SYN.
Retired DIRECT entries do not prove ownership of an unmatched midstream packet.

Startup snapshots are classified, not implicitly allowed. A preexisting STRICT
flow or an unmapped STRICT midstream flow cannot safely be attached to a new
transparent relay, so outbound packets are rejected until a fresh connection.
Unknown captured malformed packets and unverified relay mappings are dropped.

## Explicit controls

The Router's own PID/birth/image identity and its managed, hash-qualified Xray
child identity are per-start runtime-only claims, not editable JSON inputs.
Xray's claim is compared against its owned Process start time and image path.
Named xray.exe/sing-box.exe/Router executables elsewhere receive no exemption.
Verified exact installed Veee.exe paths under ProgramFiles/ProgramFilesX86 and
the exact SystemDirectory svchost.exe path are control exceptions. An unreadable
or ambiguous process cannot use these exceptions. Other verified unconfigured
programs, including portable Veee when no proxy rule targets it, use normal
default DIRECT. Broad private-subnet exceptions were removed from packet routing.

## Logs

Decisions distinguish KNOWN_UNCONFIGURED_DIRECT, KNOWN_CONFIGURED_DIRECT,
STRICT_PROXY, VERIFIED_CONTROL_DIRECT and UNKNOWN_REJECTED. Retry metadata
contains attempt count, exception type and numeric error, never raw exception
messages, credentials or command lines. The 584b2b0 Accept10054 bounded-backoff
and manual fault cleanup mechanisms remain intact.

## Validation and limits

`--strict-identity-tests` uses in-memory capture packets, controllable identity
providers, and real loopback-only TCP peers. It tests owner failure/retry,
synthetic PID reuse/exit/path races, packet drop versus redirection, startup and
midstream classification, capacity/collision, exact control exceptions, and
Chrome/Edge selecting two independent HTTP CONNECT relays. Each relay is then
stopped independently; a reachable loopback direct canary receives no connection.
It also checks native ownership/lifetime lookup on an owned real IPv4 socket.
No real PID reuse, kernel WinDivert capture or public Gateway outage is induced.

`--accept-recovery-tests` and `--capture-lifecycle-tests` cover retained 10054,
active STRICT relay continuity, fatal listeners, cancellation and resource
cleanup. Desktop lifecycle fixtures use fake core/driver/job/lease providers.

An unidentifiable ordinary program can be blocked: shared capture cannot both
permit all UNKNOWN traffic and prove that no STRICT application leaks. Known
unconfigured programs remain DIRECT. Protected/short-lived processes and table
races may therefore affect availability. This needs Owner live acceptance.

This is IPv4 TCP protection, not an IPv6/UDP/QUIC guarantee. Loopback is outside
the capture filter, so applications using a separate explicit local proxy retain
that path. Existing traffic sent before Start cannot be retroactively protected;
existing STRICT connections must be re-established after controlled cutover.
No production deployment or global no-leak claim is justified by these tests.

The independent candidate contains all program dependencies but no production
rules or credentials. Its empty catalog avoids touching current credential paths.
Owner must arrange isolated configuration/credential import and SAC/live capture
acceptance separately. No production files, rules, shortcuts or processes change.
