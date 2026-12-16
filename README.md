<img src="assets/go-logo.svg" alt="Go" width="104" height="39">

# heals Go SDK

The heals probe for Go services. Register the remedies your service allows,
report what goes wrong, and the healer can run those remedies for you:
signed by the healer, checked here first.

```go
import heals "github.com/heals-dev/sdk-go"

tlsCfg, _ := heals.ClientTLS("probe.crt", "probe.key", "ca.crt")
probe, err := heals.New(heals.Config{
	Patient:    "checkout",
	Healer:     "healer.internal:7443",
	TLS:        tlsCfg,
	HealerKeys: []string{"/etc/heals/healer.pub.json"},
})

probe.Remedy(heals.Remedy{
	Name:          "quarantine_message",
	Level:         2,
	Reversibility: heals.Reversible,
	Description:   "Move the order at the head of the queue to the dead-letter list.",
	Apply: func(ctx context.Context, params map[string]any) (any, error) {
		return orders.QuarantineHead(ctx)
	},
	Rollback: func(ctx context.Context, undo any) error {
		return orders.Restore(ctx, undo.(orders.Order))
	},
})

probe.Start(ctx)

// Report what goes wrong; repeats of the same kind, source and subject
// become one incident.
probe.Crash("worker", "orders", err)
probe.Signal(heals.Signal{Kind: "vital", Source: "worker", Subject: "queue", Severity: "warning"})
```

- **Dials out.** The service opens no port. Mutual TLS with the heals profile
  (TLS 1.3, P-384 + ML-KEM-1024 hybrid key exchange only, CNSA 2.0; the
  probe never falls back to a classical group). The healer's certificate must
  chain to your CA, match the host name, and carry the URI SAN
  `spiffe://heals.dev/healer` (`heals.VerifyHealer` names another), so no
  other certificate from the same CA can pose as the healer. With
  `heals.ClientTLSWithCRL(cert, key, ca, crl)` a healer certificate the CA
  has revoked is refused too: the CRL (PEM or DER) is read again on every
  connection, must be signed by the CA that issued the healer's certificate
  and not be past its next update, and one that can't be read or trusted
  fails the connection rather than skipping the check. The file may hold
  more CRLs (PEM blocks): each intermediate CA in the healer's chain whose
  issuer has a CRL there is checked against it, so an intermediate revoked
  by the CA above it is refused. Keep it fresh on
  disk; `heals.ClientTLS` checks no revocation. The link never resumes a TLS
  session (a resumed handshake would skip these checks), so the healer's
  certificate is checked every time a connection is made, so a session lasts at most an hour
  (less a random tenth): it ends once nothing of it is in flight (no step
  running, every result confirmed), or six minutes later regardless, and
  the probe reconnects at once. A certificate revoked, or expired, while a
  session is open so stops being trusted within about an hour, however the
  peer answers; restart the probe to drop it sooner. Without TLS the probe
  connects only to a healer on loopback: a 127.0.0.0/8 or ::1 address, or a
  name whose every address is loopback (the probe then dials that address);
  `heals.New` refuses any other address. Connecting (TCP and TLS) and the
  healer's Welcome each have a 10 s deadline, as does each send to the healer
  (a healer that stops reading ends the session, and the probe reconnects
  with backoff); a session with nothing from the healer for three heartbeat
  intervals (it answers every heartbeat) ends the same way, so a healer or
  path gone silent is noticed before unacknowledged signals are given up
  (the healer sets the interval in its Welcome, taken within 1 to 60 s, so
  it can't turn this check off); and a message from the healer may be at most 64 KiB (a
  treatment step needs a few KiB), which bounds what decoding one can
  allocate, and its headers and trailers at most 64 KiB together. The link
  takes no service config from DNS (TXT records), so whoever answers DNS
  can't change its timeouts, limits or retries. More than 1000 messages from the healer within a minute
  (counted across sessions, so ending one and reconnecting doesn't start
  the minute over; the first ack after each send of a batch answers the
  probe's own send and isn't counted, so a flood of signals can't end an
  honest healer's session) end the session, and the probe waits the
  maximum backoff before it reconnects; a step refused before its signature
  is checked has only its treatment id and step index read from its payload
  (among its first 32 fields), never its params. Strings from the healer are logged quoted and cut to 200 bytes.
- **The session is this connection's.** Each Hello carries 16 fresh random
  bytes; the probe drops a Welcome whose session id doesn't start with their
  hex, so a step signed for one connection never runs on another, whoever
  answers as the healer.
- **Signals are delivered.** Batches carry ids and are kept until the healer
  acknowledges them, and sent again after a reconnect. A batch carries at most
  1 MiB; a signal over 64 KiB encoded is dropped and counted when it is
  reported, so it is never buffered. Its size is counted as it is cleaned
  (its kind, source and subject, and each map, list, string and `[]byte` of
  its data before it is copied), so one far too large costs little to drop. Buffered signals and unacknowledged
  batches are kept encoded, so what they hold in memory is bounded by those
  sizes, whatever the data decodes to. When the buffer is full (1000
  signals by default) the oldest signal of the fingerprint with the most
  signals buffered, within the kind and source with the most, is dropped
  and counted, so a flood of one error (one a client can trigger at will,
  say) pushes out its own repeats, not the other incidents waiting to be
  sent; one whose subject varies (a client's input in it) pushes out only
  signals of its own kind and source. Keep a client's input out of the
  kind and source. At most 64 batches (`MaxPending`) wait for an ack;
  while that many do, no new batch is sent and signals wait in the
  buffer, so a flood can't push another incident's batch out. A batch is
  sent at most 5 times: one the
  healer never acknowledges is then given up and counted as dropped, so it
  can't hold up the link. Every send counts: after a reconnect only the
  oldest pending batch goes at once, and the ones behind it follow once the
  healer has acknowledged it, so they are not sent, or given up, with one
  the healer can't take. The reconnect backoff (0.5 s doubling to `MaxBackoff`,
  30 s by default, with up to a quarter of jitter) starts over only after a
  session stayed up `MaxBackoff` from its Welcome (or ended at its maximum
  age): a healer that ends each session sooner gets a probe that backs off
  to the maximum, so it reconnects no more often than once per
  `MaxBackoff`. The Python and Rust SDKs use the same rule. One flush sends at most the signals buffered when
  it started, and treatment results go out first, and between the batches
  of a flush or of a resend after a reconnect go the queued results and a
  heartbeat when one is due, so a flood of signals can't hold back results
  or heartbeats.
- **Signal data** is JSON-like and nests at most 16 levels (`MaxDataDepth`;
  the data object is level 1); deeper data is an error from `Signal`. A
  number that is not finite (NaN, ±Inf) goes out as the string `"NaN"`,
  `"Infinity"` or `"-Infinity"`, as in protobuf's JSON.
- **Treatments are checked here first**, in the order every heals probe uses:
  a valid signature from a pinned healer key (ML-DSA-87 or ECDSA P-384), this
  patient, not expired (expired more than 30 s ago, issued more than 30 s in
  the future, valid for more than 300 s, or issued before this probe
  started), issued for this link's session and not replayed (every step names
  the session it was issued for; a restart or reconnect starts a new one, so a
  captured step can't run again, and a step still queued when its session
  ends is refused, never run). Nonces, rate limits and undo values age on the
  monotonic clock, and a forgotten nonce refuses every step that expires by
  then, so a wall clock stepped back or forward (an NTP fault, a VM resume)
  neither readmits a step nor refuses steps after it is corrected; when this
  probe started is read on the corrected clock too. Then a registered remedy, the kill switch off
  (`probe.SetKillSwitch`, which never waits for a running step; it is read
  again right before the remedy runs), within the rate limit (6 a minute), and the remedy's
  own `Validate`, which runs within the same deadline as the remedy (a
  `Validate` that hangs or panics refuses the step). A remedy runs with a deadline (10 s) on its `ctx`, and must
  honour it; a panic or an overrun is reported as a failure, never a crash of
  your service. A remedy that overruns is reported `FAILED` with an undo ref:
  if it still completes, its undo is kept under that ref, so the healer can
  roll it back. One that ends with a deadline error (it stopped at its
  `ctx` deadline, or at one of its own) didn't finish either: what it did
  before may stay, so it counts as a change, and no older step is rolled
  back here over it. Undo data stays here, and an undo is used up when its
  rollback starts, so it never runs twice. At most 1000 undo values are
  kept, each for at most 24 hours; past either bound the oldest is forgotten,
  and a rollback of a forgotten reference is refused (`invalid_params`). Steps run one at a time; at most 4
  are in flight, and a step past that is refused (`rate_limited`) at once,
  without running and without a goroutine of its own. A step holds its place
  until its result is sent, so results waiting to go out are bounded too.
  Refusals are logged sampled (the first and every 100th, with the count),
  and after 10 bad signatures in a minute (a signed step sent again, expired,
  replayed or for another patient, counts too) a step is refused
  (`rate_limited`) without its signature being checked, until the minute has
  passed.
- **A result whose session ended is not lost silently.** The healer takes a
  step's result only on the session it issued the step on, so a result that
  could not go out before that session ended (the link dropped while the
  remedy ran) is never sent on a later one. The probe logs it (treatment,
  step, outcome and undo ref) and rolls an applied step back here, like a
  rollback from the healer (within the deadline, the undo used up; nothing
  runs with the kill switch on); a remedy that overran is rolled back if it
  still completes, unless another step was applied, overran or was rolled
  back after it started (its undo is then kept and logged instead). The steps a session ends with are rolled back together,
  newest first, so each undo restores the state its apply found. A step after which another was applied (a step of the next session that ran first), or another started that overran and may still complete, or the healer rolled back another step, is not rolled back, only logged: its undo would revert that later step too. Nor is one older than a step handed on with it that wasn't rolled back (forward-only, or its rollback failed). A remedy that started is not cut short by its session
  ending. The healer marks such a step unknown and freezes the patient
  until a human looks. A result whose send failed may have reached the
  healer: it is logged, not rolled back. So is a result sent on a session
  that ended before the healer answered a later heartbeat (the protocol has
  no acknowledgement for results, and a send returns once the message is
  queued): it may have been lost on the way, so it is logged with its undo
  ref as possibly undelivered.
- **Text is made valid UTF-8** before it goes out (bad bytes and NUL become
  U+FFFD, in signal data too), and cut on a character boundary, so one bad
  string can't stop the link. An error whose text can't be rendered is
  still reported as a failure.
- **Params arrive as JSON:** string keys, strings, booleans, numbers as `float64`.

Without `HealerKeys` the probe reports signals but runs nothing.

**`heals doctor --smoke`.** To let the healer's operator check the whole
path with a real heal that changes nothing, offer the no-op remedy:

```go
probe.Remedy(heals.SmokeNoop())
```

`smoke_noop` has the descriptor every heals probe gives it (level 0,
reversible, domain Ops, blast radius Process), takes no params, and does
nothing, nor does its undo. The healer proposes it only through its
built-in `heals/smoke` runbook, which only its own smoke signal triggers
(`heals doctor --rpc ... --smoke --patient checkout`).

A full example is `examples/checkout`: it reports payment failures and
registers `open_circuit`; `tools/dev/sdk-demo.sh` in heals-dev/app shows the
healer fixing it end to end.

Status: first version, protocol 1.4 (the healer serves 1.3 and later). Not released yet.

## In this repository

| Path | What |
|---|---|
| `heals.go`, `remedy.go`, `signal.go`, `treat.go`, `smoke.go` | The public API: package `heals` |
| `internal/` | The heals protocol for Go: generated code (`healsv1`), the admission checks, the fingerprint and the probe link |
| `proto/` | A copy of the protocol definition; `gen.sh` regenerates `internal/healsv1` |
| `internal/admission/testdata/vectors.json` | The shared conformance vectors every heals probe and SDK must pass |
| `examples/checkout` | A small service that heals a failing payment gateway |

The protocol is defined in heals-dev/app (`protocol/`); `tools/sync-sdks.sh`
there copies the definition and the vectors into each SDK repository.
`tools/ci.sh` runs the same checks as CI.
