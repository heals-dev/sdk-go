# heals Go SDK

The heals probe for Go services. Register the remedies your service allows,
report what goes wrong, and the healer can run those remedies for you:
signed by the healer, checked here first.

```go
import heals "github.com/heals-dev/app/sdk/go"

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
  (TLS 1.3, hybrid post-quantum key exchange first).
- **Signals are delivered.** Batches carry ids and are kept until the healer
  acknowledges them, and sent again after a reconnect.
- **Treatments are checked here first**, in the order every heals probe uses:
  a valid signature from a pinned healer key (ML-DSA-87 or ECDSA P-384), this
  patient, not expired, not replayed, a registered remedy, the kill switch off
  (`probe.SetKillSwitch`), within the rate limit (6 a minute), and the remedy's
  own `Validate`. A remedy runs with a deadline (10 s); a panic or an overrun is
  reported as a failure, never a crash of your service. Undo data stays here.
- **Params arrive as JSON:** string keys, strings, booleans, numbers as `float64`.

Without `HealerKeys` the probe reports signals but runs nothing.

A full example is `examples/polyglot-shop/checkout`: it reports payment
failures and registers `open_circuit`; `tools/dev/sdk-demo.sh` shows the healer
fixing it end to end.

Status: first version, protocol 1.2. Not released yet.
