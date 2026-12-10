// checkout is a tiny service for the heals polyglot playground. Its FAULT
// environment variable makes it misbehave, so heals has something to heal:
//
//	FAULT=crash    panic a few seconds after starting (a crash loop on Kubernetes)
//	FAULT=oom      allocate memory until the container is OOM-killed
//	FAULT=gateway  the payment gateway fails; every order errors until the
//	               circuit is opened (healed through the Go SDK)
//	(unset)        serve /healthz and /checkout normally (on PORT, default 8080)
//
// With HEALS_HEALER set, checkout runs the heals Go SDK: it reports payment
// failures as signals and registers one remedy, open_circuit, which sends
// payments to the fallback queue. HEALS_HEALER_KEY pins the healer's public
// key; without it the probe reports but runs nothing.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	heals "github.com/heals-dev/sdk-go"
)

// circuit is open when payments go to the fallback queue instead of the gateway.
var circuit atomic.Bool

var errGateway = errors.New("payment gateway: connection refused (injected fault)")

func main() {
	fault := os.Getenv("FAULT")
	log.Printf("checkout starting, fault=%q", fault)

	switch fault {
	case "crash":
		go func() {
			time.Sleep(3 * time.Second)
			panic("checkout: cannot reach the order database (injected fault)")
		}()
	case "oom":
		go leak()
	}

	probe := startProbe()
	go orders(fault == "gateway", probe)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("/checkout", func(w http.ResponseWriter, _ *http.Request) {
		if err := pay(fault == "gateway"); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		fmt.Fprintln(w, `{"status":"paid"}`)
	})
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	srv := &http.Server{Addr: ":" + port, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

// pay charges through the gateway, or queues the payment when the circuit is open.
func pay(gatewayDown bool) error {
	if circuit.Load() {
		return nil // queued for the fallback; settled later
	}
	if gatewayDown {
		return errGateway
	}
	return nil
}

// orders is background traffic: one order every 500 ms, failures reported.
func orders(gatewayDown bool, probe *heals.Probe) {
	for range time.Tick(500 * time.Millisecond) {
		if err := pay(gatewayDown); err != nil && probe != nil {
			_ = probe.Crash("payments-gateway", "checkout", err)
		}
	}
}

func startProbe() *heals.Probe {
	addr := os.Getenv("HEALS_HEALER")
	if addr == "" {
		return nil
	}
	var keys []string
	if k := os.Getenv("HEALS_HEALER_KEY"); k != "" {
		keys = []string{k}
	}
	probe, err := heals.New(heals.Config{Patient: "checkout", Healer: addr, HealerKeys: keys})
	if err != nil {
		log.Fatalf("heals: %v", err)
	}
	err = probe.Remedy(heals.Remedy{
		Name:          "open_circuit",
		Level:         2,
		Reversibility: heals.Reversible,
		Description:   "Send payments to the fallback queue instead of the gateway.",
		Apply: func(context.Context, map[string]any) (any, error) {
			was := circuit.Swap(true)
			log.Printf("heals: circuit opened (was open: %v)", was)
			return was, nil
		},
		Rollback: func(_ context.Context, undo any) error {
			circuit.Store(undo.(bool))
			log.Printf("heals: circuit restored to open=%v", undo)
			return nil
		},
	})
	if err != nil {
		log.Fatalf("heals: %v", err)
	}
	probe.Start(context.Background())
	return probe
}

// leak keeps memory reachable so the container hits its memory limit.
func leak() {
	var hoard [][]byte
	for {
		chunk := make([]byte, 8<<20)
		for i := range chunk {
			chunk[i] = byte(i)
		}
		hoard = append(hoard, chunk)
		time.Sleep(100 * time.Millisecond)
	}
}
