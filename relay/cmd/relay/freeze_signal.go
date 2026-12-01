package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/Felag-Engineering/relay/relay/internal/capability"
)

// watchFreezeSignals is the local, host-side lever for the Relay-wide Freeze
// (ADR-0013): SIGUSR1 engages with no reason required; SIGUSR2 releases and
// always carries an audited reason (RELAY_FREEZE_RELEASE_REASON). Both are
// attributed to "local-host" and audited. It calls the *Local methods, not the
// role-gated pair the Control API uses: "local-host" is not an Account and holds
// no role. ADR-0013 makes host signal privilege a second root of authority on
// purpose, so root on the box can pull the cord even when the API credential is
// the thing distrusted.
func watchFreezeSignals(ctx context.Context, ctl *capability.Control) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGUSR1, syscall.SIGUSR2)
	defer signal.Stop(sigCh)

	for {
		select {
		case <-ctx.Done():
			return
		case sig := <-sigCh:
			switch sig {
			case syscall.SIGUSR1:
				if err := ctl.EngageFreezeLocal(ctx); err != nil {
					slog.Error("engage freeze failed", "err", err)
					continue
				}
				slog.Info("freeze engaged", "principal", "local-host")
			case syscall.SIGUSR2:
				reason := freezeReleaseReason()
				if err := ctl.ReleaseFreezeLocal(ctx, reason); err != nil {
					slog.Error("release freeze failed", "err", err)
					continue
				}
				slog.Info("freeze released", "principal", "local-host", "reason", reason)
			}
		}
	}
}

const defaultFreezeReleaseReason = "released locally on relay host"

// freezeReleaseReason is the operator's note recorded with a local release. It
// is read when SIGUSR2 arrives and is neither floor nor secret, so it is the
// Relay's one named environment lookup (ADR-0043 decision 6).
func freezeReleaseReason() string {
	if v, ok := os.LookupEnv("RELAY_FREEZE_RELEASE_REASON"); ok && v != "" {
		return v
	}
	return defaultFreezeReleaseReason
}
