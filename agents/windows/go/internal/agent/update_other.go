//go:build !windows

package agent

import "context"

// maybeUpdate: self-update is Windows-only (service restart); nothing to do elsewhere.
func (a *Agent) maybeUpdate(ctx context.Context, info *agentInfo) {}
