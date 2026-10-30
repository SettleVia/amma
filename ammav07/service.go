// © 2026 SettleVIA Inc.
// SPDX-License-Identifier: Apache-2.0

package ammav07

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// ConfigurationHeader is what selecting a network configuration reads: its version and the time from which
// it is in force.
type ConfigurationHeader struct {
	Version       int64
	EffectiveFrom time.Time
}

// ErrNoConfiguration means no configuration the operator holds is in force at the request's requestedAt:
// the request is UNDETERMINED with configuration-unavailable.
var ErrNoConfiguration = errors.New(ReasonConfigUnavailable)

// SelectConfiguration returns the index of the configuration in force at requestedAt: the one with the
// latest effectiveFrom at or before it. effectiveFrom must increase strictly with the version; a set that
// breaks this is an error, and an operator rejects it when it synchronizes.
func SelectConfiguration(configs []ConfigurationHeader, requestedAt time.Time) (int, error) {
	idx := make([]int, len(configs))
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool { return configs[idx[a]].Version < configs[idx[b]].Version })
	for i := 1; i < len(idx); i++ {
		if !configs[idx[i-1]].EffectiveFrom.Before(configs[idx[i]].EffectiveFrom) {
			return -1, fmt.Errorf("effectiveFrom of version %d does not follow version %d", configs[idx[i]].Version, configs[idx[i-1]].Version)
		}
	}
	best := -1
	for _, i := range idx {
		if !configs[i].EffectiveFrom.After(requestedAt) {
			best = i
		}
	}
	if best < 0 {
		return -1, ErrNoConfiguration
	}
	return best, nil
}

// Replay check results.
const (
	ReplayAccepted = "accepted"
	ReplayRetry    = "retry" // the same request again: answer with the earlier response
)

// ReplayGuard applies the replay rule for one operator. It keeps each (requesterId, nonce) it accepted,
// with the request's requestId and actionHash, until the request's requestedAt is more than the clock
// tolerance in the past; no request carrying that requestedAt can pass the clock check after that, so the
// record stays bounded. It is safe for concurrent use. This one keeps its record in memory; an operator
// that persists its record across restarts uses NewReplayGuard, and one that lost it uses
// NewReplayGuardAfterLoss.
type ReplayGuard struct {
	tolerance time.Duration
	resumed   time.Time // zero unless the record was lost
	mu        sync.Mutex
	seen      map[[2]string]replayEntry
}

type replayEntry struct {
	requestID, actionHash string
	requestedAt           time.Time
}

// NewReplayGuard makes a ReplayGuard with the network's clock tolerance.
func NewReplayGuard(tolerance time.Duration) *ReplayGuard {
	return &ReplayGuard{tolerance: tolerance, seen: map[[2]string]replayEntry{}}
}

// NewReplayGuardAfterLoss makes a ReplayGuard for an operator that resumed at resumedAt without its record
// of nonces. It refuses requests whose requestedAt is at most the tolerance after resumedAt
// (replay-check-unavailable): any request the operator accepted before the loss has a requestedAt no later
// than that. The refusal lasts at most twice the tolerance.
func NewReplayGuardAfterLoss(tolerance time.Duration, resumedAt time.Time) *ReplayGuard {
	g := NewReplayGuard(tolerance)
	g.resumed = resumedAt
	return g
}

// Check applies the clock check and the replay rule to a request received at now, the operator's own
// clock. It returns ReplayAccepted, ReplayRetry, or a reason code: request-time-out-of-range,
// replay-check-unavailable, or malformed-request for a nonce reused for a different request.
func (g *ReplayGuard) Check(now time.Time, requesterID, nonce, requestID, actionHash string, requestedAt time.Time) string {
	if d := requestedAt.Sub(now); d > g.tolerance || d < -g.tolerance {
		return ReasonRequestTimeOutOfRange
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, e := range g.seen {
		if now.Sub(e.requestedAt) > g.tolerance {
			delete(g.seen, k)
		}
	}
	if !g.resumed.IsZero() && requestedAt.Sub(g.resumed) <= g.tolerance {
		return ReasonReplayCheckUnavailable
	}
	key := [2]string{requesterID, nonce}
	if e, ok := g.seen[key]; ok {
		if e.requestID == requestID && e.actionHash == actionHash {
			return ReplayRetry
		}
		return ReasonMalformedRequest
	}
	g.seen[key] = replayEntry{requestID, actionHash, requestedAt}
	return ReplayAccepted
}

// Len returns how many nonces the guard currently holds.
func (g *ReplayGuard) Len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.seen)
}

// KeyValidAt reports whether a signature made at t verifies with a key of the given validity: validFrom
// <= t and, for a retired key, t < retiredAt.
func KeyValidAt(validFrom time.Time, retiredAt *time.Time, t time.Time) bool {
	return !t.Before(validFrom) && (retiredAt == nil || t.Before(*retiredAt))
}
