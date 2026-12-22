package auth

import (
	"strings"
	"sync"
	"time"
)

type RevocationRule struct {
	UserID            string
	DeviceID          string
	MinAuthGeneration *int
	ExpiresAt         time.Time
}

// RevocationStore caches active revocations in memory with TTL expiration.
// Zero Admin calls are needed to enforce revocations on WS/hosts endpoints.
type RevocationStore struct {
	mu      sync.RWMutex
	byUser  map[string][]RevocationRule
	ttl     time.Duration
	nowFunc func() time.Time
}

func NewRevocationStore(ttl time.Duration, nowFunc func() time.Time) *RevocationStore {
	if ttl <= 0 {
		ttl = 6 * time.Hour
	}
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &RevocationStore{
		byUser:  make(map[string][]RevocationRule),
		ttl:     ttl,
		nowFunc: nowFunc,
	}
}

func (r *RevocationStore) Revoke(userID, deviceID string, minAuthGeneration *int) {
	userID = strings.TrimSpace(userID)
	deviceID = strings.TrimSpace(deviceID)
	if userID == "" {
		return
	}

	now := r.nowFunc()
	exp := now.Add(r.ttl)
	var minAGCopy *int
	if minAuthGeneration != nil {
		v := *minAuthGeneration
		minAGCopy = &v
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	existing := r.pruneLocked(r.byUser[userID], now)
	// Merge if an identical scope rule exists to keep slice compact.
	merged := false
	for i := range existing {
		if existing[i].DeviceID == deviceID {
			if existing[i].MinAuthGeneration == nil && minAGCopy == nil {
				existing[i].ExpiresAt = exp
				merged = true
				break
			}
			if existing[i].MinAuthGeneration != nil && minAGCopy != nil {
				if *minAGCopy > *existing[i].MinAuthGeneration {
					v := *minAGCopy
					existing[i].MinAuthGeneration = &v
				}
				existing[i].ExpiresAt = exp
				merged = true
				break
			}
		}
	}
	if !merged {
		existing = append(existing, RevocationRule{
			UserID:            userID,
			DeviceID:          deviceID,
			MinAuthGeneration: minAGCopy,
			ExpiresAt:         exp,
		})
	}
	r.byUser[userID] = existing
}

func (r *RevocationStore) IsRevoked(claims *TicketClaims) bool {
	if claims == nil {
		return true
	}
	return r.Matches(claims.Sub, claims.Dev, claims.AG)
}

// Matches returns true if a credential/connection with (userID, deviceID, authGeneration) is revoked.
func (r *RevocationStore) Matches(userID, deviceID string, authGeneration int) bool {
	now := r.nowFunc()

	r.mu.RLock()
	rules := r.byUser[userID]
	if len(rules) == 0 {
		r.mu.RUnlock()
		return false
	}
	for _, rule := range rules {
		if now.After(rule.ExpiresAt) {
			continue
		}
		if ruleMatches(rule, deviceID, authGeneration) {
			r.mu.RUnlock()
			return true
		}
	}
	r.mu.RUnlock()
	return false
}

// RuleMatches checks a single revocation event against a live connection's identity.
func RuleMatches(userID, targetUserID, deviceID, targetDeviceID string, authGen int, minAuthGen *int) bool {
	if userID != targetUserID {
		return false
	}
	if targetDeviceID != "" && deviceID != targetDeviceID {
		return false
	}
	if minAuthGen != nil {
		return authGen < *minAuthGen
	}
	return true
}

func ruleMatches(rule RevocationRule, deviceID string, authGeneration int) bool {
	if rule.DeviceID != "" && rule.DeviceID != deviceID {
		return false
	}
	if rule.MinAuthGeneration != nil {
		return authGeneration < *rule.MinAuthGeneration
	}
	return true
}

func (r *RevocationStore) Sweep() int {
	now := r.nowFunc()
	r.mu.Lock()
	defer r.mu.Unlock()
	removed := 0
	for uid, rules := range r.byUser {
		before := len(rules)
		kept := r.pruneLocked(rules, now)
		removed += before - len(kept)
		if len(kept) == 0 {
			delete(r.byUser, uid)
		} else {
			r.byUser[uid] = kept
		}
	}
	return removed
}

func (r *RevocationStore) pruneLocked(rules []RevocationRule, now time.Time) []RevocationRule {
	if len(rules) == 0 {
		return nil
	}
	out := rules[:0]
	for _, rule := range rules {
		if !now.After(rule.ExpiresAt) {
			out = append(out, rule)
		}
	}
	return out
}
