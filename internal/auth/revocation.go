package auth

import (
	"strings"
	"sync"
	"time"
)

const (
	defaultLogoutJTITTL    = 10 * time.Minute
	maxTrackedLogoutJTIs   = 50000
)

type RevocationRule struct {
	OrgID             string
	UserID            string
	DeviceID          string
	MinAuthGeneration *int
	RevokedAtSec      int64
	ExpiresAt         time.Time
}

// RevocationStore caches active revocations and processed logout JTIs in memory with TTL expiration.
// Zero Admin calls are needed to enforce revocations on WS/hosts endpoints.
type RevocationStore struct {
	mu         sync.RWMutex
	byUser     map[string][]RevocationRule
	seenJTIs   map[string]time.Time
	ttl        time.Duration
	nowFunc    func() time.Time
}

func NewRevocationStore(ttl time.Duration, nowFunc func() time.Time) *RevocationStore {
	if ttl <= 0 {
		ttl = 6 * time.Hour
	}
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &RevocationStore{
		byUser:   make(map[string][]RevocationRule),
		seenJTIs: make(map[string]time.Time),
		ttl:      ttl,
		nowFunc:  nowFunc,
	}
}

// ClaimLogoutJTI records jti once for replay protection. Returns true on first sight, false on replay.
func (r *RevocationStore) ClaimLogoutJTI(jti string, ttl time.Duration) bool {
	jti = strings.TrimSpace(jti)
	if jti == "" {
		return false
	}
	if ttl <= 0 {
		ttl = defaultLogoutJTITTL
	}
	now := r.nowFunc()
	r.mu.Lock()
	defer r.mu.Unlock()
	if exp, exists := r.seenJTIs[jti]; exists && !now.After(exp) {
		return false
	}
	if len(r.seenJTIs) >= maxTrackedLogoutJTIs {
		for k, exp := range r.seenJTIs {
			if now.After(exp) {
				delete(r.seenJTIs, k)
			}
		}
		// If still full under a flood, drop oldest/arbitrary expired-free entries to cap memory.
		for len(r.seenJTIs) >= maxTrackedLogoutJTIs {
			for k := range r.seenJTIs {
				delete(r.seenJTIs, k)
				break
			}
		}
	}
	r.seenJTIs[jti] = now.Add(ttl)
	return true
}

func (r *RevocationStore) Revoke(userID, deviceID string, minAuthGeneration *int) {
	r.RevokeWithOrg("", userID, deviceID, minAuthGeneration)
}

func (r *RevocationStore) RevokeWithOrg(orgID, userID, deviceID string, minAuthGeneration *int) {
	r.RevokeWithOrgAt(orgID, userID, deviceID, minAuthGeneration, 0)
}

// RevokeWithOrgAt records a revocation rule and reports whether the effective watermark advanced.
// For rules with MinAuthGeneration == nil (single-device logout or auth_gen-less account logout),
// revokedAtSec scopes revocation to credentials issued at or before revokedAtSec so fresh
// post-revocation logins on the same device are NOT locked out for the 6h cache TTL.
func (r *RevocationStore) RevokeWithOrgAt(orgID, userID, deviceID string, minAuthGeneration *int, revokedAtSec int64) bool {
	orgID = strings.TrimSpace(orgID)
	userID = strings.TrimSpace(userID)
	deviceID = strings.TrimSpace(deviceID)
	if userID == "" {
		return false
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
	// Merge if an identical scope rule exists to keep slice compact and enforce monotonicity.
	for i := range existing {
		if existing[i].OrgID == orgID && existing[i].DeviceID == deviceID {
			if existing[i].MinAuthGeneration == nil && minAGCopy == nil {
				if revokedAtSec > 0 && existing[i].RevokedAtSec > 0 && revokedAtSec <= existing[i].RevokedAtSec {
					return false
				}
				if revokedAtSec > existing[i].RevokedAtSec {
					existing[i].RevokedAtSec = revokedAtSec
				}
				existing[i].ExpiresAt = exp
				r.byUser[userID] = existing
				return true
			}
			if existing[i].MinAuthGeneration != nil && minAGCopy != nil {
				if *minAGCopy <= *existing[i].MinAuthGeneration {
					// Strict monotonicity: stale or duplicate auth_gen is an idempotent no-op.
					return false
				}
				v := *minAGCopy
				existing[i].MinAuthGeneration = &v
				existing[i].RevokedAtSec = revokedAtSec
				existing[i].ExpiresAt = exp
				r.byUser[userID] = existing
				return true
			}
		}
	}
	existing = append(existing, RevocationRule{
		OrgID:             orgID,
		UserID:            userID,
		DeviceID:          deviceID,
		MinAuthGeneration: minAGCopy,
		RevokedAtSec:      revokedAtSec,
		ExpiresAt:         exp,
	})
	r.byUser[userID] = existing
	return true
}

func (r *RevocationStore) IsRevoked(claims *TicketClaims) bool {
	if claims == nil {
		return true
	}
	return r.MatchesWithOrgAt(claims.Org, claims.Sub, claims.Dev, claims.AG, claims.EffectiveAuthIAT())
}

// Matches returns true if a credential/connection with (userID, deviceID, authGeneration) is revoked.
func (r *RevocationStore) Matches(userID, deviceID string, authGeneration int) bool {
	return r.MatchesWithOrgAt("", userID, deviceID, authGeneration, 0)
}

// MatchesWithOrg checks tenant-scoped revocation without an issuedAt timestamp.
func (r *RevocationStore) MatchesWithOrg(orgID, userID, deviceID string, authGeneration int) bool {
	return r.MatchesWithOrgAt(orgID, userID, deviceID, authGeneration, 0)
}

// MatchesWithOrgAt checks tenant-scoped revocation while respecting RevokedAtSec for non-auth_gen rules.
func (r *RevocationStore) MatchesWithOrgAt(orgID, userID, deviceID string, authGeneration int, issuedAtSec int64) bool {
	now := r.nowFunc()
	orgID = strings.TrimSpace(orgID)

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
		if rule.OrgID != "" && orgID != "" && rule.OrgID != orgID {
			continue
		}
		if ruleMatchesAt(rule, deviceID, authGeneration, issuedAtSec) {
			r.mu.RUnlock()
			return true
		}
	}
	r.mu.RUnlock()
	return false
}

// RuleMatches checks a single revocation event against a live connection's identity.
func RuleMatches(userID, targetUserID, deviceID, targetDeviceID string, authGen int, minAuthGen *int) bool {
	return RuleMatchesWithOrgAt("", "", userID, targetUserID, deviceID, targetDeviceID, authGen, minAuthGen, 0, 0)
}

// RuleMatchesWithOrg enforces org isolation when both orgIDs are non-empty.
func RuleMatchesWithOrg(orgID, targetOrgID, userID, targetUserID, deviceID, targetDeviceID string, authGen int, minAuthGen *int) bool {
	return RuleMatchesWithOrgAt(orgID, targetOrgID, userID, targetUserID, deviceID, targetDeviceID, authGen, minAuthGen, 0, 0)
}

// RuleMatchesWithOrgAt enforces org isolation and issuedAt <= revokedAtSec for non-auth_gen revocations.
func RuleMatchesWithOrgAt(orgID, targetOrgID, userID, targetUserID, deviceID, targetDeviceID string, authGen int, minAuthGen *int, issuedAtSec, revokedAtSec int64) bool {
	if userID != targetUserID {
		return false
	}
	if targetOrgID != "" && orgID != "" && orgID != targetOrgID {
		return false
	}
	if targetDeviceID != "" && deviceID != targetDeviceID {
		return false
	}
	if minAuthGen != nil {
		return authGen < *minAuthGen
	}
	if revokedAtSec > 0 && issuedAtSec > 0 {
		return issuedAtSec <= revokedAtSec
	}
	return true
}

func ruleMatchesAt(rule RevocationRule, deviceID string, authGeneration int, issuedAtSec int64) bool {
	if rule.DeviceID != "" && rule.DeviceID != deviceID {
		return false
	}
	if rule.MinAuthGeneration != nil {
		return authGeneration < *rule.MinAuthGeneration
	}
	if rule.RevokedAtSec > 0 && issuedAtSec > 0 {
		return issuedAtSec <= rule.RevokedAtSec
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
	for jti, exp := range r.seenJTIs {
		if now.After(exp) {
			delete(r.seenJTIs, jti)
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
