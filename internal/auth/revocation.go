package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultLogoutJTITTL    = 10 * time.Minute
	maxTrackedLogoutJTIs   = 50000
)

type RevocationRule struct {
	OrgID                 string
	UserID                string
	DeviceID              string
	MinAuthGeneration     *int
	Product               string
	RevokedProductVersion int
	MinProductVersion     *int
	RevokedAtSec          int64
	ExpiresAt             time.Time
}

// RevocationStore caches active revocations and processed logout JTIs in memory with TTL expiration.
// When a policy state file is attached via AttachPolicyStateFile, single-product policy-changed
// watermarks are persisted atomically across restarts and never expire.
// Zero Admin calls are needed to enforce revocations on WS/hosts endpoints.
type RevocationStore struct {
	mu              sync.RWMutex
	persistMu       sync.Mutex
	policyStateFile string
	byUser          map[string][]RevocationRule
	seenJTIs        map[string]time.Time
	ttl             time.Duration
	nowFunc         func() time.Time
}

type persistedProductRule struct {
	OrgID                 string `json:"org"`
	UserID                string `json:"user"`
	Product               string `json:"product"`
	RevokedProductVersion int    `json:"product_version"`
	MinProductVersion     int    `json:"min_product_version,omitempty"`
	RevokedAtSec          int64  `json:"revoked_at_sec,omitempty"`
}

func ruleExpired(rule RevocationRule, now time.Time) bool {
	return !rule.ExpiresAt.IsZero() && now.After(rule.ExpiresAt)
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

// UnclaimLogoutJTI removes a previously claimed JTI so a failed webhook (e.g. disk persistence error) can be retried.
func (r *RevocationStore) UnclaimLogoutJTI(jti string) {
	jti = strings.TrimSpace(jti)
	if jti == "" {
		return
	}
	r.mu.Lock()
	delete(r.seenJTIs, jti)
	r.mu.Unlock()
}

// AttachPolicyStateFile loads persisted single-product policy-changed floors from path and
// enables atomic write-through persistence for subsequent product revocations.
func (r *RevocationStore) AttachPolicyStateFile(path string) error {
	path = strings.TrimSpace(path)
	if path == "" || !filepath.IsAbs(path) {
		return fmt.Errorf("policy state file must be an absolute path")
	}

	r.persistMu.Lock()
	defer r.persistMu.Unlock()

	raw, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read policy state file: %w", err)
		}
		snapshot := r.snapshotProductRulesLocked(nil)
		if writeErr := writePolicyStateFileAtomic(path, snapshot); writeErr != nil {
			return fmt.Errorf("initialize policy state file: %w", writeErr)
		}
		r.mu.Lock()
		r.policyStateFile = path
		r.mu.Unlock()
		return nil
	}

	var entries []persistedProductRule
	if err := json.Unmarshal(raw, &entries); err != nil {
		return fmt.Errorf("parse policy state file: %w", err)
	}
	if entries == nil {
		return fmt.Errorf("parse policy state file: expected JSON array")
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	for idx, entry := range entries {
		orgID := strings.TrimSpace(entry.OrgID)
		userID := strings.TrimSpace(entry.UserID)
		product := strings.TrimSpace(entry.Product)
		if userID == "" ||
			(product != ProductPersonalAgent && product != ProductRemoteControl) ||
			entry.RevokedProductVersion < 1 ||
			int64(entry.RevokedProductVersion) >= maxSafeInt64 ||
			entry.RevokedProductVersion >= math.MaxInt {
			return fmt.Errorf("parse policy state file: invalid entry at index %d", idx)
		}
		minPV := entry.MinProductVersion
		if minPV <= entry.RevokedProductVersion {
			minPV = entry.RevokedProductVersion + 1
		}
		r.upsertProductRuleLocked(orgID, userID, product, entry.RevokedProductVersion, minPV, entry.RevokedAtSec, time.Time{})
	}
	r.policyStateFile = path
	return nil
}

func writePolicyStateFileAtomic(path string, entries []persistedProductRule) error {
	if entries == nil {
		entries = []persistedProductRule{}
	}
	data, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".policy-state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (r *RevocationStore) snapshotProductRulesLocked(pending *persistedProductRule) []persistedProductRule {
	now := r.nowFunc()
	type ruleKey struct {
		org, user, product string
	}
	merged := make(map[ruleKey]persistedProductRule)
	r.mu.RLock()
	for uid, rules := range r.byUser {
		for _, rule := range rules {
			if rule.Product == "" || ruleExpired(rule, now) {
				continue
			}
			minPV := rule.RevokedProductVersion + 1
			if rule.MinProductVersion != nil && *rule.MinProductVersion > minPV {
				minPV = *rule.MinProductVersion
			}
			key := ruleKey{org: rule.OrgID, user: uid, product: rule.Product}
			if prev, ok := merged[key]; !ok || rule.RevokedProductVersion > prev.RevokedProductVersion {
				merged[key] = persistedProductRule{
					OrgID:                 rule.OrgID,
					UserID:                uid,
					Product:               rule.Product,
					RevokedProductVersion: rule.RevokedProductVersion,
					MinProductVersion:     minPV,
					RevokedAtSec:          rule.RevokedAtSec,
				}
			}
		}
	}
	r.mu.RUnlock()

	if pending != nil {
		key := ruleKey{org: pending.OrgID, user: pending.UserID, product: pending.Product}
		if prev, ok := merged[key]; !ok || pending.RevokedProductVersion > prev.RevokedProductVersion {
			merged[key] = *pending
		}
	}

	out := make([]persistedProductRule, 0, len(merged))
	for _, entry := range merged {
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].OrgID != out[j].OrgID {
			return out[i].OrgID < out[j].OrgID
		}
		if out[i].UserID != out[j].UserID {
			return out[i].UserID < out[j].UserID
		}
		return out[i].Product < out[j].Product
	})
	return out
}

func (r *RevocationStore) upsertProductRuleLocked(orgID, userID, product string, revokedVersion, minPV int, revokedAtSec int64, exp time.Time) {
	existing := r.byUser[userID]
	for i := range existing {
		if existing[i].OrgID == orgID && existing[i].Product == product {
			if revokedVersion <= existing[i].RevokedProductVersion {
				return
			}
			existing[i].RevokedProductVersion = revokedVersion
			mv := minPV
			existing[i].MinProductVersion = &mv
			if revokedAtSec > existing[i].RevokedAtSec {
				existing[i].RevokedAtSec = revokedAtSec
			}
			existing[i].ExpiresAt = exp
			r.byUser[userID] = existing
			return
		}
	}
	mv := minPV
	existing = append(existing, RevocationRule{
		OrgID:                 orgID,
		UserID:                userID,
		Product:               product,
		RevokedProductVersion: revokedVersion,
		MinProductVersion:     &mv,
		RevokedAtSec:          revokedAtSec,
		ExpiresAt:             exp,
	})
	r.byUser[userID] = existing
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
	if len(existing) == 0 {
		delete(r.byUser, userID)
	} else {
		r.byUser[userID] = existing
	}
	// Merge if an identical scope rule exists to keep slice compact and enforce monotonicity.
	for i := range existing {
		if existing[i].Product == "" && existing[i].OrgID == orgID && existing[i].DeviceID == deviceID {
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

// RevokeProductWithOrgAt records a single-product policy-changed revocation without bumping auth_gen.
// Both `personalAgent` (checked against `product_version`) and `remoteControl` (checked against Admin PR #7's
// `remote_control_version` + `entitlements.remoteControl`) advance independent monotonic
// `minProductVersion = revokedVersion + 1` floors keyed by (orgID, userID, product), so neither
// corrupts the other, delayed/retried webhooks stay idempotent, and same-second re-grants pass immediately.
func (r *RevocationStore) RevokeProductWithOrgAt(orgID, userID, product string, revokedVersion int, revokedAtSec int64) (bool, *int) {
	advanced, minPV, _ := r.RevokeProductWithOrgAtPersist(orgID, userID, product, revokedVersion, revokedAtSec)
	return advanced, minPV
}

// RevokeProductWithOrgAtPersist records a single-product policy-changed revocation and atomically
// persists it when a policy state file is attached. If persistence fails, in-memory state is not
// mutated so the caller can return an error and let Admin's outbox retry safely.
func (r *RevocationStore) RevokeProductWithOrgAtPersist(orgID, userID, product string, revokedVersion int, revokedAtSec int64) (bool, *int, error) {
	orgID = strings.TrimSpace(orgID)
	userID = strings.TrimSpace(userID)
	product = strings.TrimSpace(product)
	if userID == "" || revokedVersion < 1 || int64(revokedVersion) >= maxSafeInt64 || revokedVersion >= math.MaxInt ||
		(product != ProductPersonalAgent && product != ProductRemoteControl) {
		return false, nil, nil
	}

	r.persistMu.Lock()
	defer r.persistMu.Unlock()

	now := r.nowFunc()
	v := revokedVersion + 1
	minPV := &v

	r.mu.Lock()
	existing := r.pruneLocked(r.byUser[userID], now)
	if len(existing) == 0 {
		delete(r.byUser, userID)
	} else {
		r.byUser[userID] = existing
	}
	for i := range existing {
		if existing[i].OrgID == orgID && existing[i].Product == product && revokedVersion <= existing[i].RevokedProductVersion {
			var curCopy *int
			if existing[i].MinProductVersion != nil {
				cv := *existing[i].MinProductVersion
				curCopy = &cv
			}
			r.mu.Unlock()
			return false, curCopy, nil
		}
	}
	stateFile := r.policyStateFile
	r.mu.Unlock()

	var exp time.Time
	if stateFile != "" {
		pending := persistedProductRule{
			OrgID:                 orgID,
			UserID:                userID,
			Product:               product,
			RevokedProductVersion: revokedVersion,
			MinProductVersion:     *minPV,
			RevokedAtSec:          revokedAtSec,
		}
		snapshot := r.snapshotProductRulesLocked(&pending)
		if err := writePolicyStateFileAtomic(stateFile, snapshot); err != nil {
			return false, nil, fmt.Errorf("persist policy state file: %w", err)
		}
	} else {
		exp = now.Add(r.ttl)
	}

	r.mu.Lock()
	r.upsertProductRuleLocked(orgID, userID, product, revokedVersion, *minPV, revokedAtSec, exp)
	r.mu.Unlock()
	return true, minPV, nil
}

// MinProductVersion returns the currently active minimum accepted version for (orgID, userID, product), or nil.
func (r *RevocationStore) MinProductVersion(orgID, userID, product string) *int {
	orgID = strings.TrimSpace(orgID)
	userID = strings.TrimSpace(userID)
	product = strings.TrimSpace(product)
	now := r.nowFunc()
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, rule := range r.byUser[userID] {
		if ruleExpired(rule, now) {
			continue
		}
		if rule.OrgID == orgID && rule.Product == product && rule.MinProductVersion != nil {
			v := *rule.MinProductVersion
			return &v
		}
	}
	return nil
}

func (r *RevocationStore) IsRevoked(claims *TicketClaims) bool {
	if claims == nil {
		return true
	}
	return r.MatchesWithOrgProductAt(claims.Org, claims.Sub, claims.Dev, claims.AG, claims.PV, claims.RCV, claims.HasRemoteControl(), claims.EffectiveAuthIAT())
}

// Matches returns true if a credential/connection with (userID, deviceID, authGeneration) is revoked.
func (r *RevocationStore) Matches(userID, deviceID string, authGeneration int) bool {
	return r.MatchesWithOrgProductAt("", userID, deviceID, authGeneration, 0, 0, true, 0)
}

// MatchesWithOrg checks tenant-scoped revocation without an issuedAt timestamp.
func (r *RevocationStore) MatchesWithOrg(orgID, userID, deviceID string, authGeneration int) bool {
	return r.MatchesWithOrgProductAt(orgID, userID, deviceID, authGeneration, 0, 0, true, 0)
}

// MatchesWithOrgAt checks tenant-scoped revocation while respecting RevokedAtSec for non-auth_gen rules.
func (r *RevocationStore) MatchesWithOrgAt(orgID, userID, deviceID string, authGeneration int, issuedAtSec int64) bool {
	return r.MatchesWithOrgProductAt(orgID, userID, deviceID, authGeneration, 0, 0, true, issuedAtSec)
}

// MatchesWithOrgProductAt checks account, device, and single-product revocation rules for a credential/connection.
func (r *RevocationStore) MatchesWithOrgProductAt(orgID, userID, deviceID string, authGeneration, productVersion, remoteControlVersion int, hasRemoteControl bool, issuedAtSec int64) bool {
	now := r.nowFunc()
	orgID = strings.TrimSpace(orgID)

	r.mu.RLock()
	rules := r.byUser[userID]
	if len(rules) == 0 {
		r.mu.RUnlock()
		return false
	}
	for _, rule := range rules {
		if ruleExpired(rule, now) {
			continue
		}
		if rule.OrgID != "" && orgID != "" && rule.OrgID != orgID {
			continue
		}
		if ruleMatchesProductAt(rule, deviceID, authGeneration, productVersion, remoteControlVersion, hasRemoteControl, issuedAtSec) {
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

// RuleMatchesWithOrgProductAt matches either an account/device revocation event or a single-product
// policy-changed revocation event against a live connection's identity.
func RuleMatchesWithOrgProductAt(
	orgID, targetOrgID, userID, targetUserID, deviceID, targetDeviceID string,
	authGen int, minAuthGen *int,
	productVersion, remoteControlVersion int, hasRemoteControl bool,
	product string, minProductVersion *int,
	issuedAtSec, revokedAtSec int64,
) bool {
	if product == "" {
		return RuleMatchesWithOrgAt(orgID, targetOrgID, userID, targetUserID, deviceID, targetDeviceID, authGen, minAuthGen, issuedAtSec, revokedAtSec)
	}
	if userID != targetUserID {
		return false
	}
	if targetOrgID != "" && orgID != "" && orgID != targetOrgID {
		return false
	}
	switch product {
	case ProductPersonalAgent:
		if minProductVersion != nil {
			return productVersion < *minProductVersion
		}
	case ProductRemoteControl:
		if !hasRemoteControl {
			return false
		}
		if minProductVersion != nil {
			return remoteControlVersion < *minProductVersion
		}
	default:
		return false
	}
	if revokedAtSec > 0 && issuedAtSec > 0 {
		return issuedAtSec <= revokedAtSec
	}
	return true
}

func ruleMatchesProductAt(rule RevocationRule, deviceID string, authGeneration, productVersion, remoteControlVersion int, hasRemoteControl bool, issuedAtSec int64) bool {
	if rule.Product != "" {
		switch rule.Product {
		case ProductPersonalAgent:
			if rule.MinProductVersion != nil {
				return productVersion < *rule.MinProductVersion
			}
		case ProductRemoteControl:
			if !hasRemoteControl {
				return false
			}
			if rule.MinProductVersion != nil {
				return remoteControlVersion < *rule.MinProductVersion
			}
		default:
			return false
		}
		if rule.RevokedAtSec > 0 && issuedAtSec > 0 {
			return issuedAtSec <= rule.RevokedAtSec
		}
		return true
	}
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
		if !ruleExpired(rule, now) {
			out = append(out, rule)
		}
	}
	clear(rules[len(out):])
	return out
}
