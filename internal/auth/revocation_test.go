package auth

import (
	"testing"
	"time"
)

func TestRevocationStoreScopesAndTTL(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	store := NewRevocationStore(time.Hour, func() time.Time { return now })

	// 1. Device-specific revocation
	store.Revoke("u1", "dev_a", nil)
	if !store.IsRevoked(&TicketClaims{Sub: "u1", Dev: "dev_a", AG: 1}) {
		t.Fatal("expected u1/dev_a to be revoked")
	}
	if store.IsRevoked(&TicketClaims{Sub: "u1", Dev: "dev_b", AG: 1}) {
		t.Fatal("did not expect u1/dev_b to be revoked")
	}
	if store.IsRevoked(&TicketClaims{Sub: "u2", Dev: "dev_a", AG: 1}) {
		t.Fatal("did not expect u2/dev_a to be revoked")
	}

	// 2. MinAuthGeneration revocation
	minAG := 3
	store.Revoke("u2", "", &minAG)
	if !store.IsRevoked(&TicketClaims{Sub: "u2", Dev: "dev_x", AG: 2}) {
		t.Fatal("expected ag=2 < 3 to be revoked")
	}
	if store.IsRevoked(&TicketClaims{Sub: "u2", Dev: "dev_x", AG: 3}) {
		t.Fatal("did not expect ag=3 >= 3 to be revoked")
	}

	// 3. Whole-user revocation
	store.Revoke("u3", "", nil)
	if !store.IsRevoked(&TicketClaims{Sub: "u3", Dev: "any", AG: 99}) {
		t.Fatal("expected whole-user revocation to match")
	}

	// 4. Advance past TTL -> entries expire and sweep cleanly
	now = now.Add(2 * time.Hour)
	if store.IsRevoked(&TicketClaims{Sub: "u1", Dev: "dev_a", AG: 1}) {
		t.Fatal("expected expired revocation to no longer block")
	}
	if removed := store.Sweep(); removed < 3 {
		t.Fatalf("expected >= 3 swept rules, got %d", removed)
	}
}

func TestRevocationStoreProductRules(t *testing.T) {
	now := time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)
	store := NewRevocationStore(time.Hour, func() time.Time { return now })

	// 1. personalAgent revocation (V=2 -> minPV=3): revokes pv=0,1,2 in org_a; allows pv=3 and org_b.
	adv, minPV := store.RevokeProductWithOrgAt("org_a", "u1", ProductPersonalAgent, 2, now.Unix())
	if !adv || minPV == nil || *minPV != 3 {
		t.Fatalf("expected advanced=true minPV=3, got adv=%v minPV=%v", adv, minPV)
	}
	if !store.IsRevoked(&TicketClaims{Org: "org_a", Sub: "u1", AG: 1, PV: 0, IAT: now.Unix()}) {
		t.Fatal("expected pre-adoption pv=0 revoked")
	}
	if !store.IsRevoked(&TicketClaims{Org: "org_a", Sub: "u1", AG: 1, PV: 1, IAT: now.Unix()}) {
		t.Fatal("expected pv=1 revoked")
	}
	if !store.IsRevoked(&TicketClaims{Org: "org_a", Sub: "u1", AG: 1, PV: 2, IAT: now.Unix()}) {
		t.Fatal("expected pv=2 revoked")
	}
	if store.IsRevoked(&TicketClaims{Org: "org_a", Sub: "u1", AG: 1, PV: 3, IAT: now.Unix()}) {
		t.Fatal("expected re-granted pv=3 allowed immediately")
	}
	if store.IsRevoked(&TicketClaims{Org: "org_b", Sub: "u1", AG: 1, PV: 1, IAT: now.Unix()}) {
		t.Fatal("expected org_b isolated from org_a product revocation")
	}
	// Duplicate/stale version is idempotent no-op.
	if adv2, minPV2 := store.RevokeProductWithOrgAt("org_a", "u1", ProductPersonalAgent, 2, now.Unix()+10); adv2 || minPV2 == nil || *minPV2 != 3 {
		t.Fatalf("expected duplicate personalAgent revocation idempotent, got adv=%v minPV=%v", adv2, minPV2)
	}

	// 2. remoteControl revocation uses independent monotonic MinProductVersion (remote_control_version),
	// spares personalAgent-only sessions (NoRC: true), and never collides with personalAgent PV counter!
	advRC, minPVRC := store.RevokeProductWithOrgAt("org_a", "u2", ProductRemoteControl, 2, now.Unix())
	if !advRC || minPVRC == nil || *minPVRC != 3 {
		t.Fatalf("expected remoteControl adv=true minPV=3, got adv=%v minPV=%v", advRC, minPVRC)
	}
	if !store.IsRevoked(&TicketClaims{Org: "org_a", Sub: "u2", AG: 1, PV: 1, RCV: 0, IAT: now.Unix()}) {
		t.Fatal("expected pre-adoption remoteControl rcv=0 revoked")
	}
	if !store.IsRevoked(&TicketClaims{Org: "org_a", Sub: "u2", AG: 1, PV: 1, RCV: 2, IAT: now.Unix()}) {
		t.Fatal("expected remoteControl rcv=2 revoked")
	}
	if store.IsRevoked(&TicketClaims{Org: "org_a", Sub: "u2", AG: 1, PV: 1, RCV: 3, IAT: now.Unix()}) {
		t.Fatal("expected same-second re-granted remoteControl rcv=3 allowed immediately with unchanged personalAgent PV=1")
	}
	if store.IsRevoked(&TicketClaims{Org: "org_a", Sub: "u2", AG: 1, PV: 1, RCV: 0, NoRC: true, IAT: now.Unix()}) {
		t.Fatal("expected personalAgent-only session (NoRC=true) spared by remoteControl revocation")
	}
	// Retried remoteControl with same version stays idempotent!
	if advRC2, minPVRC2 := store.RevokeProductWithOrgAt("org_a", "u2", ProductRemoteControl, 2, now.Unix()+100); advRC2 || minPVRC2 == nil || *minPVRC2 != 3 {
		t.Fatalf("expected retried remoteControl revocation idempotent, got adv=%v minPV=%v", advRC2, minPVRC2)
	}

	// 3. Account/device revocation rule never collides/merges with product rules.
	if !store.RevokeWithOrgAt("org_a", "u2", "", nil, now.Unix()+200) {
		t.Fatal("expected account logout to create separate non-product rule")
	}
	if !store.IsRevoked(&TicketClaims{Org: "org_a", Sub: "u2", AG: 1, PV: 1, RCV: 3, AuthIAT: now.Unix() + 150}) {
		t.Fatal("expected account logout rule to revoke u2")
	}

	// 4. Regression for pruneLocked slice aliasing: [expiredRule, liveProductRule] + idempotent call must NOT duplicate liveProductRule!
	now2 := now
	store2 := NewRevocationStore(time.Hour, func() time.Time { return now2 })
	store2.RevokeWithOrgAt("org_a", "u_prune", "dev_old", nil, now2.Unix())
	now2 = now2.Add(30 * time.Minute)
	store2.RevokeProductWithOrgAt("org_a", "u_prune", ProductPersonalAgent, 2, now2.Unix())
	// Expire the first rule while the second stays live, then trigger an idempotent early return.
	now2 = now2.Add(40 * time.Minute)
	if advDup, _ := store2.RevokeProductWithOrgAt("org_a", "u_prune", ProductPersonalAgent, 2, now2.Unix()); advDup {
		t.Fatal("expected idempotent early return")
	}
	store2.mu.RLock()
	ruleCount := len(store2.byUser["u_prune"])
	store2.mu.RUnlock()
	if ruleCount != 1 {
		t.Fatalf("pruneLocked aliasing regression: expected 1 live rule, got %d", ruleCount)
	}
}
