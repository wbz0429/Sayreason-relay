package auth

import (
	"os"
	"path/filepath"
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

func TestRevocationStorePolicyStateFilePersistence(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "product-versions.json")
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

	// 1. Relative path is rejected.
	sBad := NewRevocationStore(time.Hour, func() time.Time { return now })
	if err := sBad.AttachPolicyStateFile("product-versions.json"); err == nil {
		t.Fatal("expected relative path rejected")
	}

	// 2. Non-existent file is initialized to empty JSON array [] with 0600 permissions.
	store := NewRevocationStore(time.Hour, func() time.Time { return now })
	if err := store.AttachPolicyStateFile(statePath); err != nil {
		t.Fatalf("AttachPolicyStateFile init failed: %v", err)
	}
	rawInit, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read initialized file: %v", err)
	}
	if string(rawInit) != "[]\n" {
		t.Fatalf("expected []\\n init file, got %q", string(rawInit))
	}

	// 3. Persist personalAgent & remoteControl revocations and verify reload after restart + past TTL.
	adv1, min1, err := store.RevokeProductWithOrgAtPersist("org_a", "u1", ProductPersonalAgent, 2, now.Unix())
	if err != nil || !adv1 || min1 == nil || *min1 != 3 {
		t.Fatalf("persist personalAgent failed: adv=%v min=%v err=%v", adv1, min1, err)
	}
	adv2, min2, err := store.RevokeProductWithOrgAtPersist("org_a", "u2", ProductRemoteControl, 4, now.Unix())
	if err != nil || !adv2 || min2 == nil || *min2 != 5 {
		t.Fatalf("persist remoteControl failed: adv=%v min=%v err=%v", adv2, min2, err)
	}

	// Advance clock way past TTL (24h) -> persisted product rules MUST NOT expire!
	later := now.Add(24 * time.Hour)
	reloaded := NewRevocationStore(time.Hour, func() time.Time { return later })
	if err := reloaded.AttachPolicyStateFile(statePath); err != nil {
		t.Fatalf("AttachPolicyStateFile reload failed: %v", err)
	}
	if !reloaded.IsRevoked(&TicketClaims{Org: "org_a", Sub: "u1", AG: 1, PV: 2, IAT: later.Unix()}) {
		t.Fatal("expected reloaded personalAgent pv=2 to stay revoked past TTL")
	}
	if reloaded.IsRevoked(&TicketClaims{Org: "org_a", Sub: "u1", AG: 1, PV: 3, IAT: later.Unix()}) {
		t.Fatal("expected reloaded personalAgent pv=3 allowed")
	}
	if !reloaded.IsRevoked(&TicketClaims{Org: "org_a", Sub: "u2", AG: 1, PV: 1, RCV: 4, IAT: later.Unix()}) {
		t.Fatal("expected reloaded remoteControl rcv=4 revoked")
	}
	if reloaded.IsRevoked(&TicketClaims{Org: "org_a", Sub: "u2", AG: 1, PV: 1, RCV: 5, IAT: later.Unix()}) {
		t.Fatal("expected reloaded remoteControl rcv=5 allowed")
	}
	if swept := reloaded.Sweep(); swept != 0 {
		t.Fatalf("expected persisted product rules not swept, got %d", swept)
	}

	// 4. Backward-compatible loading of colleague schema without min_product_version.
	compatPath := filepath.Join(dir, "compat.json")
	if err := os.WriteFile(compatPath, []byte(`[{"org":"org_x","user":"u_compat","product":"personalAgent","product_version":2}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	sCompat := NewRevocationStore(time.Hour, func() time.Time { return now })
	if err := sCompat.AttachPolicyStateFile(compatPath); err != nil {
		t.Fatalf("compat attach failed: %v", err)
	}
	if !sCompat.IsRevoked(&TicketClaims{Org: "org_x", Sub: "u_compat", AG: 1, PV: 2}) {
		t.Fatal("expected compat pv=2 revoked")
	}
	if sCompat.IsRevoked(&TicketClaims{Org: "org_x", Sub: "u_compat", AG: 1, PV: 3}) {
		t.Fatal("expected compat pv=3 allowed")
	}

	// 5. Corrupt JSON file fails closed.
	corruptPath := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte(`{not-an-array`), 0o600); err != nil {
		t.Fatal(err)
	}
	sCorrupt := NewRevocationStore(time.Hour, func() time.Time { return now })
	if err := sCorrupt.AttachPolicyStateFile(corruptPath); err == nil {
		t.Fatal("expected corrupt policy state file to fail closed")
	}
}
