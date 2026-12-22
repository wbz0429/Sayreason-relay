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
