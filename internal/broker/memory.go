package broker

import (
	"context"
	"sync"
)

// MemoryBroker is the zero-overhead default Broker for single-process multi-core Go deployments.
type MemoryBroker struct {
	nodeID string

	mu           sync.RWMutex
	hosts        map[string]map[string]HostRecord // userId -> hostId -> record
	onEvent      func(RelayEvent)
	onRevocation func(RevocationEvent)
	closed       bool
}

func NewMemoryBroker(nodeID string) *MemoryBroker {
	if nodeID == "" {
		nodeID = "local"
	}
	return &MemoryBroker{
		nodeID: nodeID,
		hosts:  make(map[string]map[string]HostRecord),
	}
}

func (m *MemoryBroker) NodeID() string {
	return m.nodeID
}

func (m *MemoryBroker) RegisterHost(_ context.Context, userID string, meta HostMeta) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	userHosts, ok := m.hosts[userID]
	if !ok {
		userHosts = make(map[string]HostRecord)
		m.hosts[userID] = userHosts
	}
	userHosts[meta.HostID] = HostRecord{
		UserID: userID,
		NodeID: m.nodeID,
		Meta:   meta.Clone(),
	}
	return nil
}

func (m *MemoryBroker) UpdateHost(ctx context.Context, userID string, meta HostMeta) error {
	return m.RegisterHost(ctx, userID, meta)
}

func (m *MemoryBroker) UnregisterHost(_ context.Context, userID, hostID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	userHosts, ok := m.hosts[userID]
	if !ok {
		return nil
	}
	if rec, exists := userHosts[hostID]; exists && rec.NodeID == m.nodeID {
		delete(userHosts, hostID)
	}
	if len(userHosts) == 0 {
		delete(m.hosts, userID)
	}
	return nil
}

func (m *MemoryBroker) ListHosts(_ context.Context, userID string) ([]HostRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	userHosts := m.hosts[userID]
	out := make([]HostRecord, 0, len(userHosts))
	for _, rec := range userHosts {
		out = append(out, HostRecord{
			UserID: rec.UserID,
			NodeID: rec.NodeID,
			Meta:   rec.Meta.Clone(),
		})
	}
	return out, nil
}

func (m *MemoryBroker) GetHost(_ context.Context, userID, hostID string) (*HostRecord, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	userHosts := m.hosts[userID]
	rec, ok := userHosts[hostID]
	if !ok {
		return nil, false, nil
	}
	cp := HostRecord{
		UserID: rec.UserID,
		NodeID: rec.NodeID,
		Meta:   rec.Meta.Clone(),
	}
	return &cp, true, nil
}

func (m *MemoryBroker) PublishToNode(_ context.Context, _ string, _ RelayEvent) error {
	// Single-node broker handles everything locally in the Hub.
	return nil
}

func (m *MemoryBroker) PublishBroadcast(_ context.Context, _ RelayEvent) error {
	return nil
}

func (m *MemoryBroker) PublishRevocation(_ context.Context, _ RevocationEvent) error {
	return nil
}

func (m *MemoryBroker) Subscribe(_ context.Context, onEvent func(RelayEvent), onRevocation func(RevocationEvent)) error {
	m.mu.Lock()
	m.onEvent = onEvent
	m.onRevocation = onRevocation
	m.mu.Unlock()
	return nil
}

func (m *MemoryBroker) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	return nil
}
