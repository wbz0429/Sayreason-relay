package broker

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// TenantScope constructs a collision-free length-prefixed tenant key for Hub/Broker maps and Redis keys.
func TenantScope(orgID, userID string) string {
	orgID = strings.TrimSpace(orgID)
	userID = strings.TrimSpace(userID)
	return fmt.Sprintf("v2:%d:%s:%s", len(orgID), orgID, userID)
}

// HostMeta matches the AssistantHostMeta JSON contract shared with dfcode/sayreason engine and mobile.
type HostMeta struct {
	HostID             string          `json:"hostId"`
	HostName           string          `json:"hostName"`
	Platform           string          `json:"platform"`
	Source             string          `json:"source"`
	Brand              string          `json:"brand,omitempty"`
	EngineVersion      string          `json:"engineVersion"`
	ProtocolVersion    int             `json:"protocolVersion,omitempty"`
	Capabilities       map[string]bool `json:"capabilities,omitempty"`
	AssistantSessionID *string         `json:"assistantSessionId"`
	OwnsAssistant      bool            `json:"ownsAssistant"`
	OwnerEpoch         *int64          `json:"ownerEpoch,omitempty"`
	OwnerPid           *int            `json:"ownerPid,omitempty"`
	FeishuCoexist      bool            `json:"feishuCoexist"`
	SupportedModes     []string        `json:"supportedModes,omitempty"`
	ConnectedAt        int64           `json:"connectedAt"`
	UpdatedAt          int64           `json:"updatedAt"`
}

func (m HostMeta) Clone() HostMeta {
	cp := m
	if len(m.Capabilities) > 0 {
		cp.Capabilities = make(map[string]bool, len(m.Capabilities))
		for k, v := range m.Capabilities {
			cp.Capabilities[k] = v
		}
	} else {
		cp.Capabilities = nil
	}
	if m.AssistantSessionID != nil {
		s := *m.AssistantSessionID
		cp.AssistantSessionID = &s
	}
	if m.OwnerEpoch != nil {
		v := *m.OwnerEpoch
		cp.OwnerEpoch = &v
	}
	if m.OwnerPid != nil {
		v := *m.OwnerPid
		cp.OwnerPid = &v
	}
	if len(m.SupportedModes) > 0 {
		cp.SupportedModes = append([]string(nil), m.SupportedModes...)
	}
	return cp
}

// SortHosts sorts hosts by ownsAssistant desc, feishuCoexist desc, updatedAt desc, connectedAt desc, hostId asc.
func SortHosts(hosts []HostMeta) {
	sort.Slice(hosts, func(i, j int) bool {
		a, b := hosts[i], hosts[j]
		if a.OwnsAssistant != b.OwnsAssistant {
			return a.OwnsAssistant
		}
		if a.FeishuCoexist != b.FeishuCoexist {
			return a.FeishuCoexist
		}
		if a.UpdatedAt != b.UpdatedAt {
			return a.UpdatedAt > b.UpdatedAt
		}
		if a.ConnectedAt != b.ConnectedAt {
			return a.ConnectedAt > b.ConnectedAt
		}
		return a.HostID < b.HostID
	})
}

type HostRecord struct {
	UserID string   `json:"userId"`
	NodeID string   `json:"nodeId"`
	Meta   HostMeta `json:"meta"`
}

const (
	EventKindMobileToHost = "mobile_frame"
	EventKindHostToMobile = "host_frame"
	EventKindPeerJoined   = "peer_joined"
	EventKindPeerLeft     = "peer_left"
	EventKindClosePeer    = "close_peer"
	EventKindHostUpdated  = "host_updated"
	EventKindHostOffline  = "host_offline"
	EventKindHostReplaced = "host_replaced"
)

type RelayEvent struct {
	Kind       string    `json:"kind"`
	FromNode   string    `json:"fromNode"`
	OrgID      string    `json:"orgId,omitempty"`
	UserID     string    `json:"userId"`
	HostID     string    `json:"hostId"`
	PeerID     string    `json:"peerId,omitempty"`
	EmployeeID string    `json:"employeeId,omitempty"`
	DeviceID   string    `json:"deviceId,omitempty"`
	Payload    string    `json:"payload,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Host       *HostMeta `json:"host,omitempty"`
}

type RevocationEvent struct {
	FromNode              string `json:"fromNode,omitempty"`
	OrgID                 string `json:"orgId,omitempty"`
	UserID                string `json:"userId"`
	DeviceID              string `json:"deviceId,omitempty"`
	MinAuthGeneration     *int   `json:"minAuthGeneration,omitempty"`
	Product               string `json:"product,omitempty"`
	RevokedProductVersion int    `json:"revokedProductVersion,omitempty"`
	MinProductVersion     *int   `json:"minProductVersion,omitempty"`
	RevokedAtSec          int64  `json:"revokedAtSec,omitempty"`
	RevokedAtMs           int64  `json:"revokedAtMs"`
}

// Broker abstracts single-node (MemoryBroker) and multi-node (RedisBroker) coordination.
type Broker interface {
	NodeID() string
	RegisterHost(ctx context.Context, userID string, meta HostMeta) error
	UpdateHost(ctx context.Context, userID string, meta HostMeta) error
	UnregisterHost(ctx context.Context, userID, hostID string) error
	ListHosts(ctx context.Context, userID string) ([]HostRecord, error)
	GetHost(ctx context.Context, userID, hostID string) (*HostRecord, bool, error)
	PublishToNode(ctx context.Context, targetNodeID string, ev RelayEvent) error
	PublishBroadcast(ctx context.Context, ev RelayEvent) error
	PublishRevocation(ctx context.Context, ev RevocationEvent) error
	Subscribe(ctx context.Context, onEvent func(RelayEvent), onRevocation func(RevocationEvent)) error
	Close() error
}
