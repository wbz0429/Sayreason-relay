package broker

import (
	"context"
	"testing"
)

func TestSortHostsPriorityOrder(t *testing.T) {
	hosts := []HostMeta{
		{HostID: "h_plain_new", OwnsAssistant: false, FeishuCoexist: false, UpdatedAt: 900, ConnectedAt: 900},
		{HostID: "h_owner_old", OwnsAssistant: true, FeishuCoexist: false, UpdatedAt: 100, ConnectedAt: 100},
		{HostID: "h_owner_new", OwnsAssistant: true, FeishuCoexist: false, UpdatedAt: 500, ConnectedAt: 100},
		{HostID: "h_owner_feishu_old", OwnsAssistant: true, FeishuCoexist: true, UpdatedAt: 200, ConnectedAt: 200},
		{HostID: "h_owner_feishu_new", OwnsAssistant: true, FeishuCoexist: true, UpdatedAt: 300, ConnectedAt: 100},
		{HostID: "h_owner_feishu_tie_conn", OwnsAssistant: true, FeishuCoexist: true, UpdatedAt: 300, ConnectedAt: 400},
	}
	SortHosts(hosts)

	want := []string{
		"h_owner_feishu_tie_conn",
		"h_owner_feishu_new",
		"h_owner_feishu_old",
		"h_owner_new",
		"h_owner_old",
		"h_plain_new",
	}
	for i, id := range want {
		if hosts[i].HostID != id {
			t.Fatalf("position %d: got %s want %s", i, hosts[i].HostID, id)
		}
	}
}

func TestMemoryBrokerCRUD(t *testing.T) {
	ctx := context.Background()
	b := NewMemoryBroker("node-1")
	defer b.Close()

	sid := "ses_1"
	if err := b.RegisterHost(ctx, "u1", HostMeta{HostID: "host_111111", HostName: "Mac", AssistantSessionID: &sid}); err != nil {
		t.Fatal(err)
	}
	rec, ok, err := b.GetHost(ctx, "u1", "host_111111")
	if err != nil || !ok || rec.Meta.HostName != "Mac" || rec.NodeID != "node-1" {
		t.Fatalf("unexpected GetHost: rec=%+v ok=%v err=%v", rec, ok, err)
	}
	list, err := b.ListHosts(ctx, "u1")
	if err != nil || len(list) != 1 {
		t.Fatalf("unexpected ListHosts: %+v err=%v", list, err)
	}
	if err := b.UnregisterHost(ctx, "u1", "host_111111"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := b.GetHost(ctx, "u1", "host_111111"); ok {
		t.Fatal("expected host removed")
	}
}
