package router

import (
	"fmt"
	"testing"

	"stllm/internal/config"
	"stllm/internal/core"
)

func TestAccessGroupIndex(t *testing.T) {
	dep := func(id, model string, groups ...string) *core.Deployment {
		return &core.Deployment{ID: id, ModelName: model, AccessGroups: groups}
	}
	r := New(config.Router{}, []*core.Deployment{
		dep("1", "a", "east", "shared"), dep("2", "a", "east"), dep("3", "wild/*", "east"), dep("4", "b", "shared", ""), dep("5", "c"),
	}, Options{})
	for _, c := range []struct {
		name, group string
		want        bool
	}{
		{"east", "a", true}, {"east", "wild/*", true}, {"east", "b", false}, {"east", "wild/x", false}, {"shared", "b", true},
		{"shared", "c", false}, {"", "b", false}, {"nope", "a", false}, {"east", "", false},
	} {
		if got := r.AccessGroupGrants(c.name, c.group); got != c.want {
			t.Errorf("AccessGroupGrants(%q, %q) = %v", c.name, c.group, got)
		}
	}
	groups, n := r.AccessGroup("east")
	if fmt.Sprint(groups) != "[a wild/*]" || n != 3 || fmt.Sprint(r.AccessGroupNames()) != "[east shared]" {
		t.Fatalf("east = %v (%d), names = %v", groups, n, r.AccessGroupNames())
	}
	// an update replaces the index atomically
	r.Update(config.Router{}, []*core.Deployment{dep("5", "c", "west")})
	if r.AccessGroupGrants("east", "a") || !r.AccessGroupGrants("west", "c") {
		t.Fatal("index not rebuilt on Update")
	}
}
