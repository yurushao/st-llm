package server

import (
	"context"
	"time"
)

// statusHealth adds to /admin/status what the console's health strip shows besides the database, the
// recorder and the deployments: whether Redis (when the gateway uses one) answers, and the observed state
// of every enabled upstream MCP server (alias and status only — no address, no credential details).
func (a *App) statusHealth(ctx context.Context, out map[string]any) {
	redis := map[string]any{"configured": a.ext.redis != nil}
	if a.ext.redis != nil {
		pctx, cancel := context.WithTimeout(ctx, time.Second)
		redis["ok"] = a.ext.redis.Ping(pctx).Err() == nil
		cancel()
	}
	out["redis"] = redis

	mcpOut := map[string]any{"enabled": false, "servers": []any{}}
	if g := a.mcp(); g != nil {
		servers := []any{}
		for _, s := range g.snap.Load().servers {
			h := g.pool.Health(s.rec.ID)
			row := map[string]any{"server_id": s.rec.ID, "alias": s.rec.Alias, "status": h.Status}
			if !h.CooldownUntil.IsZero() {
				row["cooldown_until"] = h.CooldownUntil
			}
			servers = append(servers, row)
		}
		mcpOut["enabled"], mcpOut["servers"] = true, servers
	}
	out["mcp"] = mcpOut
}
