package server

import "stllm/internal/mcp"

// modelGuard is the address policy for upstream URLs supplied through the management API (runtime models,
// reusable credentials): private networks are allowed (on-prem model servers), loopback, link-local and cloud
// metadata addresses are not. general.allow_loopback_model_endpoints bypasses it for single-host setups.
var modelGuard = mcp.GuardPolicy{AllowPrivate: true}
