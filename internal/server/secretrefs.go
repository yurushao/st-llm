package server

import (
	"context"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// Secret manager references ("<manager>/<path>#<field>", see internal/config/secrets.go) in values
// that arrive through the management API follow the rules of "os.environ/NAME" references, for the
// same reason: a reference makes the gateway read one of ITS secrets and send it to an endpoint of
// the caller's choosing.
//
//   - only the master key may store one;
//   - secrets the gateway's own `general:` configuration references (master key, database
//     credentials, ...) are never eligible, and a manager's admin_api_prefixes can narrow the
//     eligible paths further;
//   - the reference is stored as a reference (encrypted like any credential) and resolved when the
//     model / credential is loaded; its value is never part of any response;
//   - a reference that cannot be resolved is refused at write time, and at load time the model is
//     skipped (the secret manager's keep-last-good cache makes that a first-read-only failure).

const secretRefTimeout = 10 * time.Second

// isSecretRef reports whether v references a configured secret manager.
func (a *App) isSecretRef(v string) bool {
	return a.cfg.Load().Secrets.IsRef(v)
}

// checkSecretRefWrite validates a secret reference submitted through the management API. It
// returns nil when v is not a secret reference.
func (a *App) checkSecretRefWrite(ctx context.Context, v string, id *auth.Identity, what string) *core.Error {
	reg := a.cfg.Load().Secrets
	if !reg.IsRef(v) {
		return nil
	}
	if id == nil || !id.IsMaster {
		return core.ErrForbidden(core.CodePermissionDenied, "只有主密钥可以在"+what+"中引用密钥管理器 (secret manager reference)")
	}
	if err := reg.AdminAllowed(v); err != nil {
		return core.ErrBadRequest("不允许引用该密钥: " + err.Error())
	}
	if _, err := a.resolveSecretRef(ctx, v); err != nil {
		// The error names the manager, the path and the cause; never a secret value.
		return core.ErrBadRequest("密钥引用无法解析: " + truncate(err.Error(), 300))
	}
	return nil
}

// resolveSecretRef resolves a secret reference at load time, re-checking the management API policy
// (the configuration may have changed since the reference was stored).
func (a *App) resolveSecretRef(ctx context.Context, v string) (string, error) {
	reg := a.cfg.Load().Secrets
	if err := reg.AdminAllowed(v); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, secretRefTimeout)
	defer cancel()
	return reg.Resolve(ctx, v)
}

// watchSecrets reloads the configuration when a background refresh of a secret manager observed a
// changed value, so rotated provider keys are picked up without an operator action. A change that
// cannot be applied at runtime (master_key / secret_key) is reported once and needs a restart.
func (a *App) watchSecrets() {
	defer a.bg.Done()
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	var failedAt uint64
	for {
		select {
		case <-a.stop:
			return
		case <-t.C:
		}
		a.reloadIfSecretsChanged(&failedAt)
	}
}

// reloadIfSecretsChanged reloads the configuration when the secret managers report a value newer
// than the one the running configuration was resolved with. failedAt remembers the version of a
// change that could not be applied so it is reported once, not on every tick.
func (a *App) reloadIfSecretsChanged(failedAt *uint64) bool {
	cfg := a.cfg.Load()
	v := cfg.Secrets.Version()
	if v == cfg.SecretsVersion || v == *failedAt {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	err := a.Reload(ctx)
	cancel()
	if err != nil {
		*failedAt = v
		a.log.Error("密钥管理器中的密钥已变更, 但自动重载配置失败 (继续使用旧配置)", "err", err)
		return false
	}
	*failedAt = 0
	a.log.Info("密钥管理器中的密钥已变更, 配置已自动重载")
	return true
}
