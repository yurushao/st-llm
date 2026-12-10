package auth

import (
	"context"

	"stllm/internal/core"
)

// AuthenticateKeyHash resolves the identity of a stored virtual key from its hash instead of the key itself.
// It exists for credentials the gateway minted on behalf of a key and can verify on its own (the sealed
// Realtime session tokens, which name the minting key by hash): the key is re-validated exactly as if it had
// been presented — blocked, expired, deleted, IP allow-list, team / organization / project / owner state — so
// such a credential dies with its key.
//
// The caller must have authenticated the hash cryptographically. A hash is not a secret, and this method must
// never be reachable with a hash taken from a request.
func (s *Service) AuthenticateKeyHash(ctx context.Context, hash, clientIP string) (*Identity, error) {
	if hash == "" {
		return nil, core.ErrUnauthorized("凭证无效")
	}
	return s.identityForKeyHash(ctx, hash, clientIP)
}
