package config

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"stllm/internal/secretmgr"
)

// SecretManager is one entry of the `secret_managers:` section: an external secret store that
// configuration values can reference as
//
//	<name>/<path>#<field>
//
// Resolution rules (deliberately strict, see resolveSecretRefs):
//   - only whole scalar VALUES are considered, never mapping keys, never text inside a longer string;
//   - the value must match the reference grammar exactly (lower-case manager name, a path without
//     empty / "." / ".." segments, and a mandatory "#field"), and the name must be a manager
//     declared in this file — anything else is left untouched;
//   - values of the keys `model` and `model_name` are never resolved (they are model identifiers of
//     the shape "provider/model");
//   - nothing inside `secret_managers:` itself is resolved (its credentials come from the
//     environment: os.environ/NAME or ${NAME});
//   - a reference that cannot be resolved fails the load (fail closed). Once a value has been read,
//     later loads (reload) get the last good value when the manager is unreachable.
type SecretManager struct {
	Name string `yaml:"name"` // reference prefix; default = type
	Type string `yaml:"type"` // vault | aliyun_kms

	// vault (HashiCorp Vault, KV version 2)
	Address      string `yaml:"address"`
	Namespace    string `yaml:"namespace"`
	Auth         string `yaml:"auth"` // token (default) | approle
	Token        string `yaml:"token"`
	TokenFile    string `yaml:"token_file"`
	RoleID       string `yaml:"role_id"`
	SecretID     string `yaml:"secret_id"`
	AppRoleMount string `yaml:"approle_mount"` // default approle
	Mount        string `yaml:"mount"`         // optional fixed KV v2 mount; default: first path segment of the reference
	CAFile       string `yaml:"ca_file"`
	SkipTLS      bool   `yaml:"skip_tls_verify"`

	// aliyun_kms (阿里云 KMS 凭据管家)
	Region          string `yaml:"region"`
	Endpoint        string `yaml:"endpoint"`
	AccessKeyID     string `yaml:"access_key_id"`
	AccessKeySecret string `yaml:"access_key_secret"`
	SecurityToken   string `yaml:"security_token"`

	Timeout  Duration `yaml:"timeout"`   // per request, default 5s
	CacheTTL Duration `yaml:"cache_ttl"` // default 5m; also the background refresh interval
	// AdminAPIPrefixes restricts which paths models / credentials created through the management
	// API may reference (path prefixes, e.g. ["secret/stllm/providers"]). Empty = any path except
	// the secrets the `general:` section itself references.
	AdminAPIPrefixes []string `yaml:"admin_api_prefixes"`
}

// secretPool keeps resolvers (their caches and last-good values) alive across config loads.
var secretPool = secretmgr.NewPool(16)

// builtinSecretTypes are manager types; a reference-shaped value naming one of them without a
// matching `secret_managers` entry is reported instead of being sent somewhere as a literal.
var builtinSecretTypes = map[string]bool{"vault": true, "aliyun_kms": true}

// secretSkipKeys are mapping keys whose values are never treated as references.
var secretSkipKeys = map[string]bool{"model": true, "model_name": true}

// secretResolveTimeout bounds all secret manager calls of one config load.
const secretResolveTimeout = 30 * time.Second

func (m *SecretManager) fingerprint() string {
	h := sha256.New()
	for _, s := range []string{m.Name, m.Type, m.Address, m.Namespace, m.Auth, m.Token, m.TokenFile, m.RoleID, m.SecretID,
		m.AppRoleMount, m.Mount, m.CAFile, fmt.Sprint(m.SkipTLS), m.Region, m.Endpoint, m.AccessKeyID, m.AccessKeySecret,
		m.SecurityToken, m.Timeout.D().String(), m.CacheTTL.D().String()} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (m *SecretManager) build() (secretmgr.Resolver, error) {
	switch m.Type {
	case "vault":
		return secretmgr.NewVault(secretmgr.VaultConfig{
			Name: m.Name, Address: m.Address, Namespace: m.Namespace, Auth: m.Auth, Token: m.Token, TokenFile: m.TokenFile,
			RoleID: m.RoleID, SecretID: m.SecretID, AppRoleMount: m.AppRoleMount, Mount: m.Mount,
			CAFile: m.CAFile, SkipTLSVerify: m.SkipTLS, Timeout: m.Timeout.D(), CacheTTL: m.CacheTTL.D(),
		})
	case "aliyun_kms":
		return secretmgr.NewAliyunKMS(secretmgr.AliyunKMSConfig{
			Name: m.Name, Region: m.Region, Endpoint: m.Endpoint, AccessKeyID: m.AccessKeyID,
			AccessKeySecret: m.AccessKeySecret, SecurityToken: m.SecurityToken,
			Timeout: m.Timeout.D(), CacheTTL: m.CacheTTL.D(),
		})
	}
	return nil, fmt.Errorf("不支持的 type %q (可选: vault, aliyun_kms)", m.Type)
}

// topLevelNode returns the value node of a top-level key of the document.
func topLevelNode(root *yaml.Node, key string) *yaml.Node {
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil
	}
	top := root.Content[0]
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value == key {
			return top.Content[i+1]
		}
	}
	return nil
}

// resolveSecretRefs builds the secret managers declared in the document (environment references
// are already resolved) and replaces every secret reference in the rest of the document by its
// value. It returns the registry (nil when no manager is declared) and the registry version
// observed BEFORE resolving, so a later change is never missed by the rotation watcher.
func resolveSecretRefs(root *yaml.Node) (*secretmgr.Registry, uint64, error) {
	var managers []SecretManager
	if n := topLevelNode(root, "secret_managers"); n != nil {
		if err := n.Decode(&managers); err != nil {
			return nil, 0, fmt.Errorf("secret_managers 解析失败: %w", err)
		}
	}
	var resolvers []secretmgr.Resolver
	seen := map[string]bool{}
	for i := range managers {
		m := &managers[i]
		m.Type = strings.ToLower(strings.TrimSpace(m.Type))
		if m.Name == "" {
			m.Name = m.Type
		}
		if !secretmgr.ValidScheme(m.Name) {
			return nil, 0, fmt.Errorf("secret_managers[%d]: name %q 无效 (小写字母开头, 仅含小写字母、数字、_、-)", i, m.Name)
		}
		if seen[m.Name] {
			return nil, 0, fmt.Errorf("secret_managers[%d]: name %q 重复", i, m.Name)
		}
		seen[m.Name] = true
		res, err := secretPool.Get(m.fingerprint(), m.build)
		if err != nil {
			return nil, 0, fmt.Errorf("secret_managers[%d] (%s): %w", i, m.Name, err)
		}
		resolvers = append(resolvers, res)
	}
	var reg *secretmgr.Registry
	if len(resolvers) > 0 {
		var err error
		if reg, err = secretmgr.NewRegistry(resolvers...); err != nil {
			return nil, 0, err
		}
		for i := range managers {
			reg.SetAdminPrefixes(managers[i].Name, managers[i].AdminAPIPrefixes)
		}
	}
	version := reg.Version()

	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return reg, version, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), secretResolveTimeout)
	defer cancel()
	var failures []string
	top := root.Content[0]
	for i := 0; i+1 < len(top.Content); i += 2 {
		section := top.Content[i].Value
		if section == "secret_managers" {
			continue
		}
		walkSecretRefs(ctx, reg, top.Content[i+1], section, section == "general", &failures)
	}
	if len(failures) > 0 {
		return nil, 0, fmt.Errorf("配置引用的密钥无法解析: %s", strings.Join(failures, "; "))
	}
	return reg, version, nil
}

func walkSecretRefs(ctx context.Context, reg *secretmgr.Registry, n *yaml.Node, key string, protect bool, failures *[]string) {
	switch n.Kind {
	case yaml.ScalarNode:
		if secretSkipKeys[key] {
			return
		}
		scheme, _, _, ok := secretmgr.ParseRef(n.Value)
		if !ok {
			return
		}
		if !reg.Has(scheme) {
			if builtinSecretTypes[scheme] {
				*failures = append(*failures, fmt.Sprintf("第 %d 行 %s: 引用了未在 secret_managers 中声明的密钥管理器 %q", n.Line, key, scheme))
			}
			return
		}
		val, err := reg.Resolve(ctx, n.Value)
		if err != nil {
			*failures = append(*failures, fmt.Sprintf("第 %d 行 %s (%s): %v", n.Line, key, n.Value, err))
			return
		}
		if protect {
			reg.Protect(n.Value)
		}
		n.Value = val
		n.Tag, n.Style = "!!str", 0 // a secret is always a string, whatever it looks like
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			walkSecretRefs(ctx, reg, n.Content[i+1], n.Content[i].Value, protect, failures)
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			walkSecretRefs(ctx, reg, c, key, protect, failures)
		}
	case yaml.AliasNode:
		// The anchor's node is visited where it is defined.
	}
}
