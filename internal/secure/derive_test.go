package secure

import (
	"bytes"
	"testing"
)

func TestPurposeMAC(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	mk := func(kind, sec, purpose string) func([]byte) []byte {
		t.Helper()
		f, err := PurposeMAC(kind, sec, purpose)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	msg := []byte("message")
	base := mk("standard", secret, "sso-session/")(msg)
	if len(base) != 32 || !bytes.Equal(base, mk("", secret, "sso-session/")(msg)) {
		t.Fatal("MAC must be deterministic, 32 bytes, and \"\" must mean standard")
	}
	for name, other := range map[string][]byte{
		"other purpose": mk("standard", secret, "sso-session/2")(msg),
		"other secret":  mk("standard", "fedcba9876543210fedcba9876543210", "sso-session/")(msg),
		"other suite":   mk("gm", secret, "sso-session/")(msg),
		"other message": mk("standard", secret, "sso-session/")([]byte("messagf")),
	} {
		if bytes.Equal(base, other) {
			t.Errorf("%s produced the same tag", name)
		}
	}
	// The purpose key is independent of the key-hash pepper: a MAC over a key is not its stored hash.
	s, _ := New("standard", secret)
	if s.HashKey("message") == string(base) || len(mk("gm", secret, "x")(msg)) != 32 {
		t.Fatal("subkeys must be independent")
	}
	for _, bad := range [][3]string{{"standard", "short", "p"}, {"standard", secret, ""}, {"rot13", secret, "p"}} {
		if _, err := PurposeMAC(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("PurposeMAC(%q, %q, %q) must fail", bad[0], bad[1], bad[2])
		}
	}
}
