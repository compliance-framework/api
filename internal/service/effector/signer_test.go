package effector

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/sdk/types"
	"github.com/stretchr/testify/require"
)

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return priv
}

// agentVerify is the agent's verification (agent internal/effector/verifier.go), byte for
// byte: decode the published key (base64, std or raw, std or URL alphabet), then accept the
// first v1a signature among the space-separated header entries that verifies over
// "{id}.{trimmed timestamp}.{body}".
func agentVerify(keys []types.DeliveryKey, id, timestamp string, body []byte, header string) error {
	var pubs []ed25519.PublicKey
	for _, k := range keys {
		if k.Alg != "" && !strings.EqualFold(k.Alg, "Ed25519") {
			continue
		}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(strings.TrimSpace(k.PublicKey)); err == nil && len(b) == ed25519.PublicKeySize {
				pubs = append(pubs, ed25519.PublicKey(b))
				break
			}
		}
	}
	msg := []byte(id + "." + strings.TrimSpace(timestamp) + "." + string(body))
	for _, part := range strings.Fields(header) {
		version, sig, ok := strings.Cut(part, ",")
		if !ok || version != "v1a" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(sig)
		if err != nil {
			continue
		}
		for _, k := range pubs {
			if ed25519.Verify(k, msg, raw) {
				return nil
			}
		}
	}
	return errors.New("signature does not verify")
}

func TestSignerVerifiesWithTheAgentAlgorithm(t *testing.T) {
	s := NewSigner(newKey(t), newKey(t))
	body := []byte(`{"type":"effect.apply","effect":{"id":"e1","generation":3}}`)
	h := s.Headers("dlv_abc_3", 1764500000, body)

	require.Equal(t, "dlv_abc_3", h.Get(HeaderWebhookID))
	require.Equal(t, "1764500000", h.Get(HeaderWebhookTimestamp))
	require.Equal(t, "1", h.Get(types.EffectorProtocolHeader))
	require.True(t, strings.HasPrefix(h.Get(HeaderWebhookSignature), "v1a,"))

	keys := s.DeliveryKeys()
	require.NoError(t, agentVerify(keys, h.Get(HeaderWebhookID), h.Get(HeaderWebhookTimestamp), body, h.Get(HeaderWebhookSignature)))
	require.Error(t, agentVerify(keys, "dlv_abc_4", h.Get(HeaderWebhookTimestamp), body, h.Get(HeaderWebhookSignature)), "the id is signed")
	require.Error(t, agentVerify(keys, h.Get(HeaderWebhookID), "1764500001", body, h.Get(HeaderWebhookSignature)), "the timestamp is signed")
	require.Error(t, agentVerify(keys, h.Get(HeaderWebhookID), h.Get(HeaderWebhookTimestamp), append(body, ' '), h.Get(HeaderWebhookSignature)), "the body is signed")
	// Only the next key: a delivery signed with the current one doesn't verify.
	require.Error(t, agentVerify(keys[1:], h.Get(HeaderWebhookID), h.Get(HeaderWebhookTimestamp), body, h.Get(HeaderWebhookSignature)))
}

func TestSignedContentAndKeys(t *testing.T) {
	priv := newKey(t)
	s := NewSigner(priv, nil)
	require.Equal(t, "id.42.{}", string(SignedContent("id", 42, []byte("{}"))))

	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	keys := s.DeliveryKeys()
	require.Len(t, keys, 1)
	require.Equal(t, hex.EncodeToString(sum[:])[:16], keys[0].Kid)
	require.Equal(t, s.CurrentKid(), keys[0].Kid)
	require.Equal(t, "Ed25519", keys[0].Alg)
	require.Equal(t, types.DeliveryKeyCurrent, keys[0].Status)
	raw, err := base64.StdEncoding.DecodeString(keys[0].PublicKey)
	require.NoError(t, err)
	require.Equal(t, []byte(pub), raw)

	sig := s.Sign("id", 42, []byte("{}"))
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sig, "v1a,"))
	require.NoError(t, err)
	require.True(t, ed25519.Verify(pub, []byte("id."+strconv.Itoa(42)+".{}"), decoded))
}

func TestLoadSigner(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, priv ed25519.PrivateKey) string {
		raw, err := MarshalPrivateKeyPEM(priv)
		require.NoError(t, err)
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, raw, 0o600))
		return path
	}
	current, next := newKey(t), newKey(t)
	s, err := LoadSigner(&config.EffectorConfig{SigningKeyPath: write("current.pem", current), SigningKeyNextPath: write("next.pem", next)})
	require.NoError(t, err)
	keys := s.DeliveryKeys()
	require.Len(t, keys, 2)
	require.Equal(t, Kid(current.Public().(ed25519.PublicKey)), keys[0].Kid)
	require.Equal(t, Kid(next.Public().(ed25519.PublicKey)), keys[1].Kid)
	require.Equal(t, types.DeliveryKeyNext, keys[1].Status)

	_, err = LoadSigner(&config.EffectorConfig{})
	require.ErrorIs(t, err, ErrNoSigningKey)
	bad := filepath.Join(dir, "bad.pem")
	require.NoError(t, os.WriteFile(bad, []byte("not a key"), 0o600))
	_, err = LoadSigner(&config.EffectorConfig{SigningKeyPath: bad})
	require.Error(t, err)
	_, err = LoadSigner(&config.EffectorConfig{SigningKeyPath: write("ok.pem", current), SigningKeyNextPath: bad})
	require.ErrorContains(t, err, "next effector signing key")

	// A PKCS#8 key of another type is rejected.
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(ec)
	require.NoError(t, err)
	_, err = ParsePrivateKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	require.ErrorContains(t, err, "want Ed25519")

	var none *Signer
	require.Empty(t, none.DeliveryKeys(), "effectors off: no delivery keys")
	require.NotNil(t, none.DeliveryKeys())
}
