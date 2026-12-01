// Package effector is the API side of effector agents (docs/effectors/wire-interface.md):
// delivery signing (Standard Webhooks v1a, Ed25519) and the delivery keys agents verify
// signatures with, and agents' effector registrations.
package effector

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"

	"github.com/compliance-framework/api/internal/config"
	"github.com/compliance-framework/api/sdk/types"
)

// Standard Webhooks headers (https://www.standardwebhooks.com/).
const (
	HeaderWebhookID        = "webhook-id"
	HeaderWebhookTimestamp = "webhook-timestamp"
	HeaderWebhookSignature = "webhook-signature"
)

// SignatureVersion is the Standard Webhooks asymmetric (Ed25519) signature version.
const SignatureVersion = "v1a"

// AlgEd25519 is the only delivery key algorithm.
const AlgEd25519 = "Ed25519"

// ErrNoSigningKey is returned by LoadSigner when no key is configured.
var ErrNoSigningKey = errors.New("no effector signing key configured")

// Key is one delivery key pair.
type Key struct {
	Kid     string
	Public  ed25519.PublicKey
	private ed25519.PrivateKey
}

// NewKey wraps a private key.
func NewKey(priv ed25519.PrivateKey) *Key {
	pub := priv.Public().(ed25519.PublicKey)
	return &Key{Kid: Kid(pub), Public: pub, private: priv}
}

// Kid is the key ID: the first 16 hex characters of the SHA-256 of the raw public key.
func Kid(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])[:16]
}

// Signer signs deliveries with the current key and publishes the current and next public
// keys. One key pair for the whole API.
type Signer struct {
	current *Key
	next    *Key
}

// NewSigner builds a signer from the current and (optional) next private keys.
func NewSigner(current, next ed25519.PrivateKey) *Signer {
	s := &Signer{current: NewKey(current)}
	if next != nil {
		s.next = NewKey(next)
	}
	return s
}

// LoadSigner reads CCF_EFFECTOR_SIGNING_KEY and, if set, CCF_EFFECTOR_SIGNING_KEY_NEXT
// (PKCS#8 PEM Ed25519 private keys, as `openssl genpkey -algorithm ed25519` writes them).
func LoadSigner(cfg *config.EffectorConfig) (*Signer, error) {
	if cfg == nil || cfg.SigningKeyPath == "" {
		return nil, ErrNoSigningKey
	}
	current, err := ReadPrivateKeyFile(cfg.SigningKeyPath)
	if err != nil {
		return nil, fmt.Errorf("effector signing key: %w", err)
	}
	var next ed25519.PrivateKey
	if cfg.SigningKeyNextPath != "" {
		if next, err = ReadPrivateKeyFile(cfg.SigningKeyNextPath); err != nil {
			return nil, fmt.Errorf("next effector signing key: %w", err)
		}
	}
	return NewSigner(current, next), nil
}

// ReadPrivateKeyFile reads a PEM Ed25519 private key file.
func ReadPrivateKeyFile(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePrivateKeyPEM(raw)
}

// ParsePrivateKeyPEM parses a PKCS#8 PEM Ed25519 private key.
func ParsePrivateKeyPEM(raw []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key is %T, want Ed25519", key)
	}
	return priv, nil
}

// MarshalPrivateKeyPEM encodes a private key as PKCS#8 PEM (tests and tooling).
func MarshalPrivateKeyPEM(priv ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// CurrentKid is the kid deliveries are signed with.
func (s *Signer) CurrentKid() string {
	return s.current.Kid
}

// DeliveryKeys are the public keys agents verify deliveries with: the current key and, during
// a rotation, the next one. Public keys are base64 (standard encoding) of the raw 32 bytes.
func (s *Signer) DeliveryKeys() []types.DeliveryKey {
	if s == nil {
		return []types.DeliveryKey{}
	}
	out := []types.DeliveryKey{publish(s.current, types.DeliveryKeyCurrent)}
	if s.next != nil {
		out = append(out, publish(s.next, types.DeliveryKeyNext))
	}
	return out
}

func publish(k *Key, status string) types.DeliveryKey {
	return types.DeliveryKey{Kid: k.Kid, Alg: AlgEd25519, PublicKey: base64.StdEncoding.EncodeToString(k.Public), Status: status}
}

// SignedContent is what a v1a signature covers: "{webhook-id}.{webhook-timestamp}.{body}".
func SignedContent(id string, timestamp int64, body []byte) []byte {
	ts := strconv.FormatInt(timestamp, 10)
	out := make([]byte, 0, len(id)+len(ts)+len(body)+2)
	out = append(out, id...)
	out = append(out, '.')
	out = append(out, ts...)
	out = append(out, '.')
	return append(out, body...)
}

// Sign returns the webhook-signature header value: "v1a,<base64 signature>".
func (s *Signer) Sign(id string, timestamp int64, body []byte) string {
	sig := ed25519.Sign(s.current.private, SignedContent(id, timestamp, body))
	return SignatureVersion + "," + base64.StdEncoding.EncodeToString(sig)
}

// Headers returns the signed delivery headers for body.
func (s *Signer) Headers(id string, timestamp int64, body []byte) http.Header {
	h := http.Header{}
	h.Set(HeaderWebhookID, id)
	h.Set(HeaderWebhookTimestamp, strconv.FormatInt(timestamp, 10))
	h.Set(HeaderWebhookSignature, s.Sign(id, timestamp, body))
	h.Set(types.EffectorProtocolHeader, types.EffectorProtocolVersion)
	h.Set("Content-Type", "application/json")
	return h
}
