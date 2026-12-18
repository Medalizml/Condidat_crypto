package vaultline

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/CryptoNext-Security/cryptonext-go-challenge/connector"
)

var (
	testNotBefore = time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	testNotAfter  = time.Date(2031, 6, 7, 8, 9, 10, 0, time.UTC)
)

func newECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// newCertificate returns the DER of a certificate for publicKey, signed by
// signer.
func newCertificate(t *testing.T, name string, isCA bool, publicKey any, signer crypto.Signer) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             testNotBefore,
		NotAfter:              testNotAfter,
		IsCA:                  isCA,
		BasicConstraintsValid: true,
	}
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: "Test CA"}}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// newX25519Certificate works around CreateCertificate refusing X25519 keys: it
// renames the key of an Ed25519 certificate (OID 1.3.101.112 to 1.3.101.110).
func newX25519Certificate(t *testing.T) []byte {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der := newCertificate(t, "x25519", false, public, newECDSAKey(t))
	ed25519OID, x25519OID := []byte{0x06, 0x03, 0x2b, 0x65, 0x70}, []byte{0x06, 0x03, 0x2b, 0x65, 0x6e}
	if bytes.Count(der, ed25519OID) != 1 {
		t.Fatal("want the Ed25519 OID once")
	}
	return bytes.Replace(der, ed25519OID, x25519OID, 1)
}

func toPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func sha256Hex(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func TestParseAsset(t *testing.T) {
	signer := newECDSAKey(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	edKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name      string
		der       []byte
		isCA      bool
		algorithm string
		size      int
	}{
		{"rsa", newCertificate(t, "rsa", false, &rsaKey.PublicKey, signer), false, "RSA", 2048},
		{"ecdsa", newCertificate(t, "ecdsa", true, &newECDSAKey(t).PublicKey, signer), true, "ECDSA", 256},
		{"ed25519", newCertificate(t, "ed25519", false, edKey, signer), false, "Ed25519", 256},
		{"x25519", newX25519Certificate(t), false, "X25519", 256},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseAsset(toPEM(test.der))
			if err != nil {
				t.Fatal(err)
			}
			want := connector.Asset{
				ID:                 sha256Hex(test.der),
				Subject:            "CN=" + test.name,
				Issuer:             "CN=Test CA",
				NotBefore:          testNotBefore,
				NotAfter:           testNotAfter,
				KeyAlgorithm:       test.algorithm,
				KeySize:            test.size,
				SignatureAlgorithm: "ECDSA-SHA256",
				IsCA:               test.isCA,
			}
			if got != want {
				t.Errorf("got  %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestParseAssetKeepsUnknownAlgorithms(t *testing.T) {
	der := newX25519Certificate(t)
	// An OID nobody assigned to a key type (1.3.101.127).
	der = bytes.Replace(der, []byte{0x06, 0x03, 0x2b, 0x65, 0x6e}, []byte{0x06, 0x03, 0x2b, 0x65, 0x7f}, 1)
	got, err := parseAsset(toPEM(der))
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyAlgorithm != "Unknown" || got.KeySize != 0 {
		t.Errorf("got %s %d, want Unknown 0", got.KeyAlgorithm, got.KeySize)
	}
}

func TestParseAssetRejectsUnreadable(t *testing.T) {
	der := newCertificate(t, "leaf", false, &newECDSAKey(t).PublicKey, newECDSAKey(t))
	tests := map[string]string{
		"empty":      "",
		"not PEM":    "not a certificate",
		"wrong type": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"bad DER":    toPEM(der[:len(der)/2]),
	}
	for name, input := range tests {
		if _, err := parseAsset(input); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
