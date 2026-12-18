package vaultline

import (
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/CryptoNext-Security/cryptonext-go-challenge/connector"
)

const unknownAlgorithm = "Unknown"

// certificateDER returns the DER of a PEM encoded certificate, without parsing
// the certificate itself.
func certificateDER(pemText string) ([]byte, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("PEM block type %q, want CERTIFICATE", block.Type)
	}
	return block.Bytes, nil
}

// fingerprint is the lowercase hex SHA-256 of a certificate DER.
func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// parseAsset builds an Asset from a PEM encoded certificate. ParentID is left
// empty: it is not in the certificate.
func parseAsset(pemText string) (connector.Asset, error) {
	der, err := certificateDER(pemText)
	if err != nil {
		return connector.Asset{}, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return connector.Asset{}, err
	}
	algorithm, size := publicKey(cert)
	signature := unknownAlgorithm
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		signature = cert.SignatureAlgorithm.String()
	}
	return connector.Asset{
		ID:                 fingerprint(cert.Raw),
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		NotBefore:          cert.NotBefore,
		NotAfter:           cert.NotAfter,
		KeyAlgorithm:       algorithm,
		KeySize:            size,
		SignatureAlgorithm: signature,
		IsCA:               cert.IsCA,
	}, nil
}

// publicKey returns the algorithm and size in bits of the certificate's key.
// The size is 0 for a key type this connector does not know.
func publicKey(cert *x509.Certificate) (string, int) {
	key := cert.PublicKey
	if key == nil {
		// ParseCertificate leaves X25519 keys out, ParsePKIXPublicKey reads
		// them. On error key stays nil and the algorithm is reported below.
		key, _ = x509.ParsePKIXPublicKey(cert.RawSubjectPublicKeyInfo)
	}
	switch k := key.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	case *ecdh.PublicKey:
		if k.Curve() == ecdh.X25519() {
			return "X25519", 256
		}
	case *dsa.PublicKey:
		return "DSA", k.P.BitLen()
	}
	if cert.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm {
		return cert.PublicKeyAlgorithm.String(), 0
	}
	return unknownAlgorithm, 0
}
