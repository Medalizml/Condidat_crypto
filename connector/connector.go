// Package connector defines the contract every CLM connector implements.
//
// A connector reads certificates from a vendor's certificate lifecycle
// management (CLM) API and returns them as Assets, one page at a time.
package connector

import (
	"context"
	"time"
)

// Connector reads the certificate inventory of one CLM vendor.
type Connector interface {
	// Scan returns one page of the vendor inventory.
	//
	// The returned ScanResult is never nil when err is nil, and its Assets
	// slice is never nil: an empty page is an empty slice.
	Scan(ctx context.Context, req PageRequest) (*ScanResult, error)
}

// PageRequest selects a page of the inventory.
type PageRequest struct {
	// Page is the 0-based page number: the first page is 0.
	Page int `json:"page"`
	// PageSize is the number of assets per page.
	PageSize int `json:"pageSize"`
}

// PageDetails describes the page returned by Scan.
type PageDetails struct {
	// TotalElements is the number of assets in the whole inventory.
	TotalElements int `json:"totalElements"`
	// PageNumber is the 0-based number of this page.
	PageNumber int `json:"pageNumber"`
	// PageSize is the page size used to compute this page.
	PageSize int `json:"pageSize"`
	// NumberOfElementsInPage is the number of assets in this page.
	NumberOfElementsInPage int `json:"numberOfElementsInPage"`
}

// ScanResult is one page of assets.
type ScanResult struct {
	// Assets is never nil.
	Assets []Asset     `json:"assets"`
	Page   PageDetails `json:"page"`
}

// Asset is a certificate found in the vendor inventory.
type Asset struct {
	// ID is the lowercase hex SHA-256 fingerprint of the certificate DER.
	ID      string `json:"id"`
	Subject string `json:"subject"`
	Issuer  string `json:"issuer"`

	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`

	// KeyAlgorithm is the public key algorithm, e.g. "RSA", "ECDSA", "Ed25519".
	KeyAlgorithm string `json:"keyAlgorithm"`
	// KeySize is the public key size in bits (RSA modulus, curve size).
	KeySize int `json:"keySize"`
	// SignatureAlgorithm is the algorithm the issuer signed with, e.g. "SHA256-RSA".
	SignatureAlgorithm string `json:"signatureAlgorithm"`

	// ParentID is the ID of the issuing CA certificate, empty if unknown.
	ParentID string `json:"parentId"`
	IsCA     bool   `json:"isCA"`
}
