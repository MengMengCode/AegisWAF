package proxy

import (
	"aegiswaf/database"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"
)

func parseIssuedCertNotAfter(cacheData []byte) (time.Time, error) {
	if len(cacheData) == 0 {
		return time.Time{}, errors.New("empty cache")
	}
	rest := cacheData
	// first block is private key
	_, rest = pem.Decode(rest)
	if len(rest) == 0 {
		return time.Time{}, errors.New("invalid pem")
	}
	block, _ := pem.Decode(rest)
	if block == nil || block.Type != "CERTIFICATE" {
		return time.Time{}, errors.New("no certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return cert.NotAfter, nil
}

func parseIssuedCertInfo(cacheData []byte) (notAfter time.Time, issuer string, err error) {
	if len(cacheData) == 0 {
		return time.Time{}, "", errors.New("empty cache")
	}
	rest := cacheData
	_, rest = pem.Decode(rest) // skip private key
	if len(rest) == 0 {
		return time.Time{}, "", errors.New("invalid pem")
	}
	block, _ := pem.Decode(rest)
	if block == nil || block.Type != "CERTIFICATE" {
		return time.Time{}, "", errors.New("no certificate")
	}
	cert, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		return time.Time{}, "", e
	}
	iss := strings.TrimSpace(cert.Issuer.CommonName)
	if iss == "" {
		iss = strings.TrimSpace(cert.Issuer.String())
	}
	return cert.NotAfter, iss, nil
}

// HasIssuedCert checks whether a valid issued certificate exists in autocert cache for (acmeEmail, domain).
func HasIssuedCert(acmeEmail, domain string) bool {
	email := strings.ToLower(strings.TrimSpace(acmeEmail))
	d := strings.TrimSpace(domain)
	if email == "" || d == "" {
		return false
	}

	keys := []string{
		AutocertCacheKey(email, d),
		AutocertCacheKey(email, d+"+rsa"),
	}

	for _, k := range keys {
		if k == "" {
			continue
		}
		var row database.ACMECertCache
		if err := database.DB.Where("cache_key = ?", k).First(&row).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				continue
			}
			continue
		}
		notAfter, err := parseIssuedCertNotAfter(row.Data)
		if err != nil {
			continue
		}
		// consider it valid if not expired
		if time.Now().Before(notAfter) {
			return true
		}
	}

	return false
}

// GetIssuedCertInfo returns the NotAfter/Issuer of the issued certificate in autocert cache.
// If not found, returns ok=false.
func GetIssuedCertInfo(acmeEmail, domain string) (notAfter time.Time, issuer string, ok bool) {
	email := strings.ToLower(strings.TrimSpace(acmeEmail))
	d := strings.TrimSpace(domain)
	if email == "" || d == "" {
		return time.Time{}, "", false
	}

	keys := []string{
		AutocertCacheKey(email, d),
		AutocertCacheKey(email, d+"+rsa"),
	}
	for _, k := range keys {
		if k == "" {
			continue
		}
		var row database.ACMECertCache
		if err := database.DB.Where("cache_key = ?", k).First(&row).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				continue
			}
			continue
		}
		nA, iss, err := parseIssuedCertInfo(row.Data)
		if err != nil {
			continue
		}
		if time.Now().Before(nA) {
			return nA, iss, true
		}
	}
	return time.Time{}, "", false
}

// DeleteIssuedCert deletes domain certificate cache entries (domain and domain+rsa) for the specified ACME email.
// It does NOT delete the ACME account key.
func DeleteIssuedCert(acmeEmail, domain string) {
	email := strings.ToLower(strings.TrimSpace(acmeEmail))
	d := strings.TrimSpace(domain)
	if email == "" || d == "" {
		return
	}
	c := dbAutocertCache{Prefix: autocertCachePrefix(email)}
	_ = c.Delete(context.Background(), d)
	_ = c.Delete(context.Background(), d+"+rsa")
}

// IssueCertificate proactively triggers ACME issuance for (acmeEmail, domain).
// This blocks until autocert finishes (success or error).
func IssueCertificate(acmeEmail, domain string) error {
	email := strings.ToLower(strings.TrimSpace(acmeEmail))
	d := strings.TrimSpace(domain)
	if email == "" || d == "" {
		return errors.New("missing acme_email or domain")
	}

	mgr := getOrCreateACMEManager(email)
	// Enable HTTP-01 challenge support for proactive issuance.
	_ = mgr.HTTPHandler(nil)
	_, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: d})
	return err
}
