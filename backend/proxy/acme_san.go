package proxy

import (
	"aegiswaf/config"
	"aegiswaf/database"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
	"gorm.io/gorm"
)

type DNSRecord struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

type ACMEChallengeState struct {
	Domain       string `json:"domain"`
	AuthzURL     string `json:"authz_url"`
	ChallengeURL string `json:"challenge_url"`
	Token        string `json:"token"`
	RecordName   string `json:"record_name"`
	RecordValue  string `json:"record_value"`
}

func normalizeDomainLower(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func uniqueSortedDomains(domains []string) []string {
	m := map[string]bool{}
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		dn := normalizeDomainLower(d)
		if dn == "" {
			continue
		}
		if m[dn] {
			continue
		}
		m[dn] = true
		out = append(out, dn)
	}
	sort.Strings(out)
	return out
}

func getACMEDirectoryURL() string {
	if config.AppConfig != nil {
		u := strings.TrimSpace(config.AppConfig.Security.ACMEDirectoryURL)
		if u != "" {
			return u
		}
	}
	return acme.LetsEncryptURL
}

func isZeroSSLDirectory(u string) bool {
	uu := strings.ToLower(strings.TrimSpace(u))
	return strings.Contains(uu, "zerossl.com")
}

func getZeroSSLEABFromSettingsOrConfig() (string, string) {
	// 1) Prefer system settings (runtime configurable)
	kid := ""
	if v, ok := database.GetSetting("zerossl_eab_kid"); ok {
		kid = strings.TrimSpace(v)
	}
	keyRaw := ""
	if v, ok := database.GetSetting("zerossl_eab_hmac_key"); ok {
		keyRaw = strings.TrimSpace(v)
	}
	if kid != "" && keyRaw != "" {
		return kid, keyRaw
	}

	// 2) Fallback to config.yaml / env
	if config.AppConfig != nil {
		kid2 := strings.TrimSpace(config.AppConfig.Security.ZeroSSLEABKID)
		key2 := strings.TrimSpace(config.AppConfig.Security.ZeroSSLEABHMACKey)
		if kid2 != "" && key2 != "" {
			return kid2, key2
		}
	}
	return "", ""
}

// IsZeroSSLEABConfigured tells whether ZeroSSL EAB is configured either in system settings or config.
func IsZeroSSLEABConfigured() bool {
	kid, key := getZeroSSLEABFromSettingsOrConfig()
	return strings.TrimSpace(kid) != "" && strings.TrimSpace(key) != ""
}

func decodeEABKey(s string) ([]byte, error) {
	ss := strings.TrimSpace(s)
	if ss == "" {
		return nil, errors.New("empty eab key")
	}
	// Prefer base64 variants; fall back to raw bytes.
	if b, err := base64.StdEncoding.DecodeString(ss); err == nil && len(b) > 0 {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(ss); err == nil && len(b) > 0 {
		return b, nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(ss); err == nil && len(b) > 0 {
		return b, nil
	}
	return []byte(ss), nil
}

func externalAccountBindingFor(directoryURL string) (*acme.ExternalAccountBinding, error) {
	if !isZeroSSLDirectory(directoryURL) {
		return nil, nil
	}
	kid, keyRaw := getZeroSSLEABFromSettingsOrConfig()
	if kid == "" || keyRaw == "" {
		return nil, errors.New("ZeroSSL 需要先设置 EAB（KID/HMAC Key）")
	}
	key, err := decodeEABKey(keyRaw)
	if err != nil {
		return nil, err
	}
	return &acme.ExternalAccountBinding{KID: kid, Key: key}, nil
}

func loadOrCreateAccountKey(email string) (crypto.Signer, error) {
	e := strings.ToLower(strings.TrimSpace(email))
	if e == "" {
		return nil, errors.New("missing acme_email")
	}

	var row database.ACMEAccountKey
	err := database.DB.Where("email = ?", e).First(&row).Error
	if err == nil {
		block, _ := pem.Decode([]byte(row.KeyPEM))
		if block == nil {
			return nil, errors.New("invalid stored ACME account key")
		}
		// try EC first
		if k, kerr := x509.ParseECPrivateKey(block.Bytes); kerr == nil {
			return k, nil
		}
		// then PKCS8
		pk, kerr := x509.ParsePKCS8PrivateKey(block.Bytes)
		if kerr == nil {
			if s, ok := pk.(crypto.Signer); ok {
				return s, nil
			}
		}
		return nil, errors.New("unsupported stored ACME account key")
	}
	if err != gorm.ErrRecordNotFound {
		return nil, err
	}

	// create new ECDSA P-256 account key
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	row = database.ACMEAccountKey{Email: e, KeyPEM: pemKey}
	if err := database.DB.Create(&row).Error; err != nil {
		return nil, err
	}
	return key, nil
}

func newACMEClient(email string, directoryURL string) (*acme.Client, error) {
	key, err := loadOrCreateAccountKey(email)
	if err != nil {
		return nil, err
	}
	dir := strings.TrimSpace(directoryURL)
	if dir == "" {
		dir = getACMEDirectoryURL()
	}
	c := &acme.Client{Key: key, DirectoryURL: dir, UserAgent: "aegiswaf"}

	eab, err := externalAccountBindingFor(dir)
	if err != nil {
		return nil, err
	}
	// Ensure registration exists
	acct := &acme.Account{Contact: []string{"mailto:" + strings.ToLower(strings.TrimSpace(email))}}
	if eab != nil {
		acct.ExternalAccountBinding = eab
	}
	regCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err = c.Register(regCtx, acct, acme.AcceptTOS)
	if err != nil {
		// Many CAs return an ACME error when the account already exists.
		// In that case, GetReg will load the existing account associated with c.Key.
		if _, err2 := c.GetReg(regCtx, ""); err2 != nil {
			// If we can't fetch the existing account either, bubble up the register error.
			return nil, err
		}
	}
	return c, nil
}

func buildSANCSR(domains []string) (leafKeyPEM string, csrDER []byte, err error) {
	// leaf key
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", nil, err
	}
	keyDER := x509.MarshalPKCS1PrivateKey(key)
	leafKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyDER}))

	req := &x509.CertificateRequest{DNSNames: domains}
	csrDER, err = x509.CreateCertificateRequest(rand.Reader, req, key)
	if err != nil {
		return "", nil, err
	}
	return leafKeyPEM, csrDER, nil
}

// FinalizeSANOrder finalizes an already-authorized ACME order and returns the issued certificate.
// This is useful for DNS-01 flows where the CA reuses an already-valid authorization and doesn't
// require presenting DNS records again.
func FinalizeSANOrder(acmeEmail string, directoryURL string, finalizeURL string, domains []string) (certPEM string, keyPEM string, notAfter string, issuer string, err error) {
	ds := uniqueSortedDomains(domains)
	if len(ds) == 0 {
		return "", "", "", "", errors.New("no domains")
	}
	fin := strings.TrimSpace(finalizeURL)
	if fin == "" {
		return "", "", "", "", errors.New("missing finalize_url")
	}
	client, err := newACMEClient(acmeEmail, directoryURL)
	if err != nil {
		return "", "", "", "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	keyPEM, csrDER, err := buildSANCSR(ds)
	if err != nil {
		return "", "", "", "", err
	}
	der, _, err := client.CreateOrderCert(ctx, fin, csrDER, true)
	if err != nil {
		return "", "", "", "", err
	}
	certPEM, err = certDERToPEM(der)
	if err != nil {
		return "", "", "", "", err
	}
	notAfter, issuer = parseLeafInfo(certPEM)
	return certPEM, keyPEM, notAfter, issuer, nil
}

func certDERToPEM(der [][]byte) (string, error) {
	if len(der) == 0 {
		return "", errors.New("empty cert")
	}
	var b strings.Builder
	for _, d := range der {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: d})
	}
	return b.String(), nil
}

func parseLeafInfo(certPEM string) (notAfter string, issuer string) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return "", ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", ""
	}
	iss := strings.TrimSpace(cert.Issuer.CommonName)
	if iss == "" {
		iss = strings.TrimSpace(cert.Issuer.String())
	}
	return cert.NotAfter.Format(time.RFC3339), iss
}

// IssueSANHTTP01 issues a single SAN certificate covering all domains using HTTP-01.
func IssueSANHTTP01(acmeEmail string, directoryURL string, domains []string) (certPEM string, keyPEM string, notAfter string, issuer string, err error) {
	ds := uniqueSortedDomains(domains)
	if len(ds) == 0 {
		return "", "", "", "", errors.New("no domains")
	}
	client, err := newACMEClient(acmeEmail, directoryURL)
	if err != nil {
		return "", "", "", "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(ds...))
	if err != nil {
		return "", "", "", "", err
	}

	// fulfill authz
	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return "", "", "", "", err
		}
		var chal *acme.Challenge
		for i := range authz.Challenges {
			if authz.Challenges[i].Type == "http-01" {
				chal = authz.Challenges[i]
				break
			}
		}
		if chal == nil {
			return "", "", "", "", fmt.Errorf("no http-01 challenge for %s", authz.Identifier.Value)
		}

		keyAuth, err := client.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return "", "", "", "", err
		}
		putHTTP01Token(chal.Token, keyAuth)
		_, _ = client.Accept(ctx, chal)
		_, err = client.WaitAuthorization(ctx, authzURL)
		deleteHTTP01Token(chal.Token)
		if err != nil {
			return "", "", "", "", err
		}
	}

	keyPEM, csrDER, err := buildSANCSR(ds)
	if err != nil {
		return "", "", "", "", err
	}

	der, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return "", "", "", "", err
	}
	certPEM, err = certDERToPEM(der)
	if err != nil {
		return "", "", "", "", err
	}
	notAfter, issuer = parseLeafInfo(certPEM)
	return certPEM, keyPEM, notAfter, issuer, nil
}

// StartSANDNS01Order creates an ACME order and returns the TXT records required for DNS-01 validation.
// It does not finalize; caller must confirm via ConfirmSANDNS01Order after user configures DNS.
func StartSANDNS01Order(acmeEmail string, directoryURL string, domains []string) (orderURL string, finalizeURL string, challenges []ACMEChallengeState, records []DNSRecord, err error) {
	ds := uniqueSortedDomains(domains)
	if len(ds) == 0 {
		return "", "", nil, nil, errors.New("no domains")
	}
	client, err := newACMEClient(acmeEmail, directoryURL)
	if err != nil {
		return "", "", nil, nil, err
	}
	// DNS-01: 这里仅创建订单并读取挑战信息，应该快速返回给前端。
	// 过长的超时会导致接口卡住，用户体验很差。
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(ds...))
	if err != nil {
		return "", "", nil, nil, err
	}

	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return "", "", nil, nil, err
		}
		d := normalizeDomainLower(authz.Identifier.Value)
		// If already valid, CA may omit other challenge types; no DNS action required.
		if strings.EqualFold(strings.TrimSpace(authz.Status), acme.StatusValid) {
			continue
		}
		var chal *acme.Challenge
		for i := range authz.Challenges {
			if strings.EqualFold(strings.TrimSpace(authz.Challenges[i].Type), "dns-01") {
				chal = authz.Challenges[i]
				break
			}
		}
		if chal == nil {
			types := make([]string, 0, len(authz.Challenges))
			for i := range authz.Challenges {
				if authz.Challenges[i] == nil {
					continue
				}
				tt := strings.TrimSpace(authz.Challenges[i].Type)
				if tt != "" {
					types = append(types, tt)
				}
			}
			return "", "", nil, nil, fmt.Errorf("no dns-01 challenge for %s (got: %s)", d, strings.Join(types, ","))
		}
		val, err := client.DNS01ChallengeRecord(chal.Token)
		if err != nil {
			return "", "", nil, nil, err
		}
		rname := "_acme-challenge." + d
		challenges = append(challenges, ACMEChallengeState{Domain: d, AuthzURL: authzURL, ChallengeURL: chal.URI, Token: chal.Token, RecordName: rname, RecordValue: val})
		records = append(records, DNSRecord{Type: "TXT", Name: rname, Value: val})
	}

	return order.URI, order.FinalizeURL, challenges, records, nil
}

func txtHasValue(name string, want string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	vals, err := net.DefaultResolver.LookupTXT(ctx, name)
	if err != nil {
		return false
	}
	for _, v := range vals {
		if strings.TrimSpace(v) == strings.TrimSpace(want) {
			return true
		}
	}
	return false
}

// ConfirmSANDNS01Order validates DNS records and finalizes the order to obtain a SAN certificate.
func ConfirmSANDNS01Order(acmeEmail string, directoryURL string, finalizeURL string, challenges []ACMEChallengeState, domains []string) (certPEM string, keyPEM string, notAfter string, issuer string, err error) {
	ds := uniqueSortedDomains(domains)
	if len(ds) == 0 {
		return "", "", "", "", errors.New("no domains")
	}
	client, err := newACMEClient(acmeEmail, directoryURL)
	if err != nil {
		return "", "", "", "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// verify DNS is set
	for _, st := range challenges {
		if !txtHasValue(st.RecordName, st.RecordValue) {
			return "", "", "", "", fmt.Errorf("DNS 记录未生效：%s TXT %s", st.RecordName, st.RecordValue)
		}
	}

	// accept and wait
	for _, st := range challenges {
		chal, err := client.GetChallenge(ctx, st.ChallengeURL)
		if err != nil {
			return "", "", "", "", err
		}
		_, _ = client.Accept(ctx, chal)
		_, err = client.WaitAuthorization(ctx, st.AuthzURL)
		if err != nil {
			return "", "", "", "", err
		}
	}

	keyPEM, csrDER, err := buildSANCSR(ds)
	if err != nil {
		return "", "", "", "", err
	}
	der, _, err := client.CreateOrderCert(ctx, finalizeURL, csrDER, true)
	if err != nil {
		return "", "", "", "", err
	}
	certPEM, err = certDERToPEM(der)
	if err != nil {
		return "", "", "", "", err
	}
	notAfter, issuer = parseLeafInfo(certPEM)
	return certPEM, keyPEM, notAfter, issuer, nil
}

// Auto-renewal: re-issue HTTP-01 ACME certificates within 7 days before expiry.
func StartCertificateAutoRenewer(ctx context.Context) {
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			autoRenewOnce()
		}
	}
}

func autoRenewOnce() {
	// Find ACME certs that are expiring soon and are currently in use by the site.
	var sites []database.Site
	database.DB.Where("ssl_enabled = ? AND ssl_cert_id <> 0", true).Find(&sites)
	for _, s := range sites {
		var cur database.SiteCertificate
		if err := database.DB.First(&cur, s.SSLCertID).Error; err != nil {
			continue
		}
		if cur.Type != "acme" || strings.TrimSpace(cur.Status) != "success" {
			continue
		}
		if strings.TrimSpace(cur.ChallengeType) != "" && strings.TrimSpace(cur.ChallengeType) != "http-01" {
			// DNS-01 cannot be auto-renewed without user action.
			continue
		}
		if strings.TrimSpace(cur.NotAfter) == "" {
			continue
		}
		exp, err := time.Parse(time.RFC3339, strings.TrimSpace(cur.NotAfter))
		if err != nil {
			continue
		}
		if time.Until(exp) > 7*24*time.Hour {
			continue
		}

		// Domains list
		domains := []string{s.Domain}
		if strings.TrimSpace(cur.Domains) != "" {
			var ds []string
			if err := json.Unmarshal([]byte(cur.Domains), &ds); err == nil {
				domains = ds
			}
		}

		// Create new cert record
		newCert := database.SiteCertificate{
			SiteID:           s.ID,
			Domain:           s.Domain,
			Domains:          cur.Domains,
			Type:             "acme",
			ACMEEmail:        strings.ToLower(strings.TrimSpace(cur.ACMEEmail)),
			ACMEDirectoryURL: strings.TrimSpace(cur.ACMEDirectoryURL),
			ChallengeType:    "http-01",
			Status:           "running",
			Message:          "自动续期：正在申请新证书",
		}
		if err := database.DB.Create(&newCert).Error; err != nil {
			continue
		}

		dir := strings.TrimSpace(newCert.ACMEDirectoryURL)
		go func(siteID uint, oldCertID uint, certID uint, email string, directoryURL string, domains []string) {
			certPEM, keyPEM, notAfter, issuer, err := IssueSANHTTP01(email, directoryURL, domains)
			if err != nil {
				_ = database.DB.Model(&database.SiteCertificate{}).Where("id = ?", certID).
					Updates(map[string]any{"status": "failed", "message": "自动续期失败：" + err.Error()}).Error
				return
			}
			_ = database.DB.Model(&database.SiteCertificate{}).Where("id = ?", certID).
				Updates(map[string]any{"status": "success", "message": "自动续期成功", "cert_pem": certPEM, "key_pem": keyPEM, "not_after": notAfter, "issuer": issuer}).Error

			// Switch active site cert if still using old cert
			var site database.Site
			if err := database.DB.First(&site, siteID).Error; err != nil {
				return
			}
			if site.SSLCertID != oldCertID {
				return
			}
			site.SSLCertID = certID
			site.SSLCert = certPEM
			site.SSLKey = keyPEM
			site.ACMEEmail = email
			_ = database.DB.Save(&site).Error
			RefreshSiteCache()
		}(s.ID, cur.ID, newCert.ID, newCert.ACMEEmail, dir, domains)
	}
}
