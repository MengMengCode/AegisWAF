package handlers

import (
	"aegiswaf/database"
	"aegiswaf/proxy"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// ==================== SSL证书管理 ====================

// GetSiteCertInfo 获取站点证书信息（从 ACME 缓存解析到期时间）
func GetSiteCertInfo(c *gin.Context) {
	id := c.Param("id")
	var site database.Site
	if err := database.DB.First(&site, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "站点不存在"})
		return
	}

	if !site.SSLEnabled {
		c.JSON(http.StatusOK, gin.H{"ssl_enabled": false})
		return
	}

	if strings.TrimSpace(site.SSLCert) != "" {
		notAfter, issuer := parseCertPEM([]byte(site.SSLCert))
		c.JSON(http.StatusOK, gin.H{
			"ssl_enabled": true,
			"cert_source": "manual",
			"not_after":   notAfter,
			"issuer":      issuer,
		})
		return
	}

	domain := strings.TrimSpace(site.Domain)
	if domain == "" {
		c.JSON(http.StatusOK, gin.H{"ssl_enabled": true, "cert_source": "acme", "status": "pending"})
		return
	}
	acmeEmail := strings.ToLower(strings.TrimSpace(site.ACMEEmail))
	if acmeEmail == "" {
		c.JSON(http.StatusOK, gin.H{"ssl_enabled": true, "cert_source": "acme", "status": "no_acme_email"})
		return
	}

	cacheKeyECDSA := proxy.AutocertCacheKey(acmeEmail, domain)
	cacheKeyRSA := proxy.AutocertCacheKey(acmeEmail, domain+"+rsa")

	var cache database.ACMECertCache
	err := database.DB.Where("cache_key = ?", cacheKeyECDSA).First(&cache).Error
	if err != nil {
		if err == gorm.ErrRecordNotFound {
			err2 := database.DB.Where("cache_key = ?", cacheKeyRSA).First(&cache).Error
			if err2 != nil {
				c.JSON(http.StatusOK, gin.H{"ssl_enabled": true, "cert_source": "acme", "status": "not_issued"})
				return
			}
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "查询缓存失败"})
			return
		}
	}

	if len(cache.Data) == 0 {
		c.JSON(http.StatusOK, gin.H{"ssl_enabled": true, "cert_source": "acme", "status": "empty"})
		return
	}

	rest := cache.Data
	_, rest = pem.Decode(rest)
	if len(rest) == 0 {
		c.JSON(http.StatusOK, gin.H{"ssl_enabled": true, "cert_source": "acme", "status": "invalid_pem"})
		return
	}

	notAfter, issuer := parseCertPEM(rest)
	c.JSON(http.StatusOK, gin.H{
		"ssl_enabled": true,
		"cert_source": "acme",
		"not_after":   notAfter,
		"issuer":      issuer,
	})
}

// GetSiteCertificates 获取站点证书列表
func GetSiteCertificates(c *gin.Context) {
	id := c.Param("id")
	var site database.Site
	if err := database.DB.First(&site, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "站点不存在"})
		return
	}

	var certs []database.SiteCertificate
	database.DB.Where("site_id = ?", site.ID).Order("id DESC").Find(&certs)
	c.JSON(http.StatusOK, gin.H{"data": certs})
}

// GetAllCertificates 获取全部站点证书列表
func GetAllCertificates(c *gin.Context) {
	var certs []database.SiteCertificate
	database.DB.Order("id DESC").Find(&certs)
	c.JSON(http.StatusOK, gin.H{"data": certs})
}

// GetCertificateDetail 获取单个证书详情
func GetCertificateDetail(c *gin.Context) {
	id := c.Param("id")
	var cert database.SiteCertificate
	if err := database.DB.First(&cert, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "证书不存在"})
		return
	}

	var certInfo struct {
		CN            string   `json:"cn"`
		DNSNames      []string `json:"dns_names"`
		NotBefore     string   `json:"not_before"`
		NotAfter      string   `json:"not_after"`
		Issuer        string   `json:"issuer"`
		SerialNumber  string   `json:"serial_number"`
		SignatureAlgo string   `json:"signature_algo"`
		PublicKeyAlgo string   `json:"public_key_algo"`
		PublicKeyBits int      `json:"public_key_bits"`
	}

	certPEM := strings.TrimSpace(cert.CertPEM)
	if certPEM != "" {
		block, _ := pem.Decode([]byte(certPEM))
		if block != nil && block.Type == "CERTIFICATE" {
			if parsed, err := x509.ParseCertificate(block.Bytes); err == nil {
				certInfo.CN = strings.TrimSpace(parsed.Subject.CommonName)
				certInfo.DNSNames = parsed.DNSNames
				certInfo.NotBefore = parsed.NotBefore.Format(time.RFC3339)
				certInfo.NotAfter = parsed.NotAfter.Format(time.RFC3339)
				certInfo.SerialNumber = parsed.SerialNumber.String()
				certInfo.SignatureAlgo = parsed.SignatureAlgorithm.String()
				certInfo.PublicKeyAlgo = parsed.PublicKeyAlgorithm.String()

				issuer := strings.TrimSpace(parsed.Issuer.CommonName)
				if issuer == "" && len(parsed.Issuer.Organization) > 0 {
					issuer = strings.TrimSpace(parsed.Issuer.Organization[0])
				}
				certInfo.Issuer = issuer

				switch pub := parsed.PublicKey.(type) {
				case *rsa.PublicKey:
					certInfo.PublicKeyBits = pub.N.BitLen()
				case *ecdsa.PublicKey:
					certInfo.PublicKeyBits = pub.Curve.Params().BitSize
				}
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"data": gin.H{
			"id":             cert.ID,
			"site_id":        cert.SiteID,
			"domain":         cert.Domain,
			"domains":        cert.Domains,
			"type":           cert.Type,
			"acme_email":     cert.ACMEEmail,
			"challenge_type": cert.ChallengeType,
			"cert_pem":       cert.CertPEM,
			"key_pem":        cert.KeyPEM,
			"not_after":      cert.NotAfter,
			"issuer":         cert.Issuer,
			"status":         cert.Status,
			"message":        cert.Message,
			"cert_info":      certInfo,
		},
	})
}

// InspectManualCertificate 解析手工证书 PEM
func InspectManualCertificate(c *gin.Context) {
	var req struct {
		CertPEM string `json:"cert_pem" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	certPEM := strings.TrimSpace(req.CertPEM)
	if certPEM == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "证书不能为空"})
		return
	}

	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无法解析证书 PEM"})
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "证书解析失败：" + err.Error()})
		return
	}

	cn := strings.TrimSpace(cert.Subject.CommonName)
	dnsNames := make([]string, 0, len(cert.DNSNames))
	for _, n := range cert.DNSNames {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" {
			dnsNames = append(dnsNames, n)
		}
	}

	issuer := strings.TrimSpace(cert.Issuer.CommonName)
	if issuer == "" && len(cert.Issuer.Organization) > 0 {
		issuer = strings.TrimSpace(cert.Issuer.Organization[0])
	}

	c.JSON(http.StatusOK, gin.H{
		"cn":        cn,
		"dns_names": dnsNames,
		"not_after": cert.NotAfter.Format(time.RFC3339),
		"issuer":    issuer,
	})
}

// parseCertPEM 解析证书PEM获取到期时间和颁发者
func parseCertPEM(data []byte) (notAfter, issuer string) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", ""
	}
	return cert.NotAfter.Format(time.RFC3339), cert.Issuer.CommonName
}
