package handlers

import (
	"aegiswaf/database"
	"aegiswaf/proxy"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// ==================== 证书续期与手工导入 ====================

// RenewSiteCertificate 手动续期证书
func RenewSiteCertificate(c *gin.Context) {
	id := c.Param("id")
	cid := c.Param("cid")
	var site database.Site
	if err := database.DB.First(&site, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "站点不存在"})
		return
	}
	var old database.SiteCertificate
	if err := database.DB.First(&old, cid).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "证书不存在"})
		return
	}
	if old.SiteID != site.ID {
		c.JSON(http.StatusBadRequest, gin.H{"error": "证书不属于该站点"})
		return
	}
	if old.Type != "acme" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "仅支持 ACME 证书续期"})
		return
	}

	var req struct {
		ChallengeType string `json:"challenge_type"`
		Method        string `json:"method"`
		ACMEEmail     string `json:"acme_email"`
		CA            string `json:"ca"`
	}
	_ = c.ShouldBindJSON(&req)
	challengeType := strings.ToLower(strings.TrimSpace(req.ChallengeType))
	if challengeType == "" {
		challengeType = strings.ToLower(strings.TrimSpace(req.Method))
	}
	if challengeType == "" {
		challengeType = strings.ToLower(strings.TrimSpace(old.ChallengeType))
	}
	if challengeType == "" {
		challengeType = "http-01"
	}

	if challengeType != "http-01" && challengeType != "dns-01" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "不支持的 challenge_type"})
		return
	}

	acmeEmail := strings.ToLower(strings.TrimSpace(req.ACMEEmail))
	if acmeEmail == "" {
		acmeEmail = strings.ToLower(strings.TrimSpace(old.ACMEEmail))
	}
	if acmeEmail == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "缺少 ACME 账号（邮箱）"})
		return
	}

	allowed := getAllowedACMEAccounts()
	if len(allowed) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "系统未配置 ACME 账号"})
		return
	}
	if !isACMEAccountAllowed(acmeEmail, allowed) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "所选 ACME 账号不在允许列表中"})
		return
	}

	ca := strings.ToLower(strings.TrimSpace(req.CA))
	acmeDir := strings.TrimSpace(old.ACMEDirectoryURL)
	if ca != "" && ca != "default" {
		switch ca {
		case "letsencrypt", "le":
			acmeDir = "https://acme-v02.api.letsencrypt.org/directory"
		case "zerossl", "zero-ssl":
			acmeDir = "https://acme.zerossl.com/v2/DV90"
		default:
			c.JSON(http.StatusBadRequest, gin.H{"error": "不支持的 CA"})
			return
		}
	}
	if strings.TrimSpace(acmeDir) == "https://acme.zerossl.com/v2/DV90" {
		if !proxy.IsZeroSSLEABConfigured() {
			c.JSON(http.StatusBadRequest, gin.H{"error": "ZeroSSL 需要先设置 EAB"})
			return
		}
	}

	domains := buildDomainList(site)
	if len(domains) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "域名不能为空"})
		return
	}
	domainsJSON, _ := json.Marshal(domains)

	cert := database.SiteCertificate{
		SiteID:           site.ID,
		Domain:           normalizeDomain(site.Domain),
		Domains:          string(domainsJSON),
		Type:             "acme",
		ACMEEmail:        acmeEmail,
		ACMEDirectoryURL: acmeDir,
		ChallengeType:    challengeType,
		Status:           "running",
		Message:          "手动续期：正在创建 ACME 订单",
	}
	if err := database.DB.Create(&cert).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建证书记录失败"})
		return
	}

	if challengeType == "dns-01" {
		handleDNS01Challenge(c, &cert, acmeEmail, acmeDir, domains)
		return
	}

	_ = database.DB.Model(&database.SiteCertificate{}).Where("id = ?", cert.ID).
		Updates(map[string]any{"status": "running", "message": "正在申请证书"}).Error
	go issueHTTP01Async(cert.ID, cert.ACMEEmail, cert.ACMEDirectoryURL, domains)

	c.JSON(http.StatusOK, gin.H{"data": cert})
}

// CreateSiteCertificateManual 导入手工证书
func CreateSiteCertificateManual(c *gin.Context) {
	id := c.Param("id")
	var site database.Site
	if err := database.DB.First(&site, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "站点不存在"})
		return
	}

	var req struct {
		CertPEM string `json:"cert_pem" binding:"required"`
		KeyPEM  string `json:"key_pem" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	certPEM := strings.TrimSpace(req.CertPEM)
	keyPEM := strings.TrimSpace(req.KeyPEM)
	if certPEM == "" || keyPEM == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "证书和私钥不能为空"})
		return
	}

	notAfter, issuer := parseCertPEM([]byte(certPEM))
	cert := database.SiteCertificate{
		SiteID:   site.ID,
		Domain:   normalizeDomain(site.Domain),
		Type:     "manual",
		CertPEM:  certPEM,
		KeyPEM:   keyPEM,
		NotAfter: notAfter,
		Issuer:   issuer,
		Status:   "success",
		Message:  "手工导入成功",
	}
	if err := database.DB.Create(&cert).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建证书记录失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"data": cert})
}

// DeleteSiteCertificate 删除证书
func DeleteSiteCertificate(c *gin.Context) {
	id := c.Param("id")
	cid := c.Param("cid")
	var site database.Site
	if err := database.DB.First(&site, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "站点不存在"})
		return
	}
	var cert database.SiteCertificate
	if err := database.DB.First(&cert, cid).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "证书不存在"})
		return
	}
	if cert.SiteID != site.ID {
		c.JSON(http.StatusBadRequest, gin.H{"error": "证书不属于该站点"})
		return
	}

	if cert.Type == "acme" && strings.TrimSpace(cert.ACMEEmail) != "" {
		acmeEmail := strings.ToLower(strings.TrimSpace(cert.ACMEEmail))
		var domains []string
		if strings.TrimSpace(cert.Domains) != "" {
			_ = json.Unmarshal([]byte(cert.Domains), &domains)
		}
		if len(domains) == 0 && strings.TrimSpace(cert.Domain) != "" {
			domains = []string{normalizeDomain(cert.Domain)}
		}
		for _, d := range domains {
			dn := normalizeDomain(d)
			if dn == "" {
				continue
			}
			cacheKey := proxy.AutocertCacheKey(acmeEmail, dn)
			_ = database.DB.Where("cache_key = ?", cacheKey).Delete(&database.ACMECertCache{}).Error
		}
	}

	if err := database.DB.Delete(&cert).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除证书失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
}
