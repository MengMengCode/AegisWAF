package handlers

import (
	"aegiswaf/database"
	"aegiswaf/proxy"
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
)

// ==================== ACME证书申请 ====================

// CreateSiteCertificateACME 申请 ACME 证书
func CreateSiteCertificateACME(c *gin.Context) {
	id := c.Param("id")
	var site database.Site
	if err := database.DB.First(&site, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "站点不存在"})
		return
	}
	if strings.TrimSpace(site.Domain) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "站点域名为空"})
		return
	}
	if strings.TrimSpace(site.Status) != "active" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "站点未启用，无法申请证书"})
		return
	}

	var req struct {
		ACMEEmail     string `json:"acme_email" binding:"required"`
		ChallengeType string `json:"challenge_type"`
		Method        string `json:"method"`
		CA            string `json:"ca"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	acmeEmail := strings.ToLower(strings.TrimSpace(req.ACMEEmail))
	if acmeEmail == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请选择 ACME 账号（邮箱）"})
		return
	}
	challengeType := strings.ToLower(strings.TrimSpace(req.ChallengeType))
	if challengeType == "" {
		challengeType = strings.ToLower(strings.TrimSpace(req.Method))
	}
	if challengeType == "" {
		challengeType = "http-01"
	}
	if challengeType != "http-01" && challengeType != "dns-01" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "不支持的 challenge_type"})
		return
	}

	allowed := getAllowedACMEAccounts()
	if len(allowed) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "系统未配置 ACME 账号，请先添加"})
		return
	}
	if !isACMEAccountAllowed(acmeEmail, allowed) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "所选 ACME 账号不在允许列表中"})
		return
	}

	ca := strings.ToLower(strings.TrimSpace(req.CA))
	acmeDir := ""
	switch ca {
	case "", "default":
		acmeDir = ""
	case "letsencrypt", "le":
		acmeDir = "https://acme-v02.api.letsencrypt.org/directory"
	case "zerossl", "zero-ssl":
		acmeDir = "https://acme.zerossl.com/v2/DV90"
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "不支持的 CA"})
		return
	}
	if acmeDir == "https://acme.zerossl.com/v2/DV90" {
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
		ACMEDirectoryURL: strings.TrimSpace(acmeDir),
		ChallengeType:    challengeType,
		Status:           "running",
		Message:          "正在创建 ACME 订单",
	}
	if err := database.DB.Create(&cert).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建证书记录失败"})
		return
	}

	if challengeType == "dns-01" {
		handleDNS01Challenge(c, &cert, acmeEmail, acmeDir, domains)
		return
	}

	// HTTP-01：异步签发
	_ = database.DB.Model(&database.SiteCertificate{}).Where("id = ?", cert.ID).
		Updates(map[string]any{"status": "running", "message": "正在申请证书"}).Error
	go issueHTTP01Async(cert.ID, cert.ACMEEmail, cert.ACMEDirectoryURL, domains)

	c.JSON(http.StatusOK, gin.H{"data": cert})
}

// ConfirmSiteCertificateACMEDNS DNS-01确认
func ConfirmSiteCertificateACMEDNS(c *gin.Context) {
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
	if cert.Type != "acme" || strings.TrimSpace(cert.ChallengeType) != "dns-01" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "该证书不是 DNS-01 ACME 证书"})
		return
	}
	acmeEmail := strings.ToLower(strings.TrimSpace(cert.ACMEEmail))
	if acmeEmail == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ACME证书缺少邮箱"})
		return
	}
	acmeDir := strings.TrimSpace(cert.ACMEDirectoryURL)
	if strings.TrimSpace(cert.ACMEOrderURL) == "" || strings.TrimSpace(cert.ACMEChallenges) == "" || strings.TrimSpace(cert.Domains) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "缺少 DNS-01 订单信息"})
		return
	}

	var domains []string
	_ = json.Unmarshal([]byte(cert.Domains), &domains)
	var challenges []proxy.ACMEChallengeState
	_ = json.Unmarshal([]byte(cert.ACMEChallenges), &challenges)
	if len(domains) == 0 || len(challenges) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "DNS-01 订单信息无效"})
		return
	}

	_ = database.DB.Model(&database.SiteCertificate{}).Where("id = ?", cert.ID).
		Updates(map[string]any{"status": "running", "message": "正在验证 DNS 记录"}).Error
	certPEM, keyPEM, notAfter, issuer, err := proxy.ConfirmSANDNS01Order(acmeEmail, acmeDir, strings.TrimSpace(cert.ACMEOrderURL), challenges, domains)
	if err != nil {
		_ = database.DB.Model(&database.SiteCertificate{}).Where("id = ?", cert.ID).
			Updates(map[string]any{"status": "failed", "message": "申请失败：" + err.Error()}).Error
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	_ = database.DB.Model(&database.SiteCertificate{}).Where("id = ?", cert.ID).
		Updates(map[string]any{"status": "success", "message": "申请成功", "cert_pem": certPEM, "key_pem": keyPEM, "not_after": notAfter, "issuer": issuer}).Error
	_ = database.DB.First(&cert, cert.ID).Error
	c.JSON(http.StatusOK, gin.H{"data": cert})
}

// handleDNS01Challenge 处理DNS-01挑战
func handleDNS01Challenge(c *gin.Context, cert *database.SiteCertificate, acmeEmail, acmeDir string, domains []string) {
	_, finalizeURL, challenges, records, err := proxy.StartSANDNS01Order(acmeEmail, strings.TrimSpace(acmeDir), domains)
	if err != nil {
		_ = database.DB.Model(&database.SiteCertificate{}).Where("id = ?", cert.ID).
			Updates(map[string]any{"status": "failed", "message": "创建 DNS-01 订单失败：" + err.Error()}).Error
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建 DNS-01 订单失败：" + err.Error()})
		return
	}

	if len(records) == 0 {
		certPEM, keyPEM, notAfter, issuer, err := proxy.FinalizeSANOrder(acmeEmail, strings.TrimSpace(acmeDir), finalizeURL, domains)
		if err != nil {
			_ = database.DB.Model(&database.SiteCertificate{}).Where("id = ?", cert.ID).
				Updates(map[string]any{"status": "failed", "message": "申请失败：" + err.Error(), "acme_order_url": finalizeURL}).Error
			c.JSON(http.StatusInternalServerError, gin.H{"error": "申请失败：" + err.Error()})
			return
		}
		_ = database.DB.Model(&database.SiteCertificate{}).Where("id = ?", cert.ID).
			Updates(map[string]any{"status": "success", "message": "申请成功（无需 DNS 记录）", "acme_order_url": finalizeURL, "cert_pem": certPEM, "key_pem": keyPEM, "not_after": notAfter, "issuer": issuer}).Error
		_ = database.DB.First(cert, cert.ID).Error
		c.JSON(http.StatusOK, gin.H{"data": cert})
		return
	}
	chJSON, _ := json.Marshal(challenges)
	recJSON, _ := json.Marshal(records)
	_ = database.DB.Model(&database.SiteCertificate{}).Where("id = ?", cert.ID).
		Updates(map[string]any{
			"status":          "pending",
			"message":         "请配置 DNS TXT 记录",
			"acme_order_url":  finalizeURL,
			"acme_challenges": string(chJSON),
			"dns_records":     string(recJSON),
		}).Error
	_ = database.DB.First(cert, cert.ID).Error
	c.JSON(http.StatusOK, gin.H{"data": cert})
}

// issueHTTP01Async 异步签发HTTP-01证书
func issueHTTP01Async(certID uint, email string, dir string, domains []string) {
	certPEM, keyPEM, notAfter, issuer, err := proxy.IssueSANHTTP01(email, strings.TrimSpace(dir), domains)
	if err != nil {
		_ = database.DB.Model(&database.SiteCertificate{}).Where("id = ?", certID).
			Updates(map[string]any{"status": "failed", "message": "申请失败：" + err.Error()}).Error
		return
	}
	_ = database.DB.Model(&database.SiteCertificate{}).Where("id = ?", certID).
		Updates(map[string]any{"status": "success", "message": "申请成功", "cert_pem": certPEM, "key_pem": keyPEM, "not_after": notAfter, "issuer": issuer}).Error
}

// buildDomainList 构建域名列表
func buildDomainList(site database.Site) []string {
	domains := []string{normalizeDomain(site.Domain)}
	if strings.TrimSpace(site.ExtraDomains) != "" {
		var extra []string
		if err := json.Unmarshal([]byte(site.ExtraDomains), &extra); err == nil {
			for _, d := range extra {
				dn := normalizeDomain(d)
				if dn != "" {
					domains = append(domains, dn)
				}
			}
		}
	}

	domainSet := map[string]bool{}
	uniq := make([]string, 0, len(domains))
	for _, d := range domains {
		dn := normalizeDomain(d)
		if dn == "" || domainSet[dn] {
			continue
		}
		domainSet[dn] = true
		uniq = append(uniq, dn)
	}
	sort.Strings(uniq)
	return uniq
}

// getAllowedACMEAccounts 获取允许的ACME账号列表
func getAllowedACMEAccounts() []string {
	var allowedAccounts []string
	if raw, ok := database.GetSetting("acme_accounts"); ok && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &allowedAccounts)
	}
	return allowedAccounts
}

// isACMEAccountAllowed 检查ACME账号是否允许
func isACMEAccountAllowed(email string, allowed []string) bool {
	for _, a := range allowed {
		if strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(email)) {
			return true
		}
	}
	return false
}
