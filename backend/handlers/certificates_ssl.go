package handlers

import (
	"aegiswaf/database"
	"aegiswaf/proxy"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

// ==================== SSL申请与任务管理 ====================

// ApplySSL 申请SSL证书（旧接口兼容）
func ApplySSL(c *gin.Context) {
	id := c.Param("id")
	var site database.Site
	if err := database.DB.First(&site, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "站点不存在"})
		return
	}

	var req struct {
		Method    string `json:"method"`
		ACMEEmail string `json:"acme_email"`
		CertPEM   string `json:"cert_pem"`
		KeyPEM    string `json:"key_pem"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	method := strings.ToLower(strings.TrimSpace(req.Method))
	if method == "" {
		method = "acme"
	}

	if method == "manual" {
		certPEM := strings.TrimSpace(req.CertPEM)
		keyPEM := strings.TrimSpace(req.KeyPEM)
		if certPEM == "" || keyPEM == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "手动上传需要提供证书和私钥"})
			return
		}
		if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "证书与私钥不匹配：" + err.Error()})
			return
		}
		site.SSLEnabled = true
		site.SSLCert = certPEM
		site.SSLKey = keyPEM
		database.DB.Save(&site)
		proxy.RefreshSiteCache()
		c.JSON(http.StatusOK, gin.H{"data": site})
		return
	}

	// ACME 方式
	acmeEmail := strings.ToLower(strings.TrimSpace(req.ACMEEmail))
	if acmeEmail == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ACME 方式需要提供邮箱"})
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

	site.ACMEEmail = acmeEmail
	database.DB.Save(&site)

	domains := buildDomainList(site)
	if len(domains) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "域名不能为空"})
		return
	}
	domainsJSON, _ := json.Marshal(domains)

	cert := database.SiteCertificate{
		SiteID:        site.ID,
		Domain:        normalizeDomain(site.Domain),
		Domains:       string(domainsJSON),
		Type:          "acme",
		ACMEEmail:     acmeEmail,
		ChallengeType: "http-01",
		Status:        "running",
		Message:       "正在申请证书",
	}
	if err := database.DB.Create(&cert).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建证书记录失败"})
		return
	}

	go issueHTTP01Async(cert.ID, cert.ACMEEmail, cert.ACMEDirectoryURL, domains)

	c.JSON(http.StatusOK, gin.H{"data": cert, "message": "证书申请已提交"})
}

// CreateSSLIssueTask 创建 SSL 证书申请任务
func CreateSSLIssueTask(c *gin.Context) {
	var req struct {
		SiteID    uint   `json:"site_id" binding:"required"`
		ACMEEmail string `json:"acme_email" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var site database.Site
	if err := database.DB.First(&site, req.SiteID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "站点不存在"})
		return
	}

	acmeEmail := strings.ToLower(strings.TrimSpace(req.ACMEEmail))
	if acmeEmail == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请提供 ACME 邮箱"})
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

	task := database.SSLIssueTask{
		SiteID:    site.ID,
		Domain:    normalizeDomain(site.Domain),
		ACMEEmail: acmeEmail,
		Status:    "running",
		Message:   "正在申请证书",
	}
	if err := database.DB.Create(&task).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建任务失败"})
		return
	}

	go runSSLIssueTask(task.ID, site, acmeEmail)

	c.JSON(http.StatusOK, gin.H{"data": task})
}

// GetSSLIssueTask 查询 SSL 证书申请任务进度
func GetSSLIssueTask(c *gin.Context) {
	id := c.Param("id")
	var task database.SSLIssueTask
	if err := database.DB.First(&task, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "任务不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": task})
}

// runSSLIssueTask 异步执行SSL申请任务
func runSSLIssueTask(taskID uint, site database.Site, acmeEmail string) {
	domains := buildDomainList(site)
	if len(domains) == 0 {
		_ = database.DB.Model(&database.SSLIssueTask{}).Where("id = ?", taskID).
			Updates(map[string]any{"status": "failed", "message": "域名为空"}).Error
		return
	}

	certPEM, keyPEM, notAfter, issuer, err := proxy.IssueSANHTTP01(acmeEmail, "", domains)
	if err != nil {
		_ = database.DB.Model(&database.SSLIssueTask{}).Where("id = ?", taskID).
			Updates(map[string]any{"status": "failed", "message": "申请失败：" + err.Error()}).Error
		return
	}

	domainsJSON, _ := json.Marshal(domains)
	cert := database.SiteCertificate{
		SiteID:        site.ID,
		Domain:        normalizeDomain(site.Domain),
		Domains:       string(domainsJSON),
		Type:          "acme",
		ACMEEmail:     acmeEmail,
		ChallengeType: "http-01",
		CertPEM:       certPEM,
		KeyPEM:        keyPEM,
		NotAfter:      notAfter,
		Issuer:        issuer,
		Status:        "success",
		Message:       "申请成功",
	}
	_ = database.DB.Create(&cert).Error

	_ = database.DB.Model(&database.SSLIssueTask{}).Where("id = ?", taskID).
		Updates(map[string]any{"status": "success", "message": "申请成功", "cert_pem": certPEM, "key_pem": keyPEM}).Error
}

// GetSiteWhitelistOld 获取站点白名单（旧接口）
func GetSiteWhitelistOld(c *gin.Context) {
	id := c.Param("id")
	siteID, _ := strconv.ParseUint(id, 10, 32)
	var whitelist []database.WhitelistIP
	database.DB.Where("site_id = ?", siteID).Find(&whitelist)
	c.JSON(http.StatusOK, gin.H{"data": whitelist})
}

// AddSiteWhitelistOld 添加站点白名单（旧接口）
func AddSiteWhitelistOld(c *gin.Context) {
	id := c.Param("id")
	siteID, _ := strconv.ParseUint(id, 10, 32)
	var whitelist database.WhitelistIP
	if err := c.ShouldBindJSON(&whitelist); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	whitelist.SiteID = uint(siteID)
	whitelist.IP = strings.TrimSpace(whitelist.IP)
	whitelist.CIDR = strings.TrimSpace(whitelist.CIDR)
	whitelist.Comment = strings.TrimSpace(whitelist.Comment)
	if whitelist.IP == "" && whitelist.CIDR != "" {
		whitelist.IP = whitelist.CIDR
	}
	if whitelist.IP == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ip 或 cidr 至少填写一个"})
		return
	}
	if err := database.DB.Create(&whitelist).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "添加白名单失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": whitelist})
}

// DeleteSiteWhitelistOld 删除站点白名单（旧接口）
func DeleteSiteWhitelistOld(c *gin.Context) {
	wid := c.Param("wid")
	if err := database.DB.Delete(&database.WhitelistIP{}, wid).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除白名单失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
}
