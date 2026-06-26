package handlers

import (
	"aegiswaf/database"
	"aegiswaf/proxy"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// ==================== 站点管理 ====================

// GetSites 获取站点列表
func GetSites(c *gin.Context) {
	var sites []database.Site
	database.DB.Find(&sites)

	type siteWithDNS struct {
		database.Site
		DNSStatus string `json:"dns_status"`
		SSLReady  bool   `json:"ssl_ready"`
	}
	readyBySite := map[uint]bool{}
	if len(sites) > 0 {
		ids := make([]uint, 0, len(sites))
		for _, s := range sites {
			ids = append(ids, s.ID)
		}
		var certs []database.SiteCertificate
		database.DB.Where("site_id IN ? AND status = ?", ids, "success").Find(&certs)
		for _, c2 := range certs {
			if c2.Type == "manual" {
				readyBySite[c2.SiteID] = true
				continue
			}
			if c2.Type == "acme" {
				if strings.TrimSpace(c2.CertPEM) == "" || strings.TrimSpace(c2.KeyPEM) == "" {
					continue
				}
				if strings.TrimSpace(c2.NotAfter) != "" {
					if exp, err := time.Parse(time.RFC3339, strings.TrimSpace(c2.NotAfter)); err == nil {
						if time.Now().Before(exp) {
							readyBySite[c2.SiteID] = true
						}
						continue
					}
				}
				readyBySite[c2.SiteID] = true
			}
		}
	}

	list := make([]siteWithDNS, 0, len(sites))
	for _, s := range sites {
		sslReady := s.SSLEnabled || readyBySite[s.ID]
		list = append(list, siteWithDNS{Site: s, DNSStatus: getARecordStatus(s.Domain), SSLReady: sslReady})
	}
	c.JSON(http.StatusOK, gin.H{"data": list})
}

// GetSite 获取单个站点
func GetSite(c *gin.Context) {
	id := c.Param("id")
	var site database.Site
	if err := database.DB.First(&site, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "站点不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": site})
}

// CreateSite 创建站点
func CreateSite(c *gin.Context) {
	type createSiteReq struct {
		Domain            string  `json:"domain" binding:"required"`
		ExtraDomains      string  `json:"extra_domains"`
		UpstreamURL       string  `json:"upstream_url" binding:"required"`
		Status            *string `json:"status"`
		ProtectionEnabled *bool   `json:"protection_enabled"`
		SSLEnabled        *bool   `json:"ssl_enabled"`
		SSLCert           string  `json:"ssl_cert"`
		SSLKey            string  `json:"ssl_key"`
		ExcludedPaths     string  `json:"excluded_paths"`
		AllowedCountries  string  `json:"allowed_countries"`
		AIContext         string  `json:"ai_context"`
	}
	var req createSiteReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	status := "inactive"
	if req.Status != nil && strings.TrimSpace(*req.Status) != "" {
		status = strings.TrimSpace(*req.Status)
	}
	protectionEnabled := false
	if req.ProtectionEnabled != nil {
		protectionEnabled = *req.ProtectionEnabled
	}
	sslEnabled := false
	if req.SSLEnabled != nil {
		sslEnabled = *req.SSLEnabled
	}

	mainDomain := normalizeDomain(req.Domain)
	if mainDomain == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "域名不能为空"})
		return
	}
	cleanExtraJSON, extraList, err := sanitizeExtraDomains(mainDomain, req.ExtraDomains)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := ensureDomainsUnique(0, mainDomain, extraList); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	site := database.Site{
		Domain:            mainDomain,
		ExtraDomains:      cleanExtraJSON,
		UpstreamURL:       strings.TrimSpace(req.UpstreamURL),
		Status:            status,
		ProtectionEnabled: protectionEnabled,
		SSLEnabled:        sslEnabled,
		SSLCert:           req.SSLCert,
		SSLKey:            req.SSLKey,
		ExcludedPaths:     req.ExcludedPaths,
		AllowedCountries:  req.AllowedCountries,
		AIContext:         strings.TrimSpace(req.AIContext),
	}
	if !site.SSLEnabled {
		site.SSLCert = ""
		site.SSLKey = ""
	}

	if err := database.DB.Create(&site).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建站点失败"})
		return
	}
	proxy.RefreshSiteCache()
	c.JSON(http.StatusOK, gin.H{"data": site})
}

// UpdateSite 更新站点
func UpdateSite(c *gin.Context) {
	id := c.Param("id")
	var site database.Site
	if err := database.DB.First(&site, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "站点不存在"})
		return
	}

	type updateSiteReq struct {
		Domain            *string `json:"domain"`
		ExtraDomains      *string `json:"extra_domains"`
		UpstreamURL       *string `json:"upstream_url"`
		Status            *string `json:"status"`
		ProtectionEnabled *bool   `json:"protection_enabled"`
		SSLEnabled        *bool   `json:"ssl_enabled"`
		SSLCert           *string `json:"ssl_cert"`
		SSLKey            *string `json:"ssl_key"`
		ACMEEmail         *string `json:"acme_email"`
		ExcludedPaths     *string `json:"excluded_paths"`
		AllowedCountries  *string `json:"allowed_countries"`
		AIContext         *string `json:"ai_context"`
	}
	var req updateSiteReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if req.Domain != nil {
		nextDomain := normalizeDomain(*req.Domain)
		if nextDomain == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "域名不能为空"})
			return
		}
		site.Domain = nextDomain
	}
	if req.UpstreamURL != nil {
		site.UpstreamURL = strings.TrimSpace(*req.UpstreamURL)
	}
	if req.ExtraDomains != nil {
		site.ExtraDomains = strings.TrimSpace(*req.ExtraDomains)
	}
	if req.ExcludedPaths != nil {
		site.ExcludedPaths = *req.ExcludedPaths
	}
	if req.AllowedCountries != nil {
		site.AllowedCountries = *req.AllowedCountries
	}
	if req.AIContext != nil {
		site.AIContext = strings.TrimSpace(*req.AIContext)
	}
	if req.Status != nil {
		nextStatus := strings.TrimSpace(*req.Status)
		if nextStatus == "" {
			nextStatus = "inactive"
		}
		if strings.EqualFold(nextStatus, "active") {
			if getARecordStatus(site.Domain) != "ok" {
				c.JSON(http.StatusBadRequest, gin.H{"error": "DNS A记录异常，无法启用站点"})
				return
			}
		}
		site.Status = nextStatus
	}
	if req.ProtectionEnabled != nil {
		if *req.ProtectionEnabled {
			if getARecordStatus(site.Domain) != "ok" {
				c.JSON(http.StatusBadRequest, gin.H{"error": "DNS A记录异常，无法启用WAF"})
				return
			}
		}
		site.ProtectionEnabled = *req.ProtectionEnabled
	}
	if req.SSLEnabled != nil {
		site.SSLEnabled = *req.SSLEnabled
	}
	if req.SSLCert != nil {
		site.SSLCert = *req.SSLCert
	}
	if req.SSLKey != nil {
		site.SSLKey = *req.SSLKey
	}
	if req.ACMEEmail != nil {
		site.ACMEEmail = strings.TrimSpace(*req.ACMEEmail)
	}

	cleanExtraJSON, extraList, err := sanitizeExtraDomains(site.Domain, site.ExtraDomains)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	site.ExtraDomains = cleanExtraJSON
	if err := ensureDomainsUnique(site.ID, site.Domain, extraList); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if strings.TrimSpace(site.Status) == "" {
		site.Status = "inactive"
	}
	if !site.SSLEnabled {
		site.SSLCert = ""
		site.SSLKey = ""
	}

	if err := database.DB.Save(&site).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新站点失败"})
		return
	}
	proxy.RefreshSiteCache()
	c.JSON(http.StatusOK, gin.H{"data": site})
}

// DeleteSite 删除站点
func DeleteSite(c *gin.Context) {
	id := c.Param("id")
	if err := database.DB.Delete(&database.Site{}, id).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除站点失败"})
		return
	}
	proxy.RefreshSiteCache()
	c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
}

// ==================== 域名工具函数 ====================

func normalizeDomain(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func sanitizeExtraDomains(mainDomain string, extraDomainsJSON string) (string, []string, error) {
	main := normalizeDomain(mainDomain)
	raw := strings.TrimSpace(extraDomainsJSON)
	if raw == "" {
		return "", nil, nil
	}
	var extra []string
	if err := json.Unmarshal([]byte(raw), &extra); err != nil {
		return "", nil, fmt.Errorf("extra_domains 格式错误：%w", err)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(extra))
	for _, d := range extra {
		dn := normalizeDomain(d)
		if dn == "" || dn == main || seen[dn] {
			continue
		}
		seen[dn] = true
		out = append(out, dn)
	}
	if len(out) == 0 {
		return "", nil, nil
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", nil, err
	}
	return string(b), out, nil
}

func ensureDomainsUnique(siteID uint, mainDomain string, extraDomains []string) error {
	newSet := map[string]bool{}
	main := normalizeDomain(mainDomain)
	if main != "" {
		newSet[main] = true
	}
	for _, d := range extraDomains {
		dn := normalizeDomain(d)
		if dn != "" {
			newSet[dn] = true
		}
	}
	if len(newSet) == 0 {
		return errors.New("域名不能为空")
	}

	var sites []database.Site
	q := database.DB
	if siteID != 0 {
		q = q.Where("id <> ?", siteID)
	}
	q.Find(&sites)

	for _, s := range sites {
		existingMain := normalizeDomain(s.Domain)
		if existingMain != "" && newSet[existingMain] {
			return fmt.Errorf("域名已被其他站点使用：%s", existingMain)
		}
		if strings.TrimSpace(s.ExtraDomains) != "" {
			var ex []string
			if err := json.Unmarshal([]byte(s.ExtraDomains), &ex); err == nil {
				for _, d := range ex {
					dn := normalizeDomain(d)
					if dn != "" && newSet[dn] {
						return fmt.Errorf("域名已被其他站点使用：%s", dn)
					}
				}
			}
		}
	}
	return nil
}

// GetSiteWhitelist 获取站点白名单
func GetSiteWhitelist(c *gin.Context) {
	siteID := c.Param("id")
	var rules []database.WhitelistRule
	database.DB.Where("site_id = ?", siteID).Find(&rules)
	c.JSON(http.StatusOK, gin.H{"data": rules})
}

// AddSiteWhitelist 添加站点白名单
func AddSiteWhitelist(c *gin.Context) {
	siteID := c.Param("id")
	var req struct {
		Name        string `json:"name" binding:"required"`
		Type        string `json:"type" binding:"required"`
		Pattern     string `json:"pattern" binding:"required"`
		PatternType string `json:"pattern_type"`
		Description string `json:"description"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var id uint
	fmt.Sscanf(siteID, "%d", &id)
	patternType := strings.TrimSpace(req.PatternType)
	if patternType == "" {
		patternType = "prefix"
	}
	rule := database.WhitelistRule{
		SiteID:      id,
		Name:        req.Name,
		Type:        req.Type,
		Pattern:     req.Pattern,
		PatternType: patternType,
		Description: req.Description,
		Enabled:     true,
	}
	if err := database.DB.Create(&rule).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "添加失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rule})
}

// DeleteSiteWhitelist 删除站点白名单
func DeleteSiteWhitelist(c *gin.Context) {
	ruleID := c.Param("ruleId")
	if err := database.DB.Delete(&database.WhitelistRule{}, ruleID).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
}
