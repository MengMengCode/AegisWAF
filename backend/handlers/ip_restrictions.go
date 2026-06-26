package handlers

import (
	"aegiswaf/database"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// IPRestrictionRuleResponse 返回给前端的规则结构
type IPRestrictionRuleResponse struct {
	ID          uint   `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	SiteID      uint   `json:"site_id"`
	SiteDomain  string `json:"site_domain"` // 站点域名，0时显示"全局"
	Enabled     bool   `json:"enabled"`
	Priority    int    `json:"priority"`
	Action      string `json:"action"`

	IPCondition string   `json:"ip_condition"`
	IPList      []string `json:"ip_list"`

	CountryCondition string   `json:"country_condition"`
	CountryList      []string `json:"country_list"`

	RateLimitEnabled  bool `json:"rate_limit_enabled"`
	RateLimitRequests int  `json:"rate_limit_requests"`
	RateLimitWindow   int  `json:"rate_limit_window"`

	PathCondition string   `json:"path_condition"`
	PathList      []string `json:"path_list"`

	BlockDuration int `json:"block_duration"` // 封禁时长（秒），0表示永久

	ExpiresAt *string `json:"expires_at"` // 规则过期时间，nil表示永久有效

	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

// GetIPRestrictionEnabled 获取IP限制功能全局开关状态
func GetIPRestrictionEnabled(c *gin.Context) {
	var setting database.SystemSetting
	if err := database.DB.Where("`key` = ?", "ip_restriction_enabled").First(&setting).Error; err != nil {
		// 不存在则默认关闭
		c.JSON(http.StatusOK, gin.H{"enabled": false})
		return
	}
	c.JSON(http.StatusOK, gin.H{"enabled": setting.Value == "true"})
}

// SetIPRestrictionEnabled 设置IP限制功能全局开关
func SetIPRestrictionEnabled(c *gin.Context) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	value := "false"
	if req.Enabled {
		value = "true"
	}

	var setting database.SystemSetting
	result := database.DB.Where("`key` = ?", "ip_restriction_enabled").First(&setting)
	if result.Error != nil {
		// 不存在则创建
		setting = database.SystemSetting{
			Key:   "ip_restriction_enabled",
			Value: value,
		}
		database.DB.Create(&setting)
	} else {
		setting.Value = value
		database.DB.Save(&setting)
	}

	c.JSON(http.StatusOK, gin.H{"enabled": req.Enabled})
}

// ListIPRestrictionRules 获取IP限制规则列表
func ListIPRestrictionRules(c *gin.Context) {
	var rules []database.IPRestrictionRule
	query := database.DB.Order("priority DESC, id ASC")

	// 支持按站点筛选
	if siteID := c.Query("site_id"); siteID != "" {
		if id, err := strconv.ParseUint(siteID, 10, 64); err == nil {
			query = query.Where("site_id = ?", id)
		}
	}

	if err := query.Find(&rules).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取规则列表失败"})
		return
	}

	// 获取站点域名映射
	siteMap := make(map[uint]string)
	var sites []database.Site
	database.DB.Select("id, domain").Find(&sites)
	for _, s := range sites {
		siteMap[s.ID] = s.Domain
	}

	// 转换为响应格式
	var responses []IPRestrictionRuleResponse
	for _, rule := range rules {
		resp := ruleToResponse(rule, siteMap)
		responses = append(responses, resp)
	}

	c.JSON(http.StatusOK, gin.H{"data": responses})
}

// GetIPRestrictionRule 获取单个IP限制规则
func GetIPRestrictionRule(c *gin.Context) {
	id := c.Param("id")
	var rule database.IPRestrictionRule
	if err := database.DB.First(&rule, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "规则不存在"})
		return
	}

	// 获取站点域名
	siteMap := make(map[uint]string)
	if rule.SiteID > 0 {
		var site database.Site
		if err := database.DB.First(&site, rule.SiteID).Error; err == nil {
			siteMap[site.ID] = site.Domain
		}
	}

	c.JSON(http.StatusOK, gin.H{"data": ruleToResponse(rule, siteMap)})
}

// CreateIPRestrictionRule 创建IP限制规则
func CreateIPRestrictionRule(c *gin.Context) {
	var req struct {
		Name              string   `json:"name" binding:"required"`
		Description       string   `json:"description"`
		SiteID            uint     `json:"site_id"`
		Enabled           bool     `json:"enabled"`
		Priority          int      `json:"priority"`
		Action            string   `json:"action"`
		IPCondition       string   `json:"ip_condition"`
		IPList            []string `json:"ip_list"`
		CountryCondition  string   `json:"country_condition"`
		CountryList       []string `json:"country_list"`
		RateLimitEnabled  bool     `json:"rate_limit_enabled"`
		RateLimitRequests int      `json:"rate_limit_requests"`
		RateLimitWindow   int      `json:"rate_limit_window"`
		PathCondition     string   `json:"path_condition"`
		PathList          []string `json:"path_list"`
		BlockDuration     int      `json:"block_duration"` // 封禁时长（秒），0表示永久
		ExpiresAt         *string  `json:"expires_at"`     // 规则过期时间 ISO8601格式，null表示永久有效
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// 验证站点存在
	if req.SiteID > 0 {
		var site database.Site
		if err := database.DB.First(&site, req.SiteID).Error; err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "站点不存在"})
			return
		}
	}

	// 设置默认值
	if req.Action == "" {
		req.Action = "block"
	}
	if req.RateLimitWindow <= 0 {
		req.RateLimitWindow = 60
	}

	// 序列化列表为JSON
	ipListJSON, _ := json.Marshal(req.IPList)
	countryListJSON, _ := json.Marshal(req.CountryList)
	pathListJSON, _ := json.Marshal(req.PathList)

	// 解析规则有效期
	var expiresAt *time.Time
	if req.ExpiresAt != nil && *req.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, *req.ExpiresAt); err == nil {
			expiresAt = &t
		}
	}

	rule := database.IPRestrictionRule{
		Name:              strings.TrimSpace(req.Name),
		Description:       strings.TrimSpace(req.Description),
		SiteID:            req.SiteID,
		Enabled:           req.Enabled,
		Priority:          req.Priority,
		Action:            req.Action,
		IPCondition:       req.IPCondition,
		IPList:            string(ipListJSON),
		CountryCondition:  req.CountryCondition,
		CountryList:       string(countryListJSON),
		RateLimitEnabled:  req.RateLimitEnabled,
		RateLimitRequests: req.RateLimitRequests,
		RateLimitWindow:   req.RateLimitWindow,
		PathCondition:     req.PathCondition,
		PathList:          string(pathListJSON),
		BlockDuration:     req.BlockDuration,
		ExpiresAt:         expiresAt,
	}

	if err := database.DB.Create(&rule).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建规则失败"})
		return
	}

	// 获取站点域名
	siteMap := make(map[uint]string)
	if rule.SiteID > 0 {
		var site database.Site
		if err := database.DB.First(&site, rule.SiteID).Error; err == nil {
			siteMap[site.ID] = site.Domain
		}
	}

	c.JSON(http.StatusOK, gin.H{"data": ruleToResponse(rule, siteMap)})
}

// UpdateIPRestrictionRule 更新IP限制规则
func UpdateIPRestrictionRule(c *gin.Context) {
	id := c.Param("id")
	var rule database.IPRestrictionRule
	if err := database.DB.First(&rule, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "规则不存在"})
		return
	}

	var req struct {
		Name              *string   `json:"name"`
		Description       *string   `json:"description"`
		SiteID            *uint     `json:"site_id"`
		Enabled           *bool     `json:"enabled"`
		Priority          *int      `json:"priority"`
		Action            *string   `json:"action"`
		IPCondition       *string   `json:"ip_condition"`
		IPList            *[]string `json:"ip_list"`
		CountryCondition  *string   `json:"country_condition"`
		CountryList       *[]string `json:"country_list"`
		RateLimitEnabled  *bool     `json:"rate_limit_enabled"`
		RateLimitRequests *int      `json:"rate_limit_requests"`
		RateLimitWindow   *int      `json:"rate_limit_window"`
		PathCondition     *string   `json:"path_condition"`
		PathList          *[]string `json:"path_list"`
		BlockDuration     *int      `json:"block_duration"`
		ExpiresAt         *string   `json:"expires_at"` // 规则过期时间，null表示永久有效，""表示清除过期时间
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// 更新字段
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "规则名称不能为空"})
			return
		}
		rule.Name = name
	}
	if req.Description != nil {
		rule.Description = strings.TrimSpace(*req.Description)
	}
	if req.SiteID != nil {
		if *req.SiteID > 0 {
			var site database.Site
			if err := database.DB.First(&site, *req.SiteID).Error; err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "站点不存在"})
				return
			}
		}
		rule.SiteID = *req.SiteID
	}
	if req.Enabled != nil {
		rule.Enabled = *req.Enabled
	}
	if req.Priority != nil {
		rule.Priority = *req.Priority
	}
	if req.Action != nil {
		rule.Action = *req.Action
	}
	if req.IPCondition != nil {
		rule.IPCondition = *req.IPCondition
	}
	if req.IPList != nil {
		ipListJSON, _ := json.Marshal(*req.IPList)
		rule.IPList = string(ipListJSON)
	}
	if req.CountryCondition != nil {
		rule.CountryCondition = *req.CountryCondition
	}
	if req.CountryList != nil {
		countryListJSON, _ := json.Marshal(*req.CountryList)
		rule.CountryList = string(countryListJSON)
	}
	if req.RateLimitEnabled != nil {
		rule.RateLimitEnabled = *req.RateLimitEnabled
	}
	if req.RateLimitRequests != nil {
		rule.RateLimitRequests = *req.RateLimitRequests
	}
	if req.RateLimitWindow != nil {
		if *req.RateLimitWindow <= 0 {
			rule.RateLimitWindow = 60
		} else {
			rule.RateLimitWindow = *req.RateLimitWindow
		}
	}
	if req.PathCondition != nil {
		rule.PathCondition = *req.PathCondition
	}
	if req.PathList != nil {
		pathListJSON, _ := json.Marshal(*req.PathList)
		rule.PathList = string(pathListJSON)
	}
	if req.BlockDuration != nil {
		rule.BlockDuration = *req.BlockDuration
	}

	if req.ExpiresAt != nil {
		if *req.ExpiresAt == "" {
			// 空字符串表示清除过期时间
			rule.ExpiresAt = nil
		} else {
			if t, err := time.Parse(time.RFC3339, *req.ExpiresAt); err == nil {
				rule.ExpiresAt = &t
			}
		}
	}

	if err := database.DB.Save(&rule).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新规则失败"})
		return
	}

	// 获取站点域名
	siteMap := make(map[uint]string)
	if rule.SiteID > 0 {
		var site database.Site
		if err := database.DB.First(&site, rule.SiteID).Error; err == nil {
			siteMap[site.ID] = site.Domain
		}
	}

	c.JSON(http.StatusOK, gin.H{"data": ruleToResponse(rule, siteMap)})
}

// DeleteIPRestrictionRule 删除IP限制规则
func DeleteIPRestrictionRule(c *gin.Context) {
	id := c.Param("id")
	var rule database.IPRestrictionRule
	if err := database.DB.First(&rule, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "规则不存在"})
		return
	}

	if err := database.DB.Delete(&rule).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除规则失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
}

// ToggleIPRestrictionRule 切换规则启用状态
func ToggleIPRestrictionRule(c *gin.Context) {
	id := c.Param("id")
	var rule database.IPRestrictionRule
	if err := database.DB.First(&rule, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "规则不存在"})
		return
	}

	rule.Enabled = !rule.Enabled
	if err := database.DB.Save(&rule).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"enabled": rule.Enabled})
}

// ruleToResponse 将数据库模型转换为响应格式
func ruleToResponse(rule database.IPRestrictionRule, siteMap map[uint]string) IPRestrictionRuleResponse {
	var ipList, countryList, pathList []string
	json.Unmarshal([]byte(rule.IPList), &ipList)
	json.Unmarshal([]byte(rule.CountryList), &countryList)
	json.Unmarshal([]byte(rule.PathList), &pathList)

	siteDomain := "全局"
	if rule.SiteID > 0 {
		if domain, ok := siteMap[rule.SiteID]; ok {
			siteDomain = domain
		} else {
			siteDomain = "未知站点"
		}
	}

	var expiresAt *string
	if rule.ExpiresAt != nil {
		expStr := rule.ExpiresAt.Format(time.RFC3339)
		expiresAt = &expStr
	}

	return IPRestrictionRuleResponse{
		ID:                rule.ID,
		Name:              rule.Name,
		Description:       rule.Description,
		SiteID:            rule.SiteID,
		SiteDomain:        siteDomain,
		Enabled:           rule.Enabled,
		Priority:          rule.Priority,
		Action:            rule.Action,
		IPCondition:       rule.IPCondition,
		IPList:            ipList,
		CountryCondition:  rule.CountryCondition,
		CountryList:       countryList,
		RateLimitEnabled:  rule.RateLimitEnabled,
		RateLimitRequests: rule.RateLimitRequests,
		RateLimitWindow:   rule.RateLimitWindow,
		PathCondition:     rule.PathCondition,
		PathList:          pathList,
		BlockDuration:     rule.BlockDuration,
		ExpiresAt:         expiresAt,
		CreatedAt:         rule.CreatedAt.Format("2006-01-02 15:04:05"),
		UpdatedAt:         rule.UpdatedAt.Format("2006-01-02 15:04:05"),
	}
}

// ========== 封禁记录管理 API ==========

// IPBlockRecordResponse 封禁记录响应
type IPBlockRecordResponse struct {
	ID        uint   `json:"id"`
	RuleID    uint   `json:"rule_id"`
	RuleName  string `json:"rule_name"`
	IP        string `json:"ip"`
	Country   string `json:"country"`
	Reason    string `json:"reason"`
	SiteID    uint   `json:"site_id"`
	Permanent bool   `json:"permanent"`
	ExpiresAt string `json:"expires_at"`
	Unblocked bool   `json:"unblocked"`
	CreatedAt string `json:"created_at"`
	Path      string `json:"path"`
	RayID     string `json:"ray_id"`
}

// ListIPBlockRecords 获取封禁记录列表
func ListIPBlockRecords(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}

	query := database.DB.Model(&database.IPBlockRecord{}).Order("id DESC")

	// 筛选条件
	if ip := c.Query("ip"); ip != "" {
		query = query.Where("ip LIKE ?", "%"+ip+"%")
	}
	if siteID := c.Query("site_id"); siteID != "" {
		if id, err := strconv.ParseUint(siteID, 10, 64); err == nil {
			query = query.Where("site_id = ?", id)
		}
	}
	if status := c.Query("status"); status != "" {
		switch status {
		case "active":
			query = query.Where("unblocked = ? AND (permanent = ? OR expires_at > ?)", false, true, time.Now())
		case "expired":
			query = query.Where("unblocked = ? AND permanent = ? AND expires_at <= ?", false, false, time.Now())
		case "unblocked":
			query = query.Where("unblocked = ?", true)
		}
	}

	var total int64
	query.Count(&total)

	var records []database.IPBlockRecord
	query.Offset((page - 1) * pageSize).Limit(pageSize).Find(&records)

	// 转换响应格式
	var responses []IPBlockRecordResponse
	for _, r := range records {
		expiresAt := ""
		if !r.Permanent && !r.ExpiresAt.IsZero() {
			expiresAt = r.ExpiresAt.Format("2006-01-02 15:04:05")
		}
		responses = append(responses, IPBlockRecordResponse{
			ID:        r.ID,
			RuleID:    r.RuleID,
			RuleName:  r.RuleName,
			IP:        r.IP,
			Country:   r.Country,
			Reason:    r.Reason,
			SiteID:    r.SiteID,
			Permanent: r.Permanent,
			ExpiresAt: expiresAt,
			Unblocked: r.Unblocked,
			CreatedAt: r.CreatedAt.Format("2006-01-02 15:04:05"),
			Path:      r.Path,
			RayID:     r.RayID,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"data":  responses,
		"total": total,
		"page":  page,
	})
}

// UnblockIP 手动解封IP
func UnblockIP(c *gin.Context) {
	id := c.Param("id")
	var record database.IPBlockRecord
	if err := database.DB.First(&record, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "封禁记录不存在"})
		return
	}

	if record.Unblocked {
		c.JSON(http.StatusBadRequest, gin.H{"error": "该IP已解封"})
		return
	}

	record.Unblocked = true
	if err := database.DB.Save(&record).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "解封失败"})
		return
	}

	// 同时从 Redis 中移除封禁标记
	if database.RedisClient != nil {
		key := "waf:ip_blocked:" + record.IP
		database.RedisClient.Del(c, key)
	}

	c.JSON(http.StatusOK, gin.H{"message": "解封成功"})
}

// ManualBlockIP 手动封禁IP
func ManualBlockIP(c *gin.Context) {
	var req struct {
		IP            string `json:"ip" binding:"required"`
		Reason        string `json:"reason"`
		SiteID        uint   `json:"site_id"`
		BlockDuration int    `json:"block_duration"` // 秒，0表示永久
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	ip := strings.TrimSpace(req.IP)
	if ip == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "IP不能为空"})
		return
	}

	// 创建封禁记录
	record := database.IPBlockRecord{
		IP:        ip,
		Reason:    strings.TrimSpace(req.Reason),
		SiteID:    req.SiteID,
		RuleName:  "手动封禁",
		Permanent: req.BlockDuration == 0,
	}

	if req.BlockDuration > 0 {
		record.ExpiresAt = time.Now().Add(time.Duration(req.BlockDuration) * time.Second)
	}

	if err := database.DB.Create(&record).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "封禁失败"})
		return
	}

	// 写入 Redis
	if database.RedisClient != nil {
		key := "waf:ip_blocked:" + ip
		if req.BlockDuration > 0 {
			database.RedisClient.Set(c, key, "1", time.Duration(req.BlockDuration)*time.Second)
		} else {
			database.RedisClient.Set(c, key, "1", 0) // 永久
		}
	}

	c.JSON(http.StatusOK, gin.H{"message": "封禁成功", "id": record.ID})
}

// GetBlockedIPsCount 获取当前封禁IP数量
func GetBlockedIPsCount(c *gin.Context) {
	var activeCount int64
	database.DB.Model(&database.IPBlockRecord{}).
		Where("unblocked = ? AND (permanent = ? OR expires_at > ?)", false, true, time.Now()).
		Count(&activeCount)

	c.JSON(http.StatusOK, gin.H{"count": activeCount})
}

// UpdateBlockRecord 修改封禁记录（调整封禁时长）
func UpdateBlockRecord(c *gin.Context) {
	id := c.Param("id")
	var record database.IPBlockRecord
	if err := database.DB.First(&record, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "封禁记录不存在"})
		return
	}

	var req struct {
		BlockDuration int `json:"block_duration"` // 新的封禁时长（秒），0表示永久，-1表示解封
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if req.BlockDuration == -1 {
		// 解封
		record.Unblocked = true
		if err := database.DB.Save(&record).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "解封失败"})
			return
		}
		// 从 Redis 移除
		if database.RedisClient != nil {
			database.RedisClient.Del(c, "waf:ip_blocked:"+record.IP)
		}
		c.JSON(http.StatusOK, gin.H{"message": "解封成功"})
		return
	}

	// 修改封禁时长
	if req.BlockDuration == 0 {
		record.Permanent = true
		record.ExpiresAt = time.Time{}
	} else {
		record.Permanent = false
		record.ExpiresAt = time.Now().Add(time.Duration(req.BlockDuration) * time.Second)
	}
	record.Unblocked = false

	if err := database.DB.Save(&record).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新失败"})
		return
	}

	// 更新 Redis
	if database.RedisClient != nil {
		key := "waf:ip_blocked:" + record.IP
		if req.BlockDuration == 0 {
			database.RedisClient.Set(c, key, "1", 10*365*24*time.Hour) // 永久：10年
		} else {
			database.RedisClient.Set(c, key, "1", time.Duration(req.BlockDuration)*time.Second)
		}
	}

	c.JSON(http.StatusOK, gin.H{"message": "更新成功"})
}
