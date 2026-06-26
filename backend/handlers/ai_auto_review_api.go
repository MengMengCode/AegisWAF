package handlers

import (
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"aegiswaf/database"
	"aegiswaf/waf"

	"github.com/gin-gonic/gin"
)

// GetAIAutoReviewStatus 获取AI自动研判状态
func GetAIAutoReviewStatus(c *gin.Context) {
	cursor := ensureAIAutoReviewCursor()

	var pending int64
	_ = database.DB.Model(&database.AIAutoReviewItem{}).
		Where("human_status = ?", "pending").
		Count(&pending).Error

	systemEnabled := getSettingBool("ai_auto_review_enabled", false)
	var aiConfig database.AIConfig
	aiConfigEnabled := false
	aiConfigured := false
	if err := database.DB.First(&aiConfig).Error; err == nil {
		aiConfigEnabled = aiConfig.Enabled
		aiConfigured = strings.TrimSpace(aiConfig.APIEndpoint) != "" && strings.TrimSpace(aiConfig.APIKey) != ""
	}
	effectiveEnabled := systemEnabled && aiConfigEnabled && aiConfigured

	c.JSON(200, gin.H{
		"data": gin.H{
			"enabled":             effectiveEnabled,
			"system_enabled":      systemEnabled,
			"ai_config_enabled":   aiConfigEnabled,
			"ai_configured":       aiConfigured,
			"last_run_at":         cursor.LastRunAt,
			"last_error":          cursor.LastError,
			"last_traffic_log_id": cursor.LastTrafficLogID,
			"pending":             pending,
		},
	})
}

// GetAIAutoReviewQueue 获取AI自动研判队列
func GetAIAutoReviewQueue(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "50"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 50
	}
	if pageSize > 200 {
		pageSize = 200
	}

	humanStatus := strings.TrimSpace(c.Query("human_status"))
	decision := strings.TrimSpace(c.Query("decision"))

	q := database.DB.Model(&database.AIAutoReviewItem{})
	if humanStatus != "" {
		q = q.Where("human_status = ?", humanStatus)
	}
	if decision != "" {
		q = q.Where("decision = ?", decision)
	}

	var total int64
	_ = q.Count(&total).Error

	var rows []database.AIAutoReviewItem
	_ = q.Order("created_at DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&rows).Error

	ids := make([]uint, 0, len(rows))
	for i := range rows {
		if rows[i].BlockPatternID != nil {
			ids = append(ids, *rows[i].BlockPatternID)
		}
	}
	if len(ids) > 0 {
		type patRow struct {
			ID      uint
			Enabled bool
		}
		var pats []patRow
		_ = database.DB.Model(&database.AttackPattern{}).
			Select("id, enabled").
			Where("id IN ?", ids).
			Find(&pats).Error
		m := map[uint]bool{}
		for _, p := range pats {
			m[p.ID] = p.Enabled
		}
		for i := range rows {
			if rows[i].BlockPatternID == nil {
				continue
			}
			if v, ok := m[*rows[i].BlockPatternID]; ok {
				vv := v
				rows[i].BlockPatternEnabled = &vv
			}
		}
	}

	for i := range rows {
		localizeAIAutoReviewItemForResponse(&rows[i])
	}

	c.JSON(200, gin.H{
		"data": gin.H{
			"data":      rows,
			"total":     total,
			"page":      page,
			"page_size": pageSize,
		},
	})
}

// ApproveAIAutoReviewBlock 确认拦截
func ApproveAIAutoReviewBlock(c *gin.Context) {
	id := c.Param("id")
	var item database.AIAutoReviewItem
	if err := database.DB.First(&item, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "队列项不存在"})
		return
	}

	if strings.TrimSpace(item.SuggestPattern) == "" {
		var sample database.TrafficLog
		if item.ExampleLogID > 0 {
			_ = database.DB.First(&sample, item.ExampleLogID).Error
		}
		var aiCfg database.AIConfig
		_ = database.DB.First(&aiCfg).Error
		if aiCfg.APIEndpoint != "" && aiCfg.APIKey != "" && sample.ID != 0 {
			content := buildAutoReviewAIContent(&sample)
			if sug, _, err := callAutoReviewAIForTraffic(content, &aiCfg); err == nil && sug != nil && sug.SuggestPattern != nil {
				item.SuggestPatternName = clampStr(strings.TrimSpace(sug.SuggestPattern.Name), 200)
				item.SuggestPatternType = strings.TrimSpace(sug.SuggestPattern.PatternType)
				item.SuggestPattern = strings.TrimSpace(sug.SuggestPattern.Pattern)
				item.SuggestPatternRiskLevel = strings.TrimSpace(sug.SuggestPattern.RiskLevel)
				item.SuggestPatternAttackType = attackTypeCodeFromAny(sug.SuggestPattern.AttackType)
				_ = database.DB.Save(&item).Error
			}
		}
		if strings.TrimSpace(item.SuggestPattern) == "" {
			path := item.Path
			if path == "" && sample.ID != 0 {
				path = sample.RequestPath
			}
			if path == "" {
				path = "/"
			}
			item.SuggestPatternName = clampStr("Manual Block - path", 200)
			item.SuggestPatternType = "string"
			item.SuggestPattern = path
			item.SuggestPatternRiskLevel = "medium"
			if strings.TrimSpace(item.AttackType) == "" {
				item.AttackType = "manual_block"
			}
			_ = database.DB.Save(&item).Error
		}
	}

	pid, err := ensurePatternFromSuggestion(&item, "AI自动研判-人工确认", true)
	if err != nil {
		c.JSON(500, gin.H{"error": "写入规则失败", "detail": err.Error()})
		return
	}
	item.BlockPatternID = &pid

	item.HumanStatus = "approved_block"
	item.Decision = "auto_block"
	item.CooldownUntil = nil
	_ = database.DB.Save(&item).Error
	_ = upsertAutoReviewMemory(item.SiteID, "blacklist", item.GroupKey, nil, "human_block")

	go func(reviewItem database.AIAutoReviewItem) {
		var count int64
		database.DB.Model(&database.MLTrainingSample{}).
			Where("source_type = ? AND source_id = ?", "ai_review", reviewItem.ID).
			Count(&count)
		if count > 0 {
			return
		}
		sample := database.MLTrainingSample{
			SourceType:    "ai_review",
			SourceID:      reviewItem.ID,
			SiteID:        reviewItem.SiteID,
			SiteDomain:    reviewItem.SiteDomain,
			RayID:         reviewItem.ExampleRayID,
			SourceIP:      reviewItem.SourceIP,
			SourceCountry: waf.GetCountry(reviewItem.SourceIP),
			Method:        reviewItem.Method,
			Path:          reviewItem.Path,
			QueryString:   reviewItem.Query,
			UserAgent:     reviewItem.UserAgent,
			Label:         "attack",
			IsHighQuality: true,
			LabelSource:   "ai",
			AttackType:    reviewItem.AttackType,
		}
		database.DB.Create(&sample)
	}(item)

	en := true
	item.BlockPatternEnabled = &en
	localizeAIAutoReviewItemForResponse(&item)

	c.JSON(200, gin.H{"data": item})
}

// PushAIAutoReviewToBlocklist 将该条研判对应的规则"拉入拦截集"
func PushAIAutoReviewToBlocklist(c *gin.Context) {
	id := c.Param("id")
	var item database.AIAutoReviewItem
	if err := database.DB.First(&item, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "队列项不存在"})
		return
	}

	if item.BlockPatternID != nil {
		if err := setBlockPatternEnabled(*item.BlockPatternID, true); err != nil {
			c.JSON(500, gin.H{"error": "启用规则失败", "detail": err.Error()})
			return
		}
		_ = database.DB.Model(&database.RuleSet{}).Where("id = ?", 2).Update("enabled", true).Error
		en := true
		item.BlockPatternEnabled = &en
		localizeAIAutoReviewItemForResponse(&item)
		c.JSON(200, gin.H{"data": item})
		return
	}

	if strings.TrimSpace(item.SuggestPattern) == "" {
		var sample database.TrafficLog
		if item.ExampleLogID > 0 {
			_ = database.DB.First(&sample, item.ExampleLogID).Error
		}
		var aiCfg database.AIConfig
		_ = database.DB.First(&aiCfg).Error
		if aiCfg.APIEndpoint != "" && aiCfg.APIKey != "" && sample.ID != 0 {
			content := buildAutoReviewAIContent(&sample)
			if sug, _, err := callAutoReviewAIForTraffic(content, &aiCfg); err == nil && sug != nil && sug.SuggestPattern != nil {
				item.SuggestPatternName = clampStr(strings.TrimSpace(sug.SuggestPattern.Name), 200)
				item.SuggestPatternType = strings.TrimSpace(sug.SuggestPattern.PatternType)
				item.SuggestPattern = strings.TrimSpace(sug.SuggestPattern.Pattern)
				item.SuggestPatternRiskLevel = strings.TrimSpace(sug.SuggestPattern.RiskLevel)
				item.SuggestPatternAttackType = attackTypeCodeFromAny(sug.SuggestPattern.AttackType)
				_ = database.DB.Save(&item).Error
			}
		}
		if strings.TrimSpace(item.SuggestPattern) == "" {
			path := item.Path
			if path == "" && sample.ID != 0 {
				path = sample.RequestPath
			}
			if path == "" {
				path = "/"
			}
			item.SuggestPatternName = clampStr("Manual Block - path", 200)
			item.SuggestPatternType = "string"
			item.SuggestPattern = path
			item.SuggestPatternRiskLevel = "medium"
			if strings.TrimSpace(item.AttackType) == "" {
				item.AttackType = "manual_block"
			}
			_ = database.DB.Save(&item).Error
		}
	}

	pid, err := ensurePatternFromSuggestion(&item, "AI自动研判-手动拉入拦截集", true)
	if err != nil {
		c.JSON(500, gin.H{"error": "写入规则失败", "detail": err.Error()})
		return
	}
	item.BlockPatternID = &pid
	_ = database.DB.Save(&item).Error
	en := true
	item.BlockPatternEnabled = &en
	localizeAIAutoReviewItemForResponse(&item)

	c.JSON(200, gin.H{"data": item})
}

// PullAIAutoReviewFromBlocklist 将该条研判对应的规则"拉出拦截集"
func PullAIAutoReviewFromBlocklist(c *gin.Context) {
	id := c.Param("id")
	var item database.AIAutoReviewItem
	if err := database.DB.First(&item, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "队列项不存在"})
		return
	}
	if item.BlockPatternID == nil {
		c.JSON(400, gin.H{"error": "该队列项未关联拦截规则"})
		return
	}

	_ = database.DB.Delete(&database.AttackPattern{}, *item.BlockPatternID).Error
	item.BlockPatternID = nil
	_ = database.DB.Save(&item).Error
	en := false
	item.BlockPatternEnabled = &en

	_ = upsertAutoReviewMemory(item.SiteID, "whitelist", item.GroupKey, nil, "pull_from_blocklist")
	localizeAIAutoReviewItemForResponse(&item)
	c.JSON(200, gin.H{"data": item})
}

type setHumanRiskReq struct {
	RiskLevel string `json:"risk_level"`
}

// SetAIAutoReviewHumanRiskLevel 设置人工风险标记
func SetAIAutoReviewHumanRiskLevel(c *gin.Context) {
	id := c.Param("id")
	var req setHumanRiskReq
	_ = c.ShouldBindJSON(&req)
	rl := strings.ToLower(strings.TrimSpace(req.RiskLevel))
	if rl != "low" && rl != "medium" && rl != "high" && rl != "" {
		c.JSON(400, gin.H{"error": "risk_level 只能是 low/medium/high"})
		return
	}

	var item database.AIAutoReviewItem
	if err := database.DB.First(&item, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "队列项不存在"})
		return
	}

	item.HumanRiskLevel = rl
	_ = database.DB.Save(&item).Error
	if rl != "" {
		_ = upsertAutoReviewMemory(item.SiteID, "blacklist", item.GroupKey, nil, "human_risk="+rl)
	}

	localizeAIAutoReviewItemForResponse(&item)
	c.JSON(200, gin.H{"data": item})
}

// ApproveAIAutoReviewWhitelist 确认白名单
func ApproveAIAutoReviewWhitelist(c *gin.Context) {
	id := c.Param("id")
	var item database.AIAutoReviewItem
	if err := database.DB.First(&item, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "队列项不存在"})
		return
	}
	if item.HumanStatus != "pending" {
		c.JSON(400, gin.H{"error": "该队列项已处理"})
		return
	}

	item.HumanStatus = "approved_whitelist"
	item.Decision = "ignored"
	item.CooldownUntil = nil
	_ = database.DB.Save(&item).Error
	_ = upsertAutoReviewMemory(item.SiteID, "whitelist", item.GroupKey, nil, "human_whitelist")

	go func(reviewItem database.AIAutoReviewItem) {
		var count int64
		database.DB.Model(&database.MLTrainingSample{}).
			Where("source_type = ? AND source_id = ?", "ai_review", reviewItem.ID).
			Count(&count)
		if count > 0 {
			return
		}
		sample := database.MLTrainingSample{
			SourceType:    "ai_review",
			SourceID:      reviewItem.ID,
			SiteID:        reviewItem.SiteID,
			SiteDomain:    reviewItem.SiteDomain,
			RayID:         reviewItem.ExampleRayID,
			SourceIP:      reviewItem.SourceIP,
			SourceCountry: waf.GetCountry(reviewItem.SourceIP),
			Method:        reviewItem.Method,
			Path:          reviewItem.Path,
			QueryString:   reviewItem.Query,
			UserAgent:     reviewItem.UserAgent,
			Label:         "normal",
			IsHighQuality: true,
			LabelSource:   "ai",
		}
		database.DB.Create(&sample)
	}(item)

	localizeAIAutoReviewItemForResponse(&item)

	c.JSON(200, gin.H{"data": item})
}

// IgnoreAIAutoReviewItem 忽略
func IgnoreAIAutoReviewItem(c *gin.Context) {
	id := c.Param("id")
	var item database.AIAutoReviewItem
	if err := database.DB.First(&item, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "队列项不存在"})
		return
	}

	if item.BlockPatternID != nil {
		_ = setBlockPatternEnabled(*item.BlockPatternID, false)
	}

	ruleID, err := createOrUpdateWhitelistRuleForAIItem(&item)
	if err != nil {
		log.Printf("[IgnoreAIAutoReviewItem] 创建白名单规则失败: %v", err)
		c.JSON(500, gin.H{"error": "创建白名单规则失败: " + err.Error()})
		return
	}
	item.WhitelistRuleID = &ruleID

	cooldownHours := getSettingInt("ai_auto_review_cooldown_hours", 24)
	if cooldownHours < 1 {
		cooldownHours = 1
	}
	until := time.Now().Add(time.Duration(cooldownHours) * time.Hour)
	item.HumanStatus = "ignored"
	item.Decision = "ignored"
	item.CooldownUntil = &until
	_ = database.DB.Save(&item).Error
	_ = upsertAutoReviewMemory(item.SiteID, "whitelist", item.GroupKey, nil, "human_ignore")

	en := false
	item.BlockPatternEnabled = &en
	localizeAIAutoReviewItemForResponse(&item)

	c.JSON(200, gin.H{"data": item})
}

// GetAIAutoReviewHits 查询某条AI研判关联的流量审查记录
func GetAIAutoReviewHits(c *gin.Context) {
	id := c.Param("id")
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "50"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 50
	}
	if pageSize > 200 {
		pageSize = 200
	}

	var item database.AIAutoReviewItem
	if err := database.DB.First(&item, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "队列项不存在"})
		return
	}

	method := strings.TrimSpace(item.Method)
	path := strings.TrimSpace(item.Path)
	if method == "" || path == "" {
		c.JSON(200, gin.H{"data": gin.H{
			"data":      []database.TrafficLog{},
			"total":     0,
			"page":      page,
			"page_size": pageSize,
		}})
		return
	}

	sevenDaysAgo := time.Now().Add(-7 * 24 * time.Hour)

	q := database.DB.Model(&database.TrafficLog{}).Where(
		"site_id = ? AND request_method = ? AND request_path = ? AND created_at >= ?",
		item.SiteID, method, path, sevenDaysAgo,
	)

	var total int64
	_ = q.Count(&total).Error

	var rows []database.TrafficLog
	_ = q.Order("created_at DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&rows).Error

	c.JSON(200, gin.H{"data": gin.H{
		"data":      rows,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	}})
}

// createOrUpdateWhitelistRuleForAIItem 为AI研判项创建或更新白名单规则
func createOrUpdateWhitelistRuleForAIItem(item *database.AIAutoReviewItem) (uint, error) {
	if item == nil {
		return 0, errors.New("item is nil")
	}

	if item.WhitelistRuleID != nil {
		var existingRule database.WhitelistRule
		if err := database.DB.First(&existingRule, *item.WhitelistRuleID).Error; err == nil {
			return *item.WhitelistRuleID, nil
		}
	}

	ruleName := fmt.Sprintf("AI忽略: %s %s", item.Method, item.Path)
	if len(ruleName) > 180 {
		ruleName = ruleName[:180] + "..."
	}

	rule := database.WhitelistRule{
		SiteID:      item.SiteID,
		Name:        ruleName,
		Type:        "path",
		Pattern:     item.Path,
		PatternType: "exact",
		Enabled:     true,
		Description: fmt.Sprintf("AI研判忽略项 (ID:%d) - %s", item.ID, item.Reason),
	}

	if err := database.DB.Create(&rule).Error; err != nil {
		return 0, err
	}

	return rule.ID, nil
}

// ContinueObserveAIAutoReviewItem 继续观察
func ContinueObserveAIAutoReviewItem(c *gin.Context) {
	id := c.Param("id")
	var item database.AIAutoReviewItem
	if err := database.DB.First(&item, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "队列项不存在"})
		return
	}

	if item.WhitelistRuleID != nil {
		_ = database.DB.Delete(&database.WhitelistRule{}, *item.WhitelistRuleID).Error
		item.WhitelistRuleID = nil
	}

	item.CooldownUntil = nil
	item.HumanStatus = "observing"
	_ = database.DB.Save(&item).Error

	_ = database.DB.Where("site_id = ? AND kind = ? AND group_key = ?", item.SiteID, "whitelist", item.GroupKey).
		Delete(&database.AIAutoReviewMemory{}).Error
	localizeAIAutoReviewItemForResponse(&item)

	c.JSON(200, gin.H{"data": item})
}

// AllowAIAutoReviewItem 标记为放行
func AllowAIAutoReviewItem(c *gin.Context) {
	id := c.Param("id")
	var item database.AIAutoReviewItem
	if err := database.DB.First(&item, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "队列项不存在"})
		return
	}

	if item.BlockPatternID != nil {
		if err := database.DB.Delete(&database.AttackPattern{}, *item.BlockPatternID).Error; err != nil {
			log.Printf("[AllowAIAutoReviewItem] 删除拦截规则失败: %v", err)
		}
		item.BlockPatternID = nil
	}

	ruleID, err := createOrUpdateWhitelistRuleForAIItem(&item)
	if err != nil {
		log.Printf("[AllowAIAutoReviewItem] 创建白名单规则失败: %v", err)
		c.JSON(500, gin.H{"error": "创建白名单规则失败: " + err.Error()})
		return
	}
	item.WhitelistRuleID = &ruleID

	cooldownHours := getSettingInt("ai_auto_review_cooldown_hours", 24)
	if cooldownHours < 1 {
		cooldownHours = 1
	}
	until := time.Now().Add(time.Duration(cooldownHours) * time.Hour)
	item.HumanStatus = "allowed"
	item.Decision = "allow"
	item.CooldownUntil = &until
	_ = database.DB.Save(&item).Error
	_ = upsertAutoReviewMemory(item.SiteID, "whitelist", item.GroupKey, nil, "human_allow")

	en := false
	item.BlockPatternEnabled = &en
	localizeAIAutoReviewItemForResponse(&item)

	c.JSON(200, gin.H{"data": item})
}

// CancelAIAutoReviewWhitelist 取消白名单
func CancelAIAutoReviewWhitelist(c *gin.Context) {
	id := c.Param("id")
	var item database.AIAutoReviewItem
	if err := database.DB.First(&item, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "队列项不存在"})
		return
	}

	if item.WhitelistRuleID != nil {
		_ = database.DB.Delete(&database.WhitelistRule{}, *item.WhitelistRuleID).Error
		item.WhitelistRuleID = nil
	}

	item.CooldownUntil = nil
	item.HumanStatus = "pending"
	item.Decision = "none"
	_ = database.DB.Save(&item).Error

	_ = database.DB.Where("site_id = ? AND kind = ? AND group_key = ?", item.SiteID, "whitelist", item.GroupKey).
		Delete(&database.AIAutoReviewMemory{}).Error
	localizeAIAutoReviewItemForResponse(&item)

	c.JSON(200, gin.H{"data": item})
}

// CancelAIAutoReviewObserving 取消继续观察
func CancelAIAutoReviewObserving(c *gin.Context) {
	id := c.Param("id")
	var item database.AIAutoReviewItem
	if err := database.DB.First(&item, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "队列项不存在"})
		return
	}

	item.CooldownUntil = nil
	item.HumanStatus = "pending"
	item.Decision = "none"
	_ = database.DB.Save(&item).Error
	localizeAIAutoReviewItemForResponse(&item)

	c.JSON(200, gin.H{"data": item})
}


