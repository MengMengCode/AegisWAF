package handlers

import (
	"aegiswaf/database"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// ==================== 攻击日志管理 ====================

// GetAttackLogs 获取攻击日志列表
func GetAttackLogs(c *gin.Context) {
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
	siteID := c.Query("site_id")
	riskLevel := c.Query("risk_level")
	blocked := c.Query("blocked")

	searchField := strings.TrimSpace(c.Query("search_field"))
	searchValue := strings.TrimSpace(c.Query("search_value"))
	matchMode := strings.TrimSpace(c.DefaultQuery("match_mode", "contains"))
	startTimeStr := strings.TrimSpace(c.Query("start_time"))
	endTimeStr := strings.TrimSpace(c.Query("end_time"))
	logID := strings.TrimSpace(c.Query("id"))

	rayID := strings.TrimSpace(c.Query("ray_id"))
	requestID := strings.TrimSpace(c.Query("request_id"))
	if rayID == "" && requestID != "" {
		rayID = requestID
	}
	sourceIP := strings.TrimSpace(c.Query("source_ip"))
	siteDomain := strings.TrimSpace(c.Query("site_domain"))
	requestMethod := strings.TrimSpace(c.Query("request_method"))
	requestPath := strings.TrimSpace(c.Query("request_path"))
	attackType := strings.TrimSpace(c.Query("attack_type"))
	matchedPattern := strings.TrimSpace(c.Query("matched_pattern"))
	userAgent := strings.TrimSpace(c.Query("user_agent"))

	query := database.DB.Model(&database.AttackLog{})

	if logID != "" {
		if idNum, err := strconv.ParseUint(logID, 10, 64); err == nil {
			query = query.Where("id = ?", idNum)
		}
	}
	if siteID != "" {
		query = query.Where("site_id = ?", siteID)
	}
	if riskLevel != "" {
		query = query.Where("risk_level = ?", riskLevel)
	}
	if blocked != "" {
		query = query.Where("blocked = ?", blocked == "true")
	}

	if startTimeStr != "" {
		if t, err := parseFlexibleTime(startTimeStr); err == nil && t != nil {
			query = query.Where("created_at >= ?", *t)
		}
	}
	if endTimeStr != "" {
		if t, err := parseFlexibleTime(endTimeStr); err == nil && t != nil {
			query = query.Where("created_at <= ?", *t)
		}
	}

	if searchField == "request_id" {
		searchField = "ray_id"
	}
	if searchField != "" && searchValue != "" {
		allowed := map[string]string{
			"request_id": "ray_id", "ray_id": "ray_id", "source_ip": "source_ip",
			"site_domain": "site_domain", "request_method": "request_method",
			"request_path": "request_path", "attack_type": "attack_type",
			"matched_pattern": "matched_pattern", "user_agent": "user_agent",
		}
		if col, ok := allowed[searchField]; ok {
			if searchField == "request_method" {
				query = query.Where(col+" = ?", strings.ToUpper(searchValue))
			} else if matchMode == "exact" {
				query = query.Where(col+" = ?", searchValue)
			} else if like, ok := buildLike(matchMode, searchValue); ok {
				query = query.Where(col+" LIKE ?", like)
			}
		}
	}

	applyLikeFilter := func(q *gorm.DB, col, val, mode string) *gorm.DB {
		if val == "" {
			return q
		}
		if mode == "exact" {
			return q.Where(col+" = ?", val)
		}
		if like, ok := buildLike(mode, val); ok {
			return q.Where(col+" LIKE ?", like)
		}
		return q
	}

	query = applyLikeFilter(query, "ray_id", rayID, matchMode)
	query = applyLikeFilter(query, "source_ip", sourceIP, matchMode)
	query = applyLikeFilter(query, "site_domain", siteDomain, matchMode)
	if requestMethod != "" {
		query = query.Where("request_method = ?", strings.ToUpper(requestMethod))
	}
	query = applyLikeFilter(query, "request_path", requestPath, matchMode)
	query = applyLikeFilter(query, "attack_type", attackType, matchMode)
	query = applyLikeFilter(query, "matched_pattern", matchedPattern, matchMode)
	query = applyLikeFilter(query, "user_agent", userAgent, matchMode)

	var total int64
	query.Count(&total)

	var logs []database.AttackLog
	query.Order("created_at DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&logs)

	c.JSON(http.StatusOK, gin.H{
		"data": logs, "total": total, "page": page, "page_size": pageSize,
	})
}

// GetAttackLog 获取单条攻击日志
func GetAttackLog(c *gin.Context) {
	id := c.Param("id")
	var log database.AttackLog
	if err := database.DB.First(&log, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "日志不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": log})
}

// GetAttackStats 获取攻击统计
func GetAttackStats(c *gin.Context) {
	var stats struct {
		Total    int64 `json:"total"`
		Blocked  int64 `json:"blocked"`
		HighRisk int64 `json:"high_risk"`
	}
	database.DB.Model(&database.AttackLog{}).Count(&stats.Total)
	database.DB.Model(&database.AttackLog{}).Where("blocked = ?", true).Count(&stats.Blocked)
	database.DB.Model(&database.AttackLog{}).Where("risk_level IN (?, ?)", "high", "critical").Count(&stats.HighRisk)
	c.JSON(http.StatusOK, gin.H{"data": stats})
}

// AddPatternFromLog 从日志添加特征
func AddPatternFromLog(c *gin.Context) {
	id := c.Param("id")
	var log database.AttackLog
	if err := database.DB.First(&log, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "日志不存在"})
		return
	}

	var req struct {
		Pattern     string `json:"pattern" binding:"required"`
		PatternType string `json:"pattern_type"`
		Description string `json:"description"`
		RulesetID   uint   `json:"ruleset_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	patternType := strings.TrimSpace(req.PatternType)
	if patternType == "" {
		patternType = "string"
	}
	rulesetID := req.RulesetID
	if rulesetID == 0 {
		rulesetID = 1
	}

	pattern := database.AttackPattern{
		Pattern:     req.Pattern,
		PatternType: patternType,
		AttackType:  log.AttackType,
		Description: req.Description,
		Enabled:     true,
		RuleSetID:   rulesetID,
	}
	if err := database.DB.Create(&pattern).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "添加特征失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": pattern})
}

// ==================== 工具函数 ====================

func parseFlexibleTime(v string) (*time.Time, error) {
	if v == "" {
		return nil, nil
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		if n > 1_000_000_000_000 {
			t := time.UnixMilli(n)
			return &t, nil
		}
		t := time.Unix(n, 0)
		return &t, nil
	}
	layouts := []string{
		time.RFC3339, "2006-01-02T15:04:05", "2006-01-02T15:04",
		"2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02",
	}
	for _, layout := range layouts {
		if tt, err := time.ParseInLocation(layout, v, time.Local); err == nil {
			return &tt, nil
		}
	}
	return nil, fmt.Errorf("invalid time")
}

func buildLike(mode string, v string) (string, bool) {
	vv := strings.TrimSpace(v)
	if vv == "" {
		return "", false
	}
	switch mode {
	case "exact":
		return vv, true
	case "prefix":
		return vv + "%", true
	case "suffix":
		return "%" + vv, true
	default:
		return "%" + vv + "%", true
	}
}
