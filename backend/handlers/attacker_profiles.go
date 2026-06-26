package handlers

import (
	"aegiswaf/database"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// ==================== 攻击者画像 ====================

type attackerProfileCandidate struct {
	FingerprintKey string    `json:"fingerprint_key"`
	Count          int64     `json:"count"`
	LastSeen       time.Time `json:"last_seen"`
	TopAttackType  string    `json:"top_attack_type"`
}

type createAttackerProfileReq struct {
	FingerprintKey string `json:"fingerprint_key" binding:"required"`
	WindowStart    string `json:"window_start" binding:"required"`
	WindowEnd      string `json:"window_end" binding:"required"`
}

type attackerProfileStats struct {
	FingerprintKey string `json:"fingerprint_key"`
	WindowStart    string `json:"window_start"`
	WindowEnd      string `json:"window_end"`
	Total          int64  `json:"total"`
	BlockedCount   int64  `json:"blocked_count"`
	TopAttackTypes []struct {
		Key   string `json:"key"`
		Count int64  `json:"count"`
	} `json:"top_attack_types"`
	TopPaths []struct {
		Key   string `json:"key"`
		Count int64  `json:"count"`
	} `json:"top_paths"`
	RiskLevels []struct {
		Key   string `json:"key"`
		Count int64  `json:"count"`
	} `json:"risk_levels"`
	ExampleFingerprint string           `json:"example_fingerprint"`
	Samples            []map[string]any `json:"samples"`
}

// GetAttackerProfileCandidates 获取攻击者画像候选列表
func GetAttackerProfileCandidates(c *gin.Context) {
	startTimeStr := strings.TrimSpace(c.Query("start_time"))
	endTimeStr := strings.TrimSpace(c.Query("end_time"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "20"))
	if limit < 1 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}

	now := time.Now()
	start := now.Add(-24 * time.Hour)
	end := now
	if t, err := parseFlexibleTime(startTimeStr); err == nil && t != nil {
		start = *t
	}
	if t, err := parseFlexibleTime(endTimeStr); err == nil && t != nil {
		end = *t
	}
	if end.Before(start) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "时间窗不合法"})
		return
	}

	var aggRows []struct {
		FingerprintKey string
		Cnt            int64
		LastSeen       time.Time
	}

	q := database.DB.Model(&database.AttackLog{}).
		Select("fingerprint_key, COUNT(*) as cnt, MAX(created_at) as last_seen").
		Where("created_at >= ? AND created_at <= ?", start, end).
		Where("fingerprint_key <> ''").
		Group("fingerprint_key").
		Order("cnt DESC").
		Limit(limit)
	if err := q.Scan(&aggRows).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询候选失败"})
		return
	}

	result := make([]attackerProfileCandidate, 0, len(aggRows))
	for _, row := range aggRows {
		topType := ""
		var top []struct {
			AttackType string
			Cnt        int64
		}
		_ = database.DB.Model(&database.AttackLog{}).
			Select("attack_type, COUNT(*) as cnt").
			Where("created_at >= ? AND created_at <= ?", start, end).
			Where("fingerprint_key = ?", row.FingerprintKey).
			Group("attack_type").Order("cnt DESC").Limit(1).Scan(&top).Error
		if len(top) > 0 {
			topType = top[0].AttackType
		}
		result = append(result, attackerProfileCandidate{
			FingerprintKey: row.FingerprintKey, Count: row.Cnt, LastSeen: row.LastSeen, TopAttackType: topType,
		})
	}

	c.JSON(http.StatusOK, gin.H{"data": result})
}

// CreateAttackerProfile 创建攻击者画像任务
func CreateAttackerProfile(c *gin.Context) {
	var req createAttackerProfileReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数错误"})
		return
	}
	req.FingerprintKey = strings.TrimSpace(req.FingerprintKey)
	if req.FingerprintKey == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "fingerprint_key 不能为空"})
		return
	}

	startT, err1 := parseFlexibleTime(strings.TrimSpace(req.WindowStart))
	endT, err2 := parseFlexibleTime(strings.TrimSpace(req.WindowEnd))
	if err1 != nil || err2 != nil || startT == nil || endT == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "时间格式错误"})
		return
	}
	if endT.Before(*startT) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "时间窗不合法"})
		return
	}

	row := database.AttackerProfile{
		FingerprintKey: req.FingerprintKey, WindowStart: *startT, WindowEnd: *endT, Status: "pending",
	}
	if err := database.DB.Create(&row).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建任务失败"})
		return
	}

	go runAttackerProfileTask(row.ID)
	c.JSON(http.StatusOK, gin.H{"data": row})
}

// GetAttackerProfiles 获取画像任务列表
func GetAttackerProfiles(c *gin.Context) {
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

	query := database.DB.Model(&database.AttackerProfile{})
	status := strings.TrimSpace(c.Query("status"))
	if status != "" {
		query = query.Where("status = ?", status)
	}

	var total int64
	query.Count(&total)

	var rows []database.AttackerProfile
	query.Order("created_at DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&rows)

	c.JSON(http.StatusOK, gin.H{"data": rows, "total": total, "page": page, "page_size": pageSize})
}

// GetAttackerProfile 获取单个画像任务详情
func GetAttackerProfile(c *gin.Context) {
	id := c.Param("id")
	var row database.AttackerProfile
	if err := database.DB.First(&row, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "任务不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": row})
}

func runAttackerProfileTask(id uint) {
	defer func() {
		if r := recover(); r != nil {
			_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
				Updates(map[string]any{"status": "failed", "error": fmt.Sprintf("panic: %v", r)}).Error
		}
	}()

	_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).Updates(map[string]any{"status": "running", "error": ""}).Error

	var task database.AttackerProfile
	if err := database.DB.First(&task, id).Error; err != nil {
		return
	}

	var aiConfig database.AIConfig
	if err := database.DB.First(&aiConfig).Error; err != nil || !aiConfig.Enabled {
		_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
			Updates(map[string]any{"status": "failed", "error": "AI研判未启用"}).Error
		return
	}
	if strings.TrimSpace(aiConfig.APIEndpoint) == "" || strings.TrimSpace(aiConfig.APIKey) == "" {
		_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
			Updates(map[string]any{"status": "failed", "error": "AI配置不完整"}).Error
		return
	}

	stats := buildAttackerProfileStats(task)
	statsBytes, _ := json.Marshal(stats)

	sysPrompt := `你是WAF的AI攻击者画像引擎。你会基于给定的攻击证据包生成攻击者画像。仅输出JSON，不要输出多余文字。
输出字段必须包含:
- summary: 画像摘要(字符串)
- threat_level: 威胁等级(low/medium/high/critical)
- attack_purpose: 攻击目的(字符串)
- attack_pattern: 攻击模式(字符串)
- time_pattern: 时间规律(字符串)
- evasion_techniques: 规避技术(字符串)
- target_analysis: 目标分析(字符串)
- likely_tools: 可能使用的工具(字符串)
- automation_score: 自动化程度(0-1的数字)
- sophistication: 技术水平(low/medium/high)
- confidence: 分析置信度(0-1的数字)
- recommended_actions: 安全加固建议(数组，每项包含priority和action字段)`
	userPrompt := "攻击证据包(JSON):\n" + string(statsBytes)

	out, err := callAIForChat(sysPrompt, userPrompt, &aiConfig)
	if err != nil {
		_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
			Updates(map[string]any{"status": "failed", "error": err.Error(), "stats_json": string(statsBytes)}).Error
		return
	}

	_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
		Updates(map[string]any{"status": "success", "stats_json": string(statsBytes), "ai_profile": out, "error": ""}).Error
}

func buildAttackerProfileStats(task database.AttackerProfile) attackerProfileStats {
	stats := attackerProfileStats{
		FingerprintKey: task.FingerprintKey,
		WindowStart:    task.WindowStart.Format(time.RFC3339),
		WindowEnd:      task.WindowEnd.Format(time.RFC3339),
	}

	base := database.DB.Model(&database.AttackLog{}).
		Where("created_at >= ? AND created_at <= ?", task.WindowStart, task.WindowEnd).
		Where("fingerprint_key = ?", task.FingerprintKey)

	base.Count(&stats.Total)
	database.DB.Model(&database.AttackLog{}).
		Where("created_at >= ? AND created_at <= ?", task.WindowStart, task.WindowEnd).
		Where("fingerprint_key = ?", task.FingerprintKey).
		Where("blocked = ?", true).
		Count(&stats.BlockedCount)

	var atRows []struct {
		AttackType string
		Cnt        int64
	}
	_ = base.Select("attack_type, COUNT(*) as cnt").Group("attack_type").Order("cnt DESC").Limit(10).Scan(&atRows).Error
	for _, r := range atRows {
		stats.TopAttackTypes = append(stats.TopAttackTypes, struct {
			Key   string `json:"key"`
			Count int64  `json:"count"`
		}{Key: r.AttackType, Count: r.Cnt})
	}

	var pathRows []struct {
		RequestPath string
		Cnt         int64
	}
	_ = base.Select("request_path, COUNT(*) as cnt").Group("request_path").Order("cnt DESC").Limit(10).Scan(&pathRows).Error
	for _, r := range pathRows {
		stats.TopPaths = append(stats.TopPaths, struct {
			Key   string `json:"key"`
			Count int64  `json:"count"`
		}{Key: r.RequestPath, Count: r.Cnt})
	}

	var riskRows []struct {
		RiskLevel string
		Cnt       int64
	}
	_ = base.Select("risk_level, COUNT(*) as cnt").Group("risk_level").Order("cnt DESC").Scan(&riskRows).Error
	for _, r := range riskRows {
		stats.RiskLevels = append(stats.RiskLevels, struct {
			Key   string `json:"key"`
			Count int64  `json:"count"`
		}{Key: r.RiskLevel, Count: r.Cnt})
	}

	var latest database.AttackLog
	if err := base.Order("created_at DESC").First(&latest).Error; err == nil {
		stats.ExampleFingerprint = latest.Fingerprint
	}

	var samples []database.AttackLog
	_ = base.Order("created_at DESC").Limit(20).Find(&samples).Error
	for _, s := range samples {
		body := s.RequestBody
		if len(body) > 1024 {
			body = body[:1024] + "\n...[truncated]"
		}
		stats.Samples = append(stats.Samples, map[string]any{
			"id": s.ID, "created_at": s.CreatedAt.Format(time.RFC3339), "ray_id": s.RayID,
			"source_ip": s.SourceIP, "request_method": s.RequestMethod, "request_path": s.RequestPath,
			"request_query": s.RequestQuery, "attack_type": s.AttackType, "risk_level": s.RiskLevel,
			"blocked": s.Blocked, "matched_pattern": s.MatchedPattern, "payload": body, "user_agent": s.UserAgent,
		})
	}

	return stats
}
