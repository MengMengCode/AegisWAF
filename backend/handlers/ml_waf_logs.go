package handlers

import (
	"aegiswaf/database"
	"aegiswaf/waf"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
)

// GetMLDetectionLogs 获取 ML 检测日志列表
func GetMLDetectionLogs(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}

	decision := c.Query("decision")
	aiStatus := c.Query("ai_review_status")
	siteID := c.Query("site_id")
	minScore, _ := strconv.ParseFloat(c.Query("min_score"), 64)
	maxScore, _ := strconv.ParseFloat(c.Query("max_score"), 64)
	rayID := c.Query("ray_id")
	sourceIP := c.Query("source_ip")
	startTime := c.Query("start_time")
	endTime := c.Query("end_time")
	challengePassed := c.Query("challenge_passed")
	challengeLevel := c.Query("challenge_level")
	minLatency, _ := strconv.ParseFloat(c.Query("min_latency"), 64)
	maxLatency, _ := strconv.ParseFloat(c.Query("max_latency"), 64)
	hasAIReview := c.Query("has_ai_review")

	query := database.DB.Model(&database.MLDetectionLog{})

	if decision != "" {
		query = query.Where("decision = ?", decision)
	}
	if aiStatus != "" {
		if aiStatus == "completed" {
			query = query.Where("ai_review_status IN ?", []string{"ai_approved_block", "ai_approved_whitelist"})
		} else {
			query = query.Where("ai_review_status = ?", aiStatus)
		}
	}
	// 筛选有AI研判状态的记录（已提交研判的：pending, reviewing, failed, timeout, ai_approved_block, ai_approved_whitelist）
	if hasAIReview == "true" {
		query = query.Where("ai_review_status IN ?", []string{"pending", "reviewing", "failed", "timeout", "ai_approved_block", "ai_approved_whitelist"})
	}
	if siteID != "" {
		query = query.Where("site_id = ?", siteID)
	}
	if minScore > 0 {
		query = query.Where("risk_score >= ?", minScore)
	}
	if maxScore > 0 {
		query = query.Where("risk_score <= ?", maxScore)
	}
	if rayID != "" {
		query = query.Where("ray_id LIKE ?", "%"+rayID+"%")
	}
	if sourceIP != "" {
		query = query.Where("source_ip LIKE ?", "%"+sourceIP+"%")
	}
	if startTime != "" {
		query = query.Where("created_at >= ?", startTime)
	}
	if endTime != "" {
		query = query.Where("created_at <= ?", endTime)
	}
	if minLatency > 0 {
		query = query.Where("inference_time_ms >= ?", minLatency)
	}
	if maxLatency > 0 {
		query = query.Where("inference_time_ms <= ?", maxLatency)
	}

	var total int64
	query.Count(&total)

	var logs []database.MLDetectionLog
	query.Order("created_at DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&logs)

	var cfg database.MLWAFConfig
	if err := database.DB.First(&cfg).Error; err != nil {
		cfg = database.MLWAFConfig{
			POWEasyThreshold:    20,
			POWMediumThreshold:  40,
			POWHardThreshold:    60,
			POWExtremeThreshold: 80,
		}
	}

	computeChallengeLevel := func(score float64) string {
		easyThreshold, mediumThreshold, hardThreshold, extremeThreshold := waf.GetEffectiveThresholds(&cfg)
		s := score
		if s >= extremeThreshold {
			return "extreme"
		}
		if s >= hardThreshold {
			return "hard"
		}
		if s >= mediumThreshold {
			return "medium"
		}
		if s >= easyThreshold {
			return "easy"
		}
		return ""
	}

	rayIDs := make([]string, 0, len(logs))
	logCreatedAtMap := make(map[string]time.Time)
	for i := range logs {
		if logs[i].Decision == "challenge" && logs[i].RayID != "" {
			rayIDs = append(rayIDs, logs[i].RayID)
			if existing, ok := logCreatedAtMap[logs[i].RayID]; !ok || logs[i].CreatedAt.Before(existing) {
				logCreatedAtMap[logs[i].RayID] = logs[i].CreatedAt
			}
		}
	}

	powLogsMap := map[string]database.POWCompletionLog{}
	if len(rayIDs) > 0 {
		var powLogs []database.POWCompletionLog
		_ = database.DB.Model(&database.POWCompletionLog{}).
			Where("ray_id IN ?", rayIDs).
			Find(&powLogs).Error
		for _, p := range powLogs {
			powLogsMap[p.RayID] = p
		}
	}

	type mlDetectionLogResp struct {
		database.MLDetectionLog
		ChallengeLevel  string `json:"challenge_level"`
		ChallengeStatus string `json:"challenge_status"`
		ChallengePassed bool   `json:"challenge_passed"`
	}

	now := time.Now()
	resp := make([]mlDetectionLogResp, 0, len(logs))
	for i := range logs {
		item := mlDetectionLogResp{MLDetectionLog: logs[i]}
		if logs[i].Decision == "challenge" {
			// 始终使用当前请求的风险分数计算挑战级别
			item.ChallengeLevel = computeChallengeLevel(logs[i].RiskScore)

			var timeoutMinutes float64 = 5
			if item.ChallengeLevel == "hard" || item.ChallengeLevel == "extreme" {
				timeoutMinutes = 10
			}

			if powLog, ok := powLogsMap[logs[i].RayID]; ok && powLog.CreatedAt.After(logs[i].CreatedAt) {
				// POW 已完成，但保留原始挑战级别（基于当前请求的风险分数）
				item.ChallengeStatus = "passed"
				item.ChallengePassed = true
			} else {
				elapsed := now.Sub(logs[i].CreatedAt).Minutes()
				if elapsed > timeoutMinutes {
					item.ChallengeStatus = "failed"
					item.ChallengePassed = false
				} else {
					item.ChallengeStatus = "pending"
					item.ChallengePassed = false
				}
			}
		} else {
			item.ChallengeStatus = "none"
		}

		if challengePassed == "true" && !item.ChallengePassed {
			continue
		}
		if challengePassed == "false" && item.ChallengePassed {
			continue
		}
		if challengeLevel != "" && item.ChallengeLevel != challengeLevel {
			continue
		}
		resp = append(resp, item)
	}

	c.JSON(http.StatusOK, gin.H{
		"data":      resp,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

// GetMLDetectionLog 获取单条 ML 检测日志详情
func GetMLDetectionLog(c *gin.Context) {
	id := c.Param("id")
	var log database.MLDetectionLog
	if err := database.DB.First(&log, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": log})
}

// GetMLDetectionStats 获取 ML 检测统计
func GetMLDetectionStats(c *gin.Context) {
	var stats struct {
		Total     int64 `json:"total"`
		Block     int64 `json:"block"`
		Challenge int64 `json:"challenge"`
		Review    int64 `json:"review"`
		Allow     int64 `json:"allow"`
		Pending   int64 `json:"pending"`
		Reviewed  int64 `json:"reviewed"`
		Reviewing int64 `json:"reviewing"`
		Failed    int64 `json:"failed"`
	}

	database.DB.Model(&database.MLDetectionLog{}).Count(&stats.Total)
	database.DB.Model(&database.MLDetectionLog{}).Where("decision = ?", "block").Count(&stats.Block)
	database.DB.Model(&database.MLDetectionLog{}).Where("decision = ?", "challenge").Count(&stats.Challenge)
	database.DB.Model(&database.MLDetectionLog{}).Where("decision = ?", "review").Count(&stats.Review)
	database.DB.Model(&database.MLDetectionLog{}).Where("decision = ?", "allow").Count(&stats.Allow)
	database.DB.Model(&database.MLDetectionLog{}).Where("ai_review_status = ?", "pending").Count(&stats.Pending)
	database.DB.Model(&database.MLDetectionLog{}).Where("ai_review_status = ?", "reviewed").Count(&stats.Reviewed)
	database.DB.Model(&database.MLDetectionLog{}).Where("ai_review_status = ?", "reviewing").Count(&stats.Reviewing)
	database.DB.Model(&database.MLDetectionLog{}).Where("ai_review_status = ?", "failed").Count(&stats.Failed)

	c.JSON(http.StatusOK, gin.H{"data": stats})
}

// GetMLDetectionAIReviewStats 获取 AI 研判统计（只统计已提交研判的记录）
func GetMLDetectionAIReviewStats(c *gin.Context) {
	var stats struct {
		Total       int64 `json:"total"`
		Pending     int64 `json:"pending"`
		Reviewing   int64 `json:"reviewing"`
		Failed      int64 `json:"failed"`
		Timeout     int64 `json:"timeout"`
		Completed   int64 `json:"completed"`
		QueueLength int   `json:"queue_length"`
		Processing  int   `json:"processing"`
	}

	// 从数据库统计
	database.DB.Model(&database.MLDetectionLog{}).
		Where("ai_review_status IN ?", []string{"pending", "reviewing", "failed", "timeout", "ai_approved_block", "ai_approved_whitelist"}).
		Count(&stats.Total)
	database.DB.Model(&database.MLDetectionLog{}).Where("ai_review_status = ?", "pending").Count(&stats.Pending)
	database.DB.Model(&database.MLDetectionLog{}).Where("ai_review_status = ?", "reviewing").Count(&stats.Reviewing)
	database.DB.Model(&database.MLDetectionLog{}).Where("ai_review_status = ?", "failed").Count(&stats.Failed)
	database.DB.Model(&database.MLDetectionLog{}).Where("ai_review_status = ?", "timeout").Count(&stats.Timeout)
	database.DB.Model(&database.MLDetectionLog{}).
		Where("ai_review_status IN ?", []string{"ai_approved_block", "ai_approved_whitelist"}).
		Count(&stats.Completed)

	// 从队列获取实时统计
	queueStats := waf.GetAIReviewQueueStats()
	stats.QueueLength = queueStats.QueueLength
	stats.Processing = queueStats.Processing

	c.JSON(http.StatusOK, gin.H{"data": stats})
}

// ReviewMLDetectionWithAI 用 AI 审计 ML 检测日志
func ReviewMLDetectionWithAI(c *gin.Context) {
	id := c.Param("id")
	var log database.MLDetectionLog
	if err := database.DB.First(&log, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
		return
	}

	database.DB.Model(&log).Updates(map[string]interface{}{
		"ai_review_status": "reviewing",
		"ai_analysis":      "",
	})

	var aiConfig database.AIConfig
	if err := database.DB.First(&aiConfig).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取AI配置失败"})
		return
	}
	if !aiConfig.Enabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": "AI功能未启用"})
		return
	}

	go func(logID uint, logMethod, logPath, logQuery, sourceIP, rayID string, reqHeaders, reqBody string, logSiteID uint, logSiteDomain string, config database.AIConfig) {
		reviewItem := database.AIAutoReviewItem{
			CreatedAt:    time.Now(),
			SiteID:       logSiteID,
			SiteDomain:   logSiteDomain,
			GroupKey:     rayID,
			ExampleLogID: logID,
			ExampleRayID: rayID,
			Method:       logMethod,
			Path:         logPath,
			Query:        logQuery,
			SourceIP:     sourceIP,
			HitCount:     1,
			Status:       "pending",
			EnvReason:    "Manual Request from Logs",
		}
		if err := database.DB.Create(&reviewItem).Error; err != nil {
			fmt.Printf("Failed to create review item: %v\n", err)
			return
		}

		// 构建独立的 AI 研判 prompt，不包含 ML 评分
		prompt := buildMLLogAIPrompt(logMethod, logPath, logQuery, sourceIP, reqHeaders, reqBody, logSiteDomain)

		suggestion, err := callAIForText(prompt, &config)

		var status, analysis string
		var finalDecision = "none"

		if err != nil {
			status = "failed"
			analysis = fmt.Sprintf("AI分析失败: %v", err)
			database.DB.Model(&reviewItem).Updates(map[string]interface{}{
				"status":       "failed",
				"human_status": "failed",
				"decision":     "none",
				"reason":       fmt.Sprintf("AI Request Failed: %v", err),
				"ai_error":     fmt.Sprintf("%v", err),
			})
		} else {
			if suggestion.EnvRiskScore == 0 && suggestion.RequestRiskScore == 0 && suggestion.ResponseRiskScore == 0 && suggestion.RiskScore > 0 {
				suggestion.RequestRiskScore = suggestion.RiskScore * 0.4
				suggestion.EnvRiskScore = suggestion.RiskScore * 0.3
				suggestion.ResponseRiskScore = suggestion.RiskScore * 0.3
			}

			if suggestion.ShouldBlock {
				status = "ai_approved_block"
				analysis = fmt.Sprintf("【判定攻击】%s (置信度: %.1f)\n理由: %s", suggestion.AttackType, suggestion.RiskScore, suggestion.Reason)
				finalDecision = "need_review"
			} else {
				status = "ai_approved_whitelist"
				analysis = fmt.Sprintf("【判定正常】%s", suggestion.Reason)
				finalDecision = "ignored"
			}

			envReason := suggestion.EnvReason
			if envReason == "" {
				envReason = "Manual Request from Logs"
			}
			database.DB.Model(&reviewItem).Updates(map[string]interface{}{
				"risk_score":          suggestion.RiskScore,
				"attack_type":         suggestion.AttackType,
				"should_block":        suggestion.ShouldBlock,
				"reason":              suggestion.Reason,
				"decision":            finalDecision,
				"env_risk_score":      suggestion.EnvRiskScore,
				"request_risk_score":  suggestion.RequestRiskScore,
				"response_risk_score": suggestion.ResponseRiskScore,
				"env_reason":          envReason,
				"request_reason":      suggestion.RequestReason,
				"response_reason":     suggestion.ResponseReason,
				"baseline_deviation":  suggestion.BaselineDeviation,
				"baseline_note":       suggestion.BaselineNote,
				"block_condition":     suggestion.BlockCondition,
			})
		}

		database.DB.Model(&database.MLDetectionLog{}).Where("id = ?", logID).Updates(map[string]interface{}{
			"ai_review_status": status,
			"ai_analysis":      analysis,
		})
	}(log.ID, log.Method, log.Path, log.QueryString, log.SourceIP, log.RayID, log.RequestHeaders, log.RequestBody, log.SiteID, log.SiteDomain, aiConfig)

	c.JSON(http.StatusOK, gin.H{
		"message": "已提交AI审计请求，正在后台分析...",
		"id":      log.ID,
	})
}

// UpdateMLDetectionLabel 更新 ML 检测日志的人工标注
func UpdateMLDetectionLabel(c *gin.Context) {
	id := c.Param("id")
	var req struct {
		Label string `json:"label"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var log database.MLDetectionLog
	if err := database.DB.First(&log, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
		return
	}

	now := time.Now()
	updates := map[string]interface{}{
		"human_label":    req.Label,
		"human_label_at": &now,
	}

	if err := database.DB.Model(&log).Updates(updates).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	if req.Label == "attack" || req.Label == "normal" {
		go func(mlLog database.MLDetectionLog, label string) {
			var count int64
			database.DB.Model(&database.MLTrainingSample{}).
				Where("source_type = ? AND source_id = ?", "ml_detection", mlLog.ID).
				Count(&count)
			if count > 0 {
				database.DB.Model(&database.MLTrainingSample{}).
					Where("source_type = ? AND source_id = ?", "ml_detection", mlLog.ID).
					Updates(map[string]interface{}{
						"label":           label,
						"is_high_quality": true,
						"label_source":    "human",
					})
				return
			}
			sample := database.MLTrainingSample{
				SourceType:     "ml_detection",
				SourceID:       mlLog.ID,
				SiteID:         mlLog.SiteID,
				SiteDomain:     mlLog.SiteDomain,
				RayID:          mlLog.RayID,
				SourceIP:       mlLog.SourceIP,
				SourceCountry:  mlLog.SourceCountry,
				Method:         mlLog.Method,
				Path:           mlLog.Path,
				QueryString:    mlLog.QueryString,
				RequestHeaders: mlLog.RequestHeaders,
				RequestBody:    mlLog.RequestBody,
				Label:          label,
				IsHighQuality:  true,
				LabelSource:    "human",
				Features:       mlLog.Features,
			}
			database.DB.Create(&sample)
		}(log, req.Label)
	}

	c.JSON(http.StatusOK, gin.H{"message": "标注成功"})
}

// ConvertMLDetectionToRule 将 ML 检测转为攻击规则
func ConvertMLDetectionToRule(c *gin.Context) {
	id := c.Param("id")
	var req struct {
		RuleSetID   uint   `json:"ruleset_id"`
		PatternType string `json:"pattern_type"`
		Description string `json:"description"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var log database.MLDetectionLog
	if err := database.DB.First(&log, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
		return
	}

	pattern := database.AttackPattern{
		RuleSetID:   req.RuleSetID,
		Name:        "ML自动规则-" + log.Path,
		Pattern:     log.Path,
		PatternType: req.PatternType,
		Description: req.Description,
		RiskLevel:   "medium",
		Enabled:     true,
		AutoAdded:   true,
	}

	if err := database.DB.Create(&pattern).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	patternID := pattern.ID
	database.DB.Model(&log).Updates(map[string]interface{}{
		"converted_to_rule": true,
		"pattern_id":        &patternID,
	})

	c.JSON(http.StatusOK, gin.H{
		"message":    "规则创建成功",
		"pattern_id": pattern.ID,
	})
}

// DeleteMLDetectionLog 删除 ML 检测日志
func DeleteMLDetectionLog(c *gin.Context) {
	id := c.Param("id")
	if err := database.DB.Delete(&database.MLDetectionLog{}, id).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
}

// BatchDeleteMLDetectionLogs 批量删除 ML 检测日志
func BatchDeleteMLDetectionLogs(c *gin.Context) {
	var req struct {
		IDs []uint `json:"ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if len(req.IDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请选择要删除的记录"})
		return
	}

	if err := database.DB.Delete(&database.MLDetectionLog{}, req.IDs).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": fmt.Sprintf("成功删除 %d 条记录", len(req.IDs))})
}

// BatchAIReviewMLDetectionLogs 批量提交AI研判（捆绑综合分析）
func BatchAIReviewMLDetectionLogs(c *gin.Context) {
	var req struct {
		IDs []uint `json:"ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if len(req.IDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请选择要研判的记录"})
		return
	}

	if len(req.IDs) > 100 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "一次最多选择100条记录"})
		return
	}

	var aiConfig database.AIConfig
	if err := database.DB.First(&aiConfig).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取AI配置失败"})
		return
	}
	if !aiConfig.Enabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": "AI功能未启用"})
		return
	}

	var logs []database.MLDetectionLog
	if err := database.DB.Where("id IN ?", req.IDs).Find(&logs).Error; err != nil || len(logs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "未找到有效的检测日志"})
		return
	}

	// 获取 AI 上下文限制（默认 128K tokens，约 512K 字符）
	maxContextTokens := aiConfig.MaxContextTokens
	if maxContextTokens <= 0 {
		maxContextTokens = 128000
	}
	// 粗略估算：1 token ≈ 4 字符（中英文混合）
	// 预留 20% 给系统 prompt 和响应
	maxContentChars := maxContextTokens * 4 * 80 / 100

	// 构建捆绑的综合分析 prompt
	bundledPrompt, logIDs, err := buildBundledAIPrompt(logs, maxContentChars)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":   err.Error(),
			"message": "日志内容过多，请减少选择的日志数量后重试",
			"max_logs_hint": fmt.Sprintf("建议每次选择不超过 %d 条日志", len(logIDs)),
		})
		return
	}

	// 更新状态为研判中
	database.DB.Model(&database.MLDetectionLog{}).Where("id IN ?", logIDs).Updates(map[string]interface{}{
		"ai_review_status": "reviewing",
		"ai_analysis":      "",
	})

	// 异步执行捆绑研判
	go func(prompt string, logIDs []uint, allLogs []database.MLDetectionLog, config database.AIConfig) {
		// 调用 AI 进行综合分析
		results, err := callAIForBundledAnalysis(prompt, &config)
		
		if err != nil {
			// 研判失败，更新所有日志状态
			for _, logID := range logIDs {
				database.DB.Model(&database.MLDetectionLog{}).Where("id = ?", logID).Updates(map[string]interface{}{
					"ai_review_status": "failed",
					"ai_analysis":      fmt.Sprintf("AI综合分析失败: %v", err),
				})
			}
			return
		}

		// 处理每条日志的研判结果
		for _, log := range allLogs {
			result, ok := results[log.ID]
			if !ok {
				// 没有找到对应结果，标记为需要单独研判
				database.DB.Model(&database.MLDetectionLog{}).Where("id = ?", log.ID).Updates(map[string]interface{}{
					"ai_review_status": "pending",
					"ai_analysis":      "综合分析未返回此日志的结果，请单独研判",
				})
				continue
			}

			// 创建研判记录
			reviewItem := database.AIAutoReviewItem{
				CreatedAt:         time.Now(),
				SiteID:            log.SiteID,
				SiteDomain:        log.SiteDomain,
				GroupKey:          log.RayID,
				ExampleLogID:      log.ID,
				ExampleRayID:      log.RayID,
				Method:            log.Method,
				Path:              log.Path,
				Query:             log.QueryString,
				SourceIP:          log.SourceIP,
				HitCount:          1,
				Status:            "success",
				RiskScore:         result.RiskScore,
				AttackType:        result.AttackType,
				ShouldBlock:       result.ShouldBlock,
				Reason:            result.Reason,
				Decision:          "need_review",
				HumanStatus:       "pending",
				EnvReason:         "Bundled AI Review",
				RequestReason:     result.RequestReason,
				ResponseReason:    result.ResponseReason,
				SuggestPatternName: result.SuggestPatternName,
				SuggestPatternType: result.SuggestPatternType,
				SuggestPattern:     result.SuggestPattern,
			}
			
			if result.ShouldBlock {
				reviewItem.Decision = "need_review"
			} else {
				reviewItem.Decision = "ignored"
			}
			
			database.DB.Create(&reviewItem)

			// 更新日志状态
			var status, analysis string
			if result.ShouldBlock {
				status = "ai_approved_block"
				analysis = fmt.Sprintf("【判定攻击】%s (置信度: %.1f)\n理由: %s", result.AttackType, result.RiskScore, result.Reason)
			} else {
				status = "ai_approved_whitelist"
				analysis = fmt.Sprintf("【判定正常】%s", result.Reason)
			}

			database.DB.Model(&database.MLDetectionLog{}).Where("id = ?", log.ID).Updates(map[string]interface{}{
				"ai_review_status": status,
				"ai_analysis":      analysis,
			})
		}
	}(bundledPrompt, logIDs, logs, aiConfig)

	c.JSON(http.StatusOK, gin.H{
		"message": fmt.Sprintf("已提交 %d 条记录进行AI综合分析", len(logIDs)),
		"count":   len(logIDs),
		"mode":    "bundled",
	})
}

// BundledAnalysisResult 捆绑分析的单条结果
type BundledAnalysisResult struct {
	LogID              uint    `json:"log_id"`
	RiskScore          float64 `json:"risk_score"`
	AttackType         string  `json:"attack_type"`
	ShouldBlock        bool    `json:"should_block"`
	Reason             string  `json:"reason"`
	RequestReason      string  `json:"request_reason"`
	ResponseReason     string  `json:"response_reason"`
	SuggestPatternName string  `json:"suggest_pattern_name"`
	SuggestPatternType string  `json:"suggest_pattern_type"`
	SuggestPattern     string  `json:"suggest_pattern"`
}

// buildBundledAIPrompt 构建捆绑的综合分析 prompt
func buildBundledAIPrompt(logs []database.MLDetectionLog, maxChars int) (string, []uint, error) {
	var sb strings.Builder
	var includedIDs []uint

	// 系统提示部分
	header := `请对以下多条 HTTP 请求进行综合安全分析。这些请求可能来自同一攻击者或同一攻击活动。
请分析它们之间的关联性，识别攻击模式，并对每条请求给出独立判断。

重要：请完全基于请求内容进行判断，不要参考任何外部评分。

请以 JSON 数组格式返回结果，每条请求一个对象：
[
  {
    "log_id": 日志ID,
    "risk_score": 0-1之间的风险分数,
    "attack_type": "攻击类型（sql_injection/xss/path_traversal/rce/ssrf/info_disclosure/resource_probing/sensitive_file/generic/unknown）",
    "should_block": true/false,
    "reason": "判断理由",
    "request_reason": "请求分析",
    "response_reason": "响应分析（如有）",
    "suggest_pattern_name": "建议规则名称（如需拦截）",
    "suggest_pattern_type": "regex或string",
    "suggest_pattern": "拦截规则（正则或字符串）"
  }
]

---
`
	sb.WriteString(header)
	currentLen := len(header)

	// 逐条添加日志
	for i, log := range logs {
		logContent := buildSingleLogContent(i+1, &log)
		
		// 检查是否超出限制
		if currentLen + len(logContent) > maxChars {
			if len(includedIDs) == 0 {
				return "", nil, fmt.Errorf("单条日志内容过大，无法进行分析")
			}
			// 已经超出限制，返回错误
			return "", includedIDs, fmt.Errorf("日志内容总量超出AI上下文限制（已包含 %d 条，剩余 %d 条无法包含）", len(includedIDs), len(logs)-len(includedIDs))
		}

		sb.WriteString(logContent)
		currentLen += len(logContent)
		includedIDs = append(includedIDs, log.ID)
	}

	sb.WriteString("\n---\n请对以上所有请求进行综合分析，识别可能的攻击模式和关联性。")

	return sb.String(), includedIDs, nil
}

// buildSingleLogContent 构建单条日志的内容
func buildSingleLogContent(index int, log *database.MLDetectionLog) string {
	var sb strings.Builder

	sb.WriteString(fmt.Sprintf("\n=== 请求 #%d (ID: %d) ===\n", index, log.ID))
	sb.WriteString(fmt.Sprintf("IP: %s\n", log.SourceIP))
	sb.WriteString(fmt.Sprintf("Host: %s\n", log.SiteDomain))
	sb.WriteString(fmt.Sprintf("Method: %s\n", log.Method))
	sb.WriteString(fmt.Sprintf("Path: %s\n", log.Path))
	
	if log.QueryString != "" {
		qs := log.QueryString
		if len(qs) > 1000 {
			qs = qs[:1000] + "...[截断]"
		}
		sb.WriteString(fmt.Sprintf("Query: %s\n", qs))
	}

	if log.RequestHeaders != "" && log.RequestHeaders != "{}" {
		headers := log.RequestHeaders
		if len(headers) > 2000 {
			headers = headers[:2000] + "...[截断]"
		}
		sb.WriteString(fmt.Sprintf("Headers: %s\n", headers))
	}

	if log.RequestBody != "" {
		body := log.RequestBody
		if len(body) > 1000 {
			body = body[:1000] + "...[截断]"
		}
		sb.WriteString(fmt.Sprintf("Body: %s\n", body))
	}

	return sb.String()
}

// callAIForBundledAnalysis 调用 AI 进行捆绑综合分析
func callAIForBundledAnalysis(prompt string, cfg *database.AIConfig) (map[uint]BundledAnalysisResult, error) {
	// 调用 AI
	raw, err := callAIForChat("你是WAF安全研判引擎，请严格按照要求的JSON格式输出分析结果。", prompt, cfg)
	if err != nil {
		return nil, err
	}

	// 解析 JSON 数组结果
	text := strings.TrimSpace(raw)
	
	// 尝试提取 JSON 数组
	var results []BundledAnalysisResult
	if err := json.Unmarshal([]byte(text), &results); err != nil {
		// 尝试从文本中提取 JSON
		if jsonArr := extractFirstJSONArray(text); jsonArr != "" {
			if err2 := json.Unmarshal([]byte(jsonArr), &results); err2 != nil {
				return nil, fmt.Errorf("解析AI响应失败: %v", err2)
			}
		} else {
			return nil, fmt.Errorf("AI响应格式错误，无法解析JSON数组")
		}
	}

	// 转换为 map
	resultMap := make(map[uint]BundledAnalysisResult)
	for _, r := range results {
		resultMap[r.LogID] = r
	}

	return resultMap, nil
}

// extractFirstJSONArray 从文本中提取第一个 JSON 数组
func extractFirstJSONArray(text string) string {
	start := strings.Index(text, "[")
	if start == -1 {
		return ""
	}
	
	// 找到匹配的结束括号
	depth := 0
	for i := start; i < len(text); i++ {
		if text[i] == '[' {
			depth++
		} else if text[i] == ']' {
			depth--
			if depth == 0 {
				return text[start : i+1]
			}
		}
	}
	return ""
}

// GetMLInferenceLatencyTrends 获取ML推理延迟趋势数据（近24小时）
func GetMLInferenceLatencyTrends(c *gin.Context) {
	now := time.Now()
	start := now.Add(-24 * time.Hour)

	type HourlyStats struct {
		Hour           string  `json:"hour"`
		AvgLatencyMs   float64 `json:"avg_latency_ms"`
		MaxLatencyMs   float64 `json:"max_latency_ms"`
		MinLatencyMs   float64 `json:"min_latency_ms"`
		RequestCount   int64   `json:"request_count"`
		ChallengeCount int64   `json:"challenge_count"`
		AllowCount     int64   `json:"allow_count"`
	}

	var results []HourlyStats

	query := `
		SELECT 
			DATE_FORMAT(created_at, '%Y-%m-%d %H:00') as hour,
			AVG(inference_time_ms) as avg_latency_ms,
			MAX(inference_time_ms) as max_latency_ms,
			MIN(inference_time_ms) as min_latency_ms,
			COUNT(*) as request_count,
			SUM(CASE WHEN decision = 'challenge' THEN 1 ELSE 0 END) as challenge_count,
			SUM(CASE WHEN decision = 'allow' THEN 1 ELSE 0 END) as allow_count
		FROM ml_detection_logs
		WHERE created_at >= ? AND inference_time_ms > 0
		GROUP BY DATE_FORMAT(created_at, '%Y-%m-%d %H:00')
		ORDER BY hour ASC
	`

	database.DB.Raw(query, start).Scan(&results)

	var overallStats struct {
		AvgLatencyMs float64 `json:"avg_latency_ms"`
		TotalCount   int64   `json:"total_count"`
	}

	database.DB.Model(&database.MLDetectionLog{}).
		Where("created_at >= ? AND inference_time_ms > 0", start).
		Select("AVG(inference_time_ms) as avg_latency_ms, COUNT(*) as total_count").
		Scan(&overallStats)

	c.JSON(http.StatusOK, gin.H{
		"data": gin.H{
			"hourly":           results,
			"overall_avg_ms":   overallStats.AvgLatencyMs,
			"total_requests":   overallStats.TotalCount,
			"time_range_start": start,
			"time_range_end":   now,
		},
	})
}

// ========== ML 检测日志自动 AI 审查工作器 ==========
// 注意：此 worker 已废弃，AI 研判应该在检测日志创建时实时触发，而不是扫描历史数据
// 保留此代码仅供参考，实际不再启动

var mlAutoReviewRunning int32

// StartMLDetectionAutoReviewWorker 启动 ML 检测日志自动 AI 审查工作器
// 已废弃：不再使用后台扫描方式，改为实时触发
func StartMLDetectionAutoReviewWorker(ctx context.Context) {
	// 已废弃，直接返回不执行
	// AI 研判现在在 ml_detection.go 的 SaveMLDetectionLog 中实时触发
	return
}

func runMLDetectionAutoReviewOnce() {
	if !atomic.CompareAndSwapInt32(&mlAutoReviewRunning, 0, 1) {
		return
	}
	defer atomic.StoreInt32(&mlAutoReviewRunning, 0)

	var aiConfig database.AIConfig
	if err := database.DB.First(&aiConfig).Error; err != nil {
		return
	}
	if !aiConfig.Enabled {
		return
	}
	if aiConfig.APIEndpoint == "" || aiConfig.APIKey == "" {
		return
	}

	var mlConfig database.MLWAFConfig
	if err := database.DB.First(&mlConfig).Error; err != nil {
		return
	}
	if !mlConfig.Enabled {
		return
	}
	if mlConfig.AIReviewThreshold <= 0 {
		return
	}

	var pendingLogs []database.MLDetectionLog
	if err := database.DB.
		Where("(ai_review_status = ? OR ai_review_status = ?)", "pending", "").
		Where("risk_score >= ?", mlConfig.AIReviewThreshold).
		Order("created_at DESC").
		Limit(10).
		Find(&pendingLogs).Error; err != nil {
		fmt.Printf("[ML-AutoReview] 查询待审查日志失败: %v\n", err)
		return
	}

	if len(pendingLogs) == 0 {
		return
	}

	fmt.Printf("[ML-AutoReview] 发现 %d 条待审查日志，开始自动审查\n", len(pendingLogs))

	for _, log := range pendingLogs {
		processMLDetectionLogWithAI(&log, &aiConfig)
		time.Sleep(2 * time.Second)
	}
}

func processMLDetectionLogWithAI(log *database.MLDetectionLog, aiConfig *database.AIConfig) {
	database.DB.Model(log).Update("ai_review_status", "reviewing")

	// 构建独立的 AI 研判 prompt，不包含 ML 评分
	prompt := buildMLLogAIPrompt(log.Method, log.Path, log.QueryString, log.SourceIP, log.RequestHeaders, log.RequestBody, log.SiteDomain)

	suggestion, err := callAIForText(prompt, aiConfig)

	var status, analysis string
	if err != nil {
		status = "failed"
		analysis = fmt.Sprintf("AI分析失败: %v", err)
		fmt.Printf("[ML-AutoReview] 日志 %d AI分析失败: %v\n", log.ID, err)
	} else {
		if suggestion.ShouldBlock {
			status = "ai_approved_block"
			analysis = fmt.Sprintf("【判定攻击】%s (置信度: %.1f)\n理由: %s", suggestion.AttackType, suggestion.RiskScore, suggestion.Reason)
		} else {
			status = "ai_approved_whitelist"
			analysis = fmt.Sprintf("【判定正常】%s", suggestion.Reason)
		}
		fmt.Printf("[ML-AutoReview] 日志 %d 审查完成: %s\n", log.ID, status)
	}

	now := time.Now()
	database.DB.Model(log).Updates(map[string]interface{}{
		"ai_review_status": status,
		"ai_analysis":      analysis,
		"ai_reviewed_at":   &now,
	})

	if status == "ai_approved_block" && suggestion != nil {
		reviewItem := database.AIAutoReviewItem{
			CreatedAt:         now,
			SiteID:            log.SiteID,
			SiteDomain:        log.SiteDomain,
			GroupKey:          log.RayID,
			ExampleLogID:      log.ID,
			ExampleRayID:      log.RayID,
			Method:            log.Method,
			Path:              log.Path,
			Query:             log.QueryString,
			SourceIP:          log.SourceIP,
			HitCount:          1,
			Status:            "success",
			RiskScore:         suggestion.RiskScore,
			AttackType:        suggestion.AttackType,
			ShouldBlock:       suggestion.ShouldBlock,
			Reason:            suggestion.Reason,
			Decision:          "need_review",
			HumanStatus:       "pending",
			EnvRiskScore:      suggestion.EnvRiskScore,
			RequestRiskScore:  suggestion.RequestRiskScore,
			ResponseRiskScore: suggestion.ResponseRiskScore,
			EnvReason:         "ML自动审查触发",
			RequestReason:     suggestion.RequestReason,
			ResponseReason:    suggestion.ResponseReason,
		}
		if err := database.DB.Create(&reviewItem).Error; err != nil {
			fmt.Printf("[ML-AutoReview] 创建研判记录失败: %v\n", err)
		}
	}
}

// buildMLLogAIPrompt 构建独立的 AI 研判 prompt，不包含 ML 评分
// AI 应该完全基于请求内容独立判断，不受 ML 模型评分影响
func buildMLLogAIPrompt(method, path, query, sourceIP, reqHeaders, reqBody, siteDomain string) string {
	// 截断过长的内容
	if len(reqHeaders) > 4096 {
		reqHeaders = reqHeaders[:4096]
	}
	if len(reqBody) > 4096 {
		reqBody = reqBody[:4096]
	}

	// 获取站点上下文
	var site database.Site
	siteContext := ""
	if err := database.DB.Where("domain = ?", siteDomain).First(&site).Error; err == nil {
		siteContext = strings.TrimSpace(site.AIContext)
	}

	prompt := "请对以下 HTTP 请求进行独立的安全审查，判断是否存在攻击/异常行为。\n" +
		"注意：请完全基于请求内容进行判断，不要参考任何外部评分。\n" +
		"---\n" +
		"[基本信息]\n" +
		"IP: " + sourceIP + "\n" +
		"Host: " + siteDomain + "\n" +
		"\n"

	if siteContext != "" {
		prompt += "[站点信息]\n" +
			"站点描述: " + siteContext + "\n" +
			"\n"
	}

	prompt += "[请求信息]\n" +
		"Method: " + method + "\n" +
		"Path: " + path + "\n" +
		"Query: " + query + "\n"

	if reqHeaders != "" && reqHeaders != "{}" {
		prompt += "RequestHeaders(JSON): " + reqHeaders + "\n"
	}

	if reqBody != "" {
		prompt += "RequestBody: " + reqBody + "\n"
	}

	prompt += "\n---\n" +
		"请独立分析此请求是否为攻击，给出判断理由和建议的拦截规则（如果需要拦截）。"

	return prompt
}
