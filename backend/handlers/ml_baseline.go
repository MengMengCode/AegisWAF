package handlers

import (
	"aegiswaf/database"
	"aegiswaf/waf"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
)

// ==================== ML基线检测配置 ====================

// GetMLBaselineConfig 获取ML基线检测配置
func GetMLBaselineConfig(c *gin.Context) {
	var config database.MLBaselineConfig
	if err := database.DB.First(&config).Error; err != nil {
		// 返回默认配置
		config = database.MLBaselineConfig{
			Enabled:            false,
			MinSamples:         100,
			LearningWindowDays: 7,
			UpdateIntervalMins: 60,
			MaxSamplesPerLearn: 1000,
			AITriggerThreshold: 80,
			LogThreshold:       30,
			BlockThreshold:     95,
			WeightParam:        0.3,
			WeightHeader:       0.2,
			WeightBody:         0.2,
			WeightTime:         0.1,
			WeightResponse:     0.2,
		}
	}
	c.JSON(http.StatusOK, gin.H{"data": config})
}

// UpdateMLBaselineConfig 更新ML基线检测配置
func UpdateMLBaselineConfig(c *gin.Context) {
	var input struct {
		Enabled            bool    `json:"enabled"`
		MinSamples         int     `json:"min_samples"`
		LearningWindowDays int     `json:"learning_window_days"`
		UpdateIntervalMins int     `json:"update_interval_mins"`
		MaxSamplesPerLearn int     `json:"max_samples_per_learn"`
		AITriggerThreshold float64 `json:"ai_trigger_threshold"`
		LogThreshold       float64 `json:"log_threshold"`
		BlockThreshold     float64 `json:"block_threshold"`
		WeightParam        float64 `json:"weight_param"`
		WeightHeader       float64 `json:"weight_header"`
		WeightBody         float64 `json:"weight_body"`
		WeightTime         float64 `json:"weight_time"`
		WeightResponse     float64 `json:"weight_response"`
		ExcludedPaths      string  `json:"excluded_paths"`
		ExcludedMethods    string  `json:"excluded_methods"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的请求参数"})
		return
	}

	// 验证参数
	if input.MinSamples < 10 {
		input.MinSamples = 10
	}
	if input.LearningWindowDays < 1 {
		input.LearningWindowDays = 1
	}
	if input.UpdateIntervalMins < 5 {
		input.UpdateIntervalMins = 5
	}
	if input.AITriggerThreshold < 0 || input.AITriggerThreshold > 100 {
		input.AITriggerThreshold = 80
	}
	if input.LogThreshold < 0 || input.LogThreshold > 100 {
		input.LogThreshold = 30
	}
	if input.BlockThreshold < 0 || input.BlockThreshold > 100 {
		input.BlockThreshold = 95
	}

	// 验证权重总和
	totalWeight := input.WeightParam + input.WeightHeader + input.WeightBody + input.WeightTime + input.WeightResponse
	if totalWeight <= 0 {
		// 使用默认权重
		input.WeightParam = 0.3
		input.WeightHeader = 0.2
		input.WeightBody = 0.2
		input.WeightTime = 0.1
		input.WeightResponse = 0.2
	}

	var config database.MLBaselineConfig
	if err := database.DB.First(&config).Error; err != nil {
		// 创建新配置
		config = database.MLBaselineConfig{
			Enabled:            input.Enabled,
			MinSamples:         input.MinSamples,
			LearningWindowDays: input.LearningWindowDays,
			UpdateIntervalMins: input.UpdateIntervalMins,
			MaxSamplesPerLearn: input.MaxSamplesPerLearn,
			AITriggerThreshold: input.AITriggerThreshold,
			LogThreshold:       input.LogThreshold,
			BlockThreshold:     input.BlockThreshold,
			WeightParam:        input.WeightParam,
			WeightHeader:       input.WeightHeader,
			WeightBody:         input.WeightBody,
			WeightTime:         input.WeightTime,
			WeightResponse:     input.WeightResponse,
			ExcludedPaths:      input.ExcludedPaths,
			ExcludedMethods:    input.ExcludedMethods,
		}
		if err := database.DB.Create(&config).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "创建配置失败"})
			return
		}
	} else {
		// 更新配置
		config.Enabled = input.Enabled
		config.MinSamples = input.MinSamples
		config.LearningWindowDays = input.LearningWindowDays
		config.UpdateIntervalMins = input.UpdateIntervalMins
		config.MaxSamplesPerLearn = input.MaxSamplesPerLearn
		config.AITriggerThreshold = input.AITriggerThreshold
		config.LogThreshold = input.LogThreshold
		config.BlockThreshold = input.BlockThreshold
		config.WeightParam = input.WeightParam
		config.WeightHeader = input.WeightHeader
		config.WeightBody = input.WeightBody
		config.WeightTime = input.WeightTime
		config.WeightResponse = input.WeightResponse
		config.ExcludedPaths = input.ExcludedPaths
		config.ExcludedMethods = input.ExcludedMethods

		if err := database.DB.Save(&config).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "更新配置失败"})
			return
		}
	}

	// 清除缓存
	waf.GetMLEngine().ClearCache()

	c.JSON(http.StatusOK, gin.H{"data": config})
}

// ==================== 端点基线管理 ====================

// GetEndpointBaselines 获取端点基线列表
func GetEndpointBaselines(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	siteID, _ := strconv.ParseUint(c.Query("site_id"), 10, 32)
	phase := c.Query("phase") // learning / stable / outdated

	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}

	var baselines []database.EndpointBaseline
	var total int64

	query := database.DB.Model(&database.EndpointBaseline{})
	if siteID > 0 {
		query = query.Where("site_id = ?", siteID)
	}
	if phase != "" {
		query = query.Where("learning_phase = ?", phase)
	}

	query.Count(&total)
	query.Order("sample_count DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&baselines)

	// 获取站点域名
	siteIDs := make([]uint, 0)
	for _, b := range baselines {
		siteIDs = append(siteIDs, b.SiteID)
	}
	var sites []database.Site
	if len(siteIDs) > 0 {
		database.DB.Where("id IN ?", siteIDs).Find(&sites)
	}
	siteDomains := make(map[uint]string)
	for _, s := range sites {
		siteDomains[s.ID] = s.Domain
	}

	// 组装返回数据
	type baselineWithDomain struct {
		database.EndpointBaseline
		SiteDomain string `json:"site_domain"`
	}
	result := make([]baselineWithDomain, 0, len(baselines))
	for _, b := range baselines {
		result = append(result, baselineWithDomain{
			EndpointBaseline: b,
			SiteDomain:       siteDomains[b.SiteID],
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"data":      result,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

// GetEndpointBaseline 获取单个端点基线详情
func GetEndpointBaseline(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的ID"})
		return
	}

	var baseline database.EndpointBaseline
	if err := database.DB.First(&baseline, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "基线不存在"})
		return
	}

	// 获取站点域名
	var site database.Site
	database.DB.First(&site, baseline.SiteID)

	// 解析统计数据
	var paramStats database.EndpointBaselineParamStats
	var headerStats database.EndpointBaselineHeaderStats
	var bodyStats database.EndpointBaselineBodyStats
	var timeStats database.EndpointBaselineTimeStats
	var responseStats database.EndpointBaselineResponseStats

	if baseline.ParamStats != "" {
		json.Unmarshal([]byte(baseline.ParamStats), &paramStats)
	}
	if baseline.HeaderStats != "" {
		json.Unmarshal([]byte(baseline.HeaderStats), &headerStats)
	}
	if baseline.BodyStats != "" {
		json.Unmarshal([]byte(baseline.BodyStats), &bodyStats)
	}
	if baseline.TimeStats != "" {
		json.Unmarshal([]byte(baseline.TimeStats), &timeStats)
	}
	if baseline.ResponseStats != "" {
		json.Unmarshal([]byte(baseline.ResponseStats), &responseStats)
	}

	c.JSON(http.StatusOK, gin.H{
		"data": gin.H{
			"id":               baseline.ID,
			"site_id":          baseline.SiteID,
			"site_domain":      site.Domain,
			"method":           baseline.Method,
			"path_pattern":     baseline.PathPattern,
			"sample_count":     baseline.SampleCount,
			"learning_phase":   baseline.LearningPhase,
			"last_learned_at":  baseline.LastLearnedAt,
			"stable_at":        baseline.StableAt,
			"enabled":          baseline.Enabled,
			"custom_threshold": baseline.CustomThreshold,
			"param_stats":      paramStats,
			"header_stats":     headerStats,
			"body_stats":       bodyStats,
			"time_stats":       timeStats,
			"response_stats":   responseStats,
		},
	})
}

// UpdateEndpointBaseline 更新端点基线配置
func UpdateEndpointBaseline(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的ID"})
		return
	}

	var input struct {
		Enabled         bool     `json:"enabled"`
		CustomThreshold *float64 `json:"custom_threshold"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的请求参数"})
		return
	}

	var baseline database.EndpointBaseline
	if err := database.DB.First(&baseline, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "基线不存在"})
		return
	}

	baseline.Enabled = input.Enabled
	baseline.CustomThreshold = input.CustomThreshold

	if err := database.DB.Save(&baseline).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新失败"})
		return
	}

	// 清除缓存
	waf.GetMLEngine().ClearCache()

	c.JSON(http.StatusOK, gin.H{"data": baseline})
}

// DeleteEndpointBaseline 删除端点基线
func DeleteEndpointBaseline(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的ID"})
		return
	}

	if err := database.DB.Delete(&database.EndpointBaseline{}, id).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除失败"})
		return
	}

	// 清除缓存
	waf.GetMLEngine().ClearCache()

	c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
}

// ResetEndpointBaseline 重置端点基线（重新学习）
func ResetEndpointBaseline(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的ID"})
		return
	}

	var baseline database.EndpointBaseline
	if err := database.DB.First(&baseline, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "基线不存在"})
		return
	}

	// 重置统计数据
	baseline.SampleCount = 0
	baseline.LearningPhase = "learning"
	baseline.StableAt = nil
	baseline.ParamStats = ""
	baseline.HeaderStats = ""
	baseline.BodyStats = ""
	baseline.TimeStats = ""
	baseline.ResponseStats = ""

	if err := database.DB.Save(&baseline).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "重置失败"})
		return
	}

	// 清除缓存
	waf.GetMLEngine().ClearCache()

	c.JSON(http.StatusOK, gin.H{"message": "重置成功，将重新学习"})
}

// ==================== ML异常日志 ====================

// GetMLAnomalyLogs 获取ML异常检测日志
func GetMLAnomalyLogs(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	siteID, _ := strconv.ParseUint(c.Query("site_id"), 10, 32)
	minScore, _ := strconv.ParseFloat(c.DefaultQuery("min_score", "0"), 64)
	decision := c.Query("decision") // pending / normal / attack / ignored

	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}

	var logs []database.MLAnomalyLog
	var total int64

	query := database.DB.Model(&database.MLAnomalyLog{})
	if siteID > 0 {
		query = query.Where("site_id = ?", siteID)
	}
	if minScore > 0 {
		query = query.Where("anomaly_score >= ?", minScore)
	}
	if decision != "" {
		query = query.Where("decision = ?", decision)
	}

	query.Count(&total)
	query.Order("created_at DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&logs)

	c.JSON(http.StatusOK, gin.H{
		"data":      logs,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

// UpdateMLAnomalyLogDecision 更新ML异常日志决策
func UpdateMLAnomalyLogDecision(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的ID"})
		return
	}

	var input struct {
		Decision string `json:"decision" binding:"required,oneof=normal attack ignored"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的决策值"})
		return
	}

	var log database.MLAnomalyLog
	if err := database.DB.First(&log, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "日志不存在"})
		return
	}

	log.Decision = input.Decision
	if err := database.DB.Save(&log).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"data": log})
}

// ==================== 统计信息 ====================

// GetMLBaselineStats 获取ML基线统计信息
func GetMLBaselineStats(c *gin.Context) {
	var totalBaselines int64
	var learningBaselines int64
	var stableBaselines int64
	var totalAnomalies int64
	var triggeredAICount int64

	database.DB.Model(&database.EndpointBaseline{}).Count(&totalBaselines)
	database.DB.Model(&database.EndpointBaseline{}).Where("learning_phase = ?", "learning").Count(&learningBaselines)
	database.DB.Model(&database.EndpointBaseline{}).Where("learning_phase = ?", "stable").Count(&stableBaselines)
	database.DB.Model(&database.MLAnomalyLog{}).Count(&totalAnomalies)
	database.DB.Model(&database.MLAnomalyLog{}).Where("triggered_ai = ?", true).Count(&triggeredAICount)

	// 获取配置状态
	var config database.MLBaselineConfig
	enabled := false
	if err := database.DB.First(&config).Error; err == nil {
		enabled = config.Enabled
	}

	c.JSON(http.StatusOK, gin.H{
		"data": gin.H{
			"enabled":            enabled,
			"total_baselines":    totalBaselines,
			"learning_baselines": learningBaselines,
			"stable_baselines":   stableBaselines,
			"total_anomalies":    totalAnomalies,
			"triggered_ai_count": triggeredAICount,
		},
	})
}

// ==================== Payload模式检测 ====================

// GetPayloadPatterns 获取Payload模式列表
func GetPayloadPatterns(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	siteID, _ := strconv.ParseUint(c.Query("site_id"), 10, 32)
	status := c.Query("status") // pending / reviewing / safe / attack

	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}

	var patterns []database.PayloadPattern
	var total int64

	query := database.DB.Model(&database.PayloadPattern{})
	if siteID > 0 {
		query = query.Where("site_id = ?", siteID)
	}
	if status != "" {
		query = query.Where("status = ?", status)
	}

	query.Count(&total)
	query.Order("created_at DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&patterns)

	c.JSON(http.StatusOK, gin.H{
		"items":     patterns,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

// GetPayloadPatternStats 获取Payload模式统计
func GetPayloadPatternStats(c *gin.Context) {
	siteID, _ := strconv.ParseUint(c.Query("site_id"), 10, 32)

	type Result struct {
		Status string
		Count  int64
	}
	var results []Result

	query := database.DB.Model(&database.PayloadPattern{}).
		Select("status, count(*) as count").
		Group("status")
	if siteID > 0 {
		query = query.Where("site_id = ?", siteID)
	}
	query.Find(&results)

	stats := map[string]int64{
		"pending":   0,
		"reviewing": 0,
		"safe":      0,
		"attack":    0,
	}
	for _, r := range results {
		stats[r.Status] = r.Count
	}

	c.JSON(http.StatusOK, stats)
}

// UpdatePayloadPatternStatus 更新Payload模式状态
func UpdatePayloadPatternStatus(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的ID"})
		return
	}

	var input struct {
		Status string `json:"status" binding:"required,oneof=pending reviewing safe attack"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的状态值"})
		return
	}

	var pattern database.PayloadPattern
	if err := database.DB.First(&pattern, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "模式不存在"})
		return
	}

	pattern.Status = input.Status
	if err := database.DB.Save(&pattern).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新失败"})
		return
	}

	// 清除缓存
	waf.GetPayloadEngine().ClearCache()

	c.JSON(http.StatusOK, gin.H{"data": pattern})
}

// DeletePayloadPattern 删除Payload模式
func DeletePayloadPattern(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的ID"})
		return
	}

	if err := database.DB.Delete(&database.PayloadPattern{}, id).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除失败"})
		return
	}

	// 清除缓存
	waf.GetPayloadEngine().ClearCache()

	c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
}
