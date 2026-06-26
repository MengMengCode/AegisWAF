package handlers

import (
	"aegiswaf/database"
	"encoding/csv"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
)

// GetMLTrainingSamples 获取训练样本列表
func GetMLTrainingSamples(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}

	query := database.DB.Model(&database.MLTrainingSample{})

	if sourceType := c.Query("source_type"); sourceType != "" {
		query = query.Where("source_type = ?", sourceType)
	}
	if label := c.Query("label"); label != "" {
		query = query.Where("label = ?", label)
	}
	if labelSource := c.Query("label_source"); labelSource != "" {
		query = query.Where("label_source = ?", labelSource)
	}
	if isHighQuality := c.Query("is_high_quality"); isHighQuality == "true" {
		query = query.Where("is_high_quality = ?", true)
	}
	if siteID := c.Query("site_id"); siteID != "" {
		query = query.Where("site_id = ?", siteID)
	}
	if usedInTraining := c.Query("used_in_training"); usedInTraining != "" {
		if usedInTraining == "true" {
			query = query.Where("used_in_training = ?", true)
		} else if usedInTraining == "false" {
			query = query.Where("used_in_training = ?", false)
		}
	}

	var total int64
	query.Count(&total)

	var samples []database.MLTrainingSample
	query.Order("created_at DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&samples)

	c.JSON(http.StatusOK, gin.H{
		"data":      samples,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

// GetMLTrainingSampleStats 获取训练样本统计
func GetMLTrainingSampleStats(c *gin.Context) {
	var stats struct {
		Total            int64 `json:"total"`
		AttackSamples    int64 `json:"attack_samples"`
		NormalSamples    int64 `json:"normal_samples"`
		HighQuality      int64 `json:"high_quality"`
		HumanLabeled     int64 `json:"human_labeled"`
		AILabeled        int64 `json:"ai_labeled"`
		AutoLabeled      int64 `json:"auto_labeled"`
		UsedInTraining   int64 `json:"used_in_training"`
		UnusedInTraining int64 `json:"unused_in_training"`
	}

	database.DB.Model(&database.MLTrainingSample{}).Count(&stats.Total)
	database.DB.Model(&database.MLTrainingSample{}).Where("label = ?", "attack").Count(&stats.AttackSamples)
	database.DB.Model(&database.MLTrainingSample{}).Where("label = ?", "normal").Count(&stats.NormalSamples)
	database.DB.Model(&database.MLTrainingSample{}).Where("is_high_quality = ?", true).Count(&stats.HighQuality)
	database.DB.Model(&database.MLTrainingSample{}).Where("label_source = ?", "human").Count(&stats.HumanLabeled)
	database.DB.Model(&database.MLTrainingSample{}).Where("label_source = ?", "ai").Count(&stats.AILabeled)
	database.DB.Model(&database.MLTrainingSample{}).Where("label_source = ?", "auto").Count(&stats.AutoLabeled)
	database.DB.Model(&database.MLTrainingSample{}).Where("used_in_training = ?", true).Count(&stats.UsedInTraining)
	database.DB.Model(&database.MLTrainingSample{}).Where("used_in_training = ?", false).Count(&stats.UnusedInTraining)

	// 来源统计
	type sourceCount struct {
		SourceType string `json:"source_type"`
		Count      int64  `json:"count"`
	}
	var sourceCounts []sourceCount
	database.DB.Model(&database.MLTrainingSample{}).
		Select("source_type, COUNT(*) as count").
		Group("source_type").
		Scan(&sourceCounts)

	sources := map[string]int64{
		"attack_logs":   0,
		"traffic_logs":  0,
		"ml_detection":  0,
		"ai_review":     0,
		"human_label":   0,
		"pow_verified":  0,
	}
	for _, sc := range sourceCounts {
		switch sc.SourceType {
		case "attack_log":
			sources["attack_logs"] = sc.Count
		case "traffic_log":
			sources["traffic_logs"] = sc.Count
		case "ml_detection":
			sources["ml_detection"] = sc.Count
		case "ai_review":
			sources["ai_review"] = sc.Count
		case "human_label":
			sources["human_label"] = sc.Count
		case "pow_verified":
			sources["pow_verified"] = sc.Count
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"data": gin.H{
			"total":              stats.Total,
			"attack_samples":     stats.AttackSamples,
			"normal_samples":     stats.NormalSamples,
			"high_quality_samples": stats.HighQuality,
			"human_labeled":      stats.HumanLabeled,
			"ai_labeled":         stats.AILabeled,
			"auto_labeled":       stats.AutoLabeled,
			"used_in_training":   stats.UsedInTraining,
			"unused_in_training": stats.UnusedInTraining,
			"sources":            sources,
		},
	})
}

// GetTrainingSampleSourceStats 获取训练样本来源统计
func GetTrainingSampleSourceStats(c *gin.Context) {
	type sourceStats struct {
		SourceType string `json:"source_type"`
		Count      int64  `json:"count"`
	}

	var stats []sourceStats
	database.DB.Model(&database.MLTrainingSample{}).
		Select("source_type, COUNT(*) as count").
		Group("source_type").
		Scan(&stats)

	c.JSON(http.StatusOK, gin.H{"data": stats})
}

// ExportMLTrainingSamples 导出训练样本
func ExportMLTrainingSamples(c *gin.Context) {
	var samples []database.MLTrainingSample
	query := database.DB.Model(&database.MLTrainingSample{})

	if label := c.Query("label"); label != "" {
		query = query.Where("label = ?", label)
	}
	if isHighQuality := c.Query("is_high_quality"); isHighQuality == "true" {
		query = query.Where("is_high_quality = ?", true)
	}

	query.Order("created_at DESC").Limit(10000).Find(&samples)

	c.Header("Content-Type", "text/csv")
	c.Header("Content-Disposition", "attachment; filename=training_samples.csv")

	writer := csv.NewWriter(c.Writer)
	defer writer.Flush()

	writer.Write([]string{"id", "source_type", "site_domain", "method", "path", "query_string", "label", "label_source", "is_high_quality", "created_at"})

	for _, s := range samples {
		writer.Write([]string{
			strconv.FormatUint(uint64(s.ID), 10),
			s.SourceType,
			s.SiteDomain,
			s.Method,
			s.Path,
			s.QueryString,
			s.Label,
			s.LabelSource,
			strconv.FormatBool(s.IsHighQuality),
			s.CreatedAt.Format(time.RFC3339),
		})
	}
}

// GetMLTrainingSample 获取单个训练样本
func GetMLTrainingSample(c *gin.Context) {
	id := c.Param("id")
	var sample database.MLTrainingSample
	if err := database.DB.First(&sample, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "样本不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": sample})
}

// DeleteMLTrainingSample 删除训练样本
func DeleteMLTrainingSample(c *gin.Context) {
	id := c.Param("id")
	if err := database.DB.Delete(&database.MLTrainingSample{}, id).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
}

// BatchDeleteMLTrainingSamples 批量删除训练样本
func BatchDeleteMLTrainingSamples(c *gin.Context) {
	var req struct {
		IDs []uint `json:"ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if len(req.IDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请选择要删除的样本"})
		return
	}

	if err := database.DB.Delete(&database.MLTrainingSample{}, req.IDs).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": fmt.Sprintf("成功删除 %d 条样本", len(req.IDs))})
}

// UpdateMLTrainingSampleLabel 更新训练样本标签
func UpdateMLTrainingSampleLabel(c *gin.Context) {
	id := c.Param("id")
	var req struct {
		Label string `json:"label"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if req.Label != "attack" && req.Label != "normal" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "标签只能是 attack 或 normal"})
		return
	}

	var sample database.MLTrainingSample
	if err := database.DB.First(&sample, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "样本不存在"})
		return
	}

	updates := map[string]interface{}{
		"label":           req.Label,
		"label_source":    "human",
		"is_high_quality": true,
	}

	if err := database.DB.Model(&sample).Updates(updates).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "标签更新成功"})
}

// ClearMLTrainingSamples 清空训练样本
func ClearMLTrainingSamples(c *gin.Context) {
	var req struct {
		SourceType string `json:"source_type"`
		Label      string `json:"label"`
	}
	c.ShouldBindJSON(&req)

	query := database.DB
	if req.SourceType != "" {
		query = query.Where("source_type = ?", req.SourceType)
	}
	if req.Label != "" {
		query = query.Where("label = ?", req.Label)
	}

	result := query.Delete(&database.MLTrainingSample{})
	if result.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": result.Error.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": fmt.Sprintf("成功清空 %d 条样本", result.RowsAffected)})
}

// AddMLTrainingSampleFromLog 从ML检测日志添加训练样本
func AddMLTrainingSampleFromLog(c *gin.Context) {
	var req struct {
		LogID uint   `json:"log_id" binding:"required"`
		Label string `json:"label" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if req.Label != "attack" && req.Label != "normal" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "标签只能是 attack 或 normal"})
		return
	}

	// 获取ML检测日志
	var log database.MLDetectionLog
	if err := database.DB.First(&log, req.LogID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "日志不存在"})
		return
	}

	// 检查是否已存在相同来源的样本
	var existing database.MLTrainingSample
	if err := database.DB.Where("source_type = ? AND source_id = ?", "ml_detection", log.ID).First(&existing).Error; err == nil {
		c.JSON(http.StatusConflict, gin.H{"error": "该日志已添加为训练样本"})
		return
	}

	// 创建训练样本
	sample := database.MLTrainingSample{
		SourceType:     "ml_detection",
		SourceID:       log.ID,
		SiteID:         log.SiteID,
		SiteDomain:     log.SiteDomain,
		RayID:          log.RayID,
		SourceIP:       log.SourceIP,
		SourceCountry:  log.SourceCountry,
		Method:         log.Method,
		Path:           log.Path,
		QueryString:    log.QueryString,
		RequestHeaders: log.RequestHeaders,
		RequestBody:    log.RequestBody,
		Label:          req.Label,
		IsHighQuality:  true,
		LabelSource:    "human",
		Features:       log.Features,
	}

	if err := database.DB.Create(&sample).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "样本添加成功", "data": sample})
}

// BatchAddMLTrainingSamplesFromLogs 批量从ML检测日志添加训练样本
func BatchAddMLTrainingSamplesFromLogs(c *gin.Context) {
	var req struct {
		LogIDs []uint `json:"log_ids" binding:"required"`
		Label  string `json:"label" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if req.Label != "attack" && req.Label != "normal" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "标签只能是 attack 或 normal"})
		return
	}

	if len(req.LogIDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请选择要添加的日志"})
		return
	}

	// 获取ML检测日志
	var logs []database.MLDetectionLog
	if err := database.DB.Where("id IN ?", req.LogIDs).Find(&logs).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// 获取已存在的样本来源ID
	var existingSourceIDs []uint
	database.DB.Model(&database.MLTrainingSample{}).
		Where("source_type = ? AND source_id IN ?", "ml_detection", req.LogIDs).
		Pluck("source_id", &existingSourceIDs)

	existingMap := make(map[uint]bool)
	for _, id := range existingSourceIDs {
		existingMap[id] = true
	}

	// 批量创建样本
	var samples []database.MLTrainingSample
	var skipped int
	for _, log := range logs {
		if existingMap[log.ID] {
			skipped++
			continue
		}

		samples = append(samples, database.MLTrainingSample{
			SourceType:     "ml_detection",
			SourceID:       log.ID,
			SiteID:         log.SiteID,
			SiteDomain:     log.SiteDomain,
			RayID:          log.RayID,
			SourceIP:       log.SourceIP,
			SourceCountry:  log.SourceCountry,
			Method:         log.Method,
			Path:           log.Path,
			QueryString:    log.QueryString,
			RequestHeaders: log.RequestHeaders,
			RequestBody:    log.RequestBody,
			Label:          req.Label,
			IsHighQuality:  true,
			LabelSource:    "human",
			Features:       log.Features,
		})
	}

	if len(samples) == 0 {
		c.JSON(http.StatusOK, gin.H{
			"message": "所有日志已存在对应样本",
			"added":   0,
			"skipped": skipped,
		})
		return
	}

	if err := database.DB.CreateInBatches(samples, 100).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": fmt.Sprintf("成功添加 %d 条样本", len(samples)),
		"added":   len(samples),
		"skipped": skipped,
	})
}

// SyncTrainingSamplesFromSources 从各来源同步训练样本
func SyncTrainingSamplesFromSources(c *gin.Context) {
	var req struct {
		Sources []string `json:"sources"` // attack_log, traffic_log, ai_review
		Limit   int      `json:"limit"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if len(req.Sources) == 0 {
		req.Sources = []string{"attack_log", "ai_review"}
	}
	if req.Limit <= 0 || req.Limit > 10000 {
		req.Limit = 1000
	}

	var totalAdded int
	var results []gin.H

	for _, source := range req.Sources {
		var added int
		var err error

		switch source {
		case "attack_log":
			added, err = syncFromAttackLogs(req.Limit)
		case "ai_review":
			added, err = syncFromAIReview(req.Limit)
		case "traffic_log":
			added, err = syncFromTrafficLogs(req.Limit)
		default:
			continue
		}

		if err != nil {
			results = append(results, gin.H{
				"source": source,
				"added":  0,
				"error":  err.Error(),
			})
		} else {
			results = append(results, gin.H{
				"source": source,
				"added":  added,
			})
			totalAdded += added
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"message":     fmt.Sprintf("同步完成，共添加 %d 条样本", totalAdded),
		"total_added": totalAdded,
		"details":     results,
	})
}

// syncFromAttackLogs 从攻击日志同步样本
func syncFromAttackLogs(limit int) (int, error) {
	// 获取已同步的攻击日志ID
	var existingIDs []uint
	database.DB.Model(&database.MLTrainingSample{}).
		Where("source_type = ?", "attack_log").
		Pluck("source_id", &existingIDs)

	existingMap := make(map[uint]bool)
	for _, id := range existingIDs {
		existingMap[id] = true
	}

	// 获取未同步的攻击日志
	var logs []database.AttackLog
	query := database.DB.Model(&database.AttackLog{}).
		Where("blocked = ?", true).
		Order("created_at DESC").
		Limit(limit)

	if len(existingIDs) > 0 {
		query = query.Where("id NOT IN ?", existingIDs)
	}
	query.Find(&logs)

	if len(logs) == 0 {
		return 0, nil
	}

	// 创建样本
	var samples []database.MLTrainingSample
	for _, log := range logs {
		samples = append(samples, database.MLTrainingSample{
			SourceType:     "attack_log",
			SourceID:       log.ID,
			SiteID:         log.SiteID,
			SiteDomain:     log.SiteDomain,
			RayID:          log.RayID,
			SourceIP:       log.SourceIP,
			SourceCountry:  log.SourceCountry,
			Method:         log.RequestMethod,
			Path:           log.RequestPath,
			QueryString:    log.RequestQuery,
			RequestHeaders: log.RequestHeaders,
			RequestBody:    log.RequestBody,
			UserAgent:      log.UserAgent,
			Label:          "attack",
			IsHighQuality:  false,
			LabelSource:    "rule",
			AttackType:     log.AttackType,
			MatchedPattern: log.MatchedPattern,
		})
	}

	if err := database.DB.CreateInBatches(samples, 100).Error; err != nil {
		return 0, err
	}

	return len(samples), nil
}

// syncFromAIReview 从AI研判结果同步样本
func syncFromAIReview(limit int) (int, error) {
	// 获取已同步的AI研判ID
	var existingIDs []uint
	database.DB.Model(&database.MLTrainingSample{}).
		Where("source_type = ?", "ai_review").
		Pluck("source_id", &existingIDs)

	// 获取已完成的AI研判项（有明确决策的）
	var items []database.AIAutoReviewItem
	query := database.DB.Model(&database.AIAutoReviewItem{}).
		Where("status = ?", "success").
		Where("decision IN ?", []string{"auto_block", "need_review"}).
		Order("created_at DESC").
		Limit(limit)

	if len(existingIDs) > 0 {
		query = query.Where("id NOT IN ?", existingIDs)
	}
	query.Find(&items)

	if len(items) == 0 {
		return 0, nil
	}

	// 创建样本
	var samples []database.MLTrainingSample
	for _, item := range items {
		label := "normal"
		if item.ShouldBlock || item.RiskScore >= 70 {
			label = "attack"
		}

		samples = append(samples, database.MLTrainingSample{
			SourceType:    "ai_review",
			SourceID:      item.ID,
			SiteID:        item.SiteID,
			SiteDomain:    item.SiteDomain,
			SourceIP:      item.SourceIP,
			Method:        item.Method,
			Path:          item.Path,
			QueryString:   item.Query,
			UserAgent:     item.UserAgent,
			Label:         label,
			IsHighQuality: true,
			LabelSource:   "ai",
			AttackType:    item.AttackType,
		})
	}

	if err := database.DB.CreateInBatches(samples, 100).Error; err != nil {
		return 0, err
	}

	return len(samples), nil
}

// syncFromTrafficLogs 从流量日志同步正常样本
func syncFromTrafficLogs(limit int) (int, error) {
	// 获取已同步的流量日志ID
	var existingIDs []uint
	database.DB.Model(&database.MLTrainingSample{}).
		Where("source_type = ?", "traffic_log").
		Pluck("source_id", &existingIDs)

	// 获取正常流量日志（响应码200-299，无AI分析标记为攻击）
	var logs []database.TrafficLog
	query := database.DB.Model(&database.TrafficLog{}).
		Where("response_code >= 200 AND response_code < 300").
		Where("ai_analysis = '' OR ai_analysis IS NULL").
		Order("RAND()").
		Limit(limit)

	if len(existingIDs) > 0 {
		query = query.Where("id NOT IN ?", existingIDs)
	}
	query.Find(&logs)

	if len(logs) == 0 {
		return 0, nil
	}

	// 创建样本
	var samples []database.MLTrainingSample
	for _, log := range logs {
		samples = append(samples, database.MLTrainingSample{
			SourceType:     "traffic_log",
			SourceID:       log.ID,
			SiteID:         log.SiteID,
			SiteDomain:     log.SiteDomain,
			RayID:          log.RayID,
			SourceIP:       log.SourceIP,
			SourceCountry:  log.SourceCountry,
			Method:         log.RequestMethod,
			Path:           log.RequestPath,
			QueryString:    log.RequestQuery,
			RequestHeaders: log.RequestHeaders,
			RequestBody:    log.RequestBody,
			Label:          "normal",
			IsHighQuality:  false,
			LabelSource:    "auto",
		})
	}

	if err := database.DB.CreateInBatches(samples, 100).Error; err != nil {
		return 0, err
	}

	return len(samples), nil
}
