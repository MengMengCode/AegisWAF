package handlers

import (
	"aegiswaf/database"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// ==================== 攻击特征管理（简化版，无规则库概念） ====================

// GetPatterns 获取攻击特征列表（支持分页和筛选）
func GetPatterns(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}

	query := database.DB.Model(&database.AttackPattern{})

	// 筛选条件
	if source := c.Query("source"); source != "" {
		query = query.Where("source = ?", source)
	}
	if attackType := c.Query("attack_type"); attackType != "" {
		query = query.Where("attack_type = ?", attackType)
	}
	if riskLevel := c.Query("risk_level"); riskLevel != "" {
		query = query.Where("risk_level = ?", riskLevel)
	}
	if enabled := c.Query("enabled"); enabled != "" {
		query = query.Where("enabled = ?", enabled == "true")
	}
	if keyword := c.Query("keyword"); keyword != "" {
		like := "%" + keyword + "%"
		query = query.Where("name LIKE ? OR pattern LIKE ? OR description LIKE ?", like, like, like)
	}

	var total int64
	query.Count(&total)

	var patterns []database.AttackPattern
	query.Order("created_at DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&patterns)

	c.JSON(http.StatusOK, gin.H{
		"data":      patterns,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

// GetPatternStats 获取攻击特征统计
func GetPatternStats(c *gin.Context) {
	var stats struct {
		Total        int64 `json:"total"`
		Enabled      int64 `json:"enabled"`
		Disabled     int64 `json:"disabled"`
		ManualCount  int64 `json:"manual_count"`
		AICount      int64 `json:"ai_count"`
		ImportCount  int64 `json:"import_count"`
		AttackLogCount int64 `json:"attack_log_count"`
		TotalMatches int64 `json:"total_matches"`
	}

	database.DB.Model(&database.AttackPattern{}).Count(&stats.Total)
	database.DB.Model(&database.AttackPattern{}).Where("enabled = ?", true).Count(&stats.Enabled)
	database.DB.Model(&database.AttackPattern{}).Where("enabled = ?", false).Count(&stats.Disabled)
	database.DB.Model(&database.AttackPattern{}).Where("source = ? OR source = '' OR source IS NULL", "manual").Count(&stats.ManualCount)
	database.DB.Model(&database.AttackPattern{}).Where("source = ?", "ai").Count(&stats.AICount)
	database.DB.Model(&database.AttackPattern{}).Where("source = ?", "import").Count(&stats.ImportCount)
	database.DB.Model(&database.AttackPattern{}).Where("source = ?", "attack_log").Count(&stats.AttackLogCount)

	var totalMatches struct {
		Sum int64
	}
	database.DB.Model(&database.AttackPattern{}).Select("COALESCE(SUM(match_count), 0) as sum").Scan(&totalMatches)
	stats.TotalMatches = totalMatches.Sum

	c.JSON(http.StatusOK, gin.H{"data": stats})
}

// GetAttackTypeStats 获取攻击类型分布统计
func GetAttackTypeStats(c *gin.Context) {
	type typeStats struct {
		AttackType string `json:"attack_type"`
		Count      int64  `json:"count"`
		Matches    int64  `json:"matches"`
	}

	var stats []typeStats
	database.DB.Model(&database.AttackPattern{}).
		Select("attack_type, COUNT(*) as count, COALESCE(SUM(match_count), 0) as matches").
		Group("attack_type").
		Order("count DESC").
		Scan(&stats)

	c.JSON(http.StatusOK, gin.H{"data": stats})
}

// CreatePattern 创建攻击特征
func CreatePattern(c *gin.Context) {
	var req struct {
		Name        string `json:"name" binding:"required"`
		Pattern     string `json:"pattern" binding:"required"`
		PatternType string `json:"pattern_type"`
		AttackType  string `json:"attack_type"`
		RiskLevel   string `json:"risk_level"`
		Description string `json:"description"`
		Enabled     bool   `json:"enabled"`
		Source      string `json:"source"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	pattern := database.AttackPattern{
		Name:        req.Name,
		Pattern:     req.Pattern,
		PatternType: req.PatternType,
		AttackType:  req.AttackType,
		RiskLevel:   req.RiskLevel,
		Description: req.Description,
		Enabled:     req.Enabled,
		Source:      req.Source,
		RuleSetID:   1, // 兼容旧字段
	}

	if pattern.PatternType == "" {
		pattern.PatternType = "regex"
	}
	if pattern.RiskLevel == "" {
		pattern.RiskLevel = "medium"
	}
	if pattern.Source == "" {
		pattern.Source = "manual"
	}

	if err := database.DB.Create(&pattern).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建特征失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": pattern})
}

// GetPattern 获取单个攻击特征
func GetPattern(c *gin.Context) {
	id := c.Param("id")
	var pattern database.AttackPattern
	if err := database.DB.First(&pattern, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "特征不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": pattern})
}

// UpdatePattern 更新攻击特征
func UpdatePattern(c *gin.Context) {
	id := c.Param("id")
	var pattern database.AttackPattern
	if err := database.DB.First(&pattern, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "特征不存在"})
		return
	}

	var req struct {
		Name        string `json:"name"`
		Pattern     string `json:"pattern"`
		PatternType string `json:"pattern_type"`
		AttackType  string `json:"attack_type"`
		RiskLevel   string `json:"risk_level"`
		Description string `json:"description"`
		Enabled     *bool  `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if req.Name != "" {
		pattern.Name = req.Name
	}
	if req.Pattern != "" {
		pattern.Pattern = req.Pattern
	}
	if req.PatternType != "" {
		pattern.PatternType = req.PatternType
	}
	if req.AttackType != "" {
		pattern.AttackType = req.AttackType
	}
	if req.RiskLevel != "" {
		pattern.RiskLevel = req.RiskLevel
	}
	if req.Description != "" {
		pattern.Description = req.Description
	}
	if req.Enabled != nil {
		pattern.Enabled = *req.Enabled
	}

	database.DB.Save(&pattern)
	c.JSON(http.StatusOK, gin.H{"data": pattern})
}

// DeletePattern 删除攻击特征
func DeletePattern(c *gin.Context) {
	id := c.Param("id")
	patternID, _ := strconv.ParseUint(id, 10, 32)
	if patternID > 0 {
		_ = database.DB.Model(&database.AIAutoReviewItem{}).Where("block_pattern_id = ?", patternID).Update("block_pattern_id", nil).Error
	}
	if err := database.DB.Delete(&database.AttackPattern{}, id).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除特征失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
}

// BatchDeletePatterns 批量删除攻击特征
func BatchDeletePatterns(c *gin.Context) {
	var req struct {
		IDs []uint `json:"ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if len(req.IDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请选择要删除的规则"})
		return
	}

	// 清除关联
	database.DB.Model(&database.AIAutoReviewItem{}).Where("block_pattern_id IN ?", req.IDs).Update("block_pattern_id", nil)

	if err := database.DB.Delete(&database.AttackPattern{}, req.IDs).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": fmt.Sprintf("成功删除 %d 条规则", len(req.IDs))})
}

// TogglePattern 切换特征启用状态
func TogglePattern(c *gin.Context) {
	id := c.Param("id")
	var pattern database.AttackPattern
	if err := database.DB.First(&pattern, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "特征不存在"})
		return
	}
	pattern.Enabled = !pattern.Enabled
	database.DB.Save(&pattern)
	c.JSON(http.StatusOK, gin.H{"data": pattern})
}

// BatchTogglePatterns 批量切换启用状态
func BatchTogglePatterns(c *gin.Context) {
	var req struct {
		IDs     []uint `json:"ids"`
		Enabled bool   `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if len(req.IDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请选择规则"})
		return
	}

	if err := database.DB.Model(&database.AttackPattern{}).Where("id IN ?", req.IDs).Update("enabled", req.Enabled).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	status := "启用"
	if !req.Enabled {
		status = "禁用"
	}
	c.JSON(http.StatusOK, gin.H{"message": fmt.Sprintf("成功%s %d 条规则", status, len(req.IDs))})
}

// ImportPatterns 导入攻击特征（从JSON）
func ImportPatterns(c *gin.Context) {
	file, _, err := c.Request.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请上传文件"})
		return
	}
	defer file.Close()

	data, err := io.ReadAll(file)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "读取文件失败"})
		return
	}

	var patterns []struct {
		Name        string `json:"name"`
		Pattern     string `json:"pattern"`
		PatternType string `json:"pattern_type"`
		AttackType  string `json:"attack_type"`
		RiskLevel   string `json:"risk_level"`
		Description string `json:"description"`
	}

	if err := json.Unmarshal(data, &patterns); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "JSON格式错误: " + err.Error()})
		return
	}

	var inserted, skipped int
	for _, p := range patterns {
		if p.Name == "" || p.Pattern == "" {
			skipped++
			continue
		}

		// 检查是否已存在相同pattern
		var existing database.AttackPattern
		if database.DB.Where("pattern = ?", p.Pattern).First(&existing).Error == nil {
			skipped++
			continue
		}

		newPattern := database.AttackPattern{
			Name:        p.Name,
			Pattern:     p.Pattern,
			PatternType: p.PatternType,
			AttackType:  p.AttackType,
			RiskLevel:   p.RiskLevel,
			Description: p.Description,
			Enabled:     true,
			Source:      "import",
			RuleSetID:   1,
		}
		if newPattern.PatternType == "" {
			newPattern.PatternType = "regex"
		}
		if newPattern.RiskLevel == "" {
			newPattern.RiskLevel = "medium"
		}

		if err := database.DB.Create(&newPattern).Error; err == nil {
			inserted++
		} else {
			skipped++
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"message":  fmt.Sprintf("导入完成：新增 %d 条，跳过 %d 条", inserted, skipped),
		"inserted": inserted,
		"skipped":  skipped,
	})
}

// ExportPatterns 导出攻击特征
func ExportPatterns(c *gin.Context) {
	format := c.DefaultQuery("format", "json")

	query := database.DB.Model(&database.AttackPattern{})

	// 支持筛选导出
	if source := c.Query("source"); source != "" {
		query = query.Where("source = ?", source)
	}
	if attackType := c.Query("attack_type"); attackType != "" {
		query = query.Where("attack_type = ?", attackType)
	}
	if enabled := c.Query("enabled"); enabled != "" {
		query = query.Where("enabled = ?", enabled == "true")
	}

	var patterns []database.AttackPattern
	query.Order("created_at DESC").Find(&patterns)

	if format == "csv" {
		c.Header("Content-Type", "text/csv")
		c.Header("Content-Disposition", "attachment; filename=attack_patterns.csv")

		writer := csv.NewWriter(c.Writer)
		defer writer.Flush()

		writer.Write([]string{"id", "name", "pattern", "pattern_type", "attack_type", "risk_level", "source", "enabled", "match_count", "description", "created_at"})

		for _, p := range patterns {
			writer.Write([]string{
				strconv.FormatUint(uint64(p.ID), 10),
				p.Name,
				p.Pattern,
				p.PatternType,
				p.AttackType,
				p.RiskLevel,
				p.Source,
				strconv.FormatBool(p.Enabled),
				strconv.Itoa(p.MatchCount),
				p.Description,
				p.CreatedAt.Format(time.RFC3339),
			})
		}
	} else {
		// JSON格式
		c.Header("Content-Type", "application/json")
		c.Header("Content-Disposition", "attachment; filename=attack_patterns.json")

		type exportPattern struct {
			Name        string `json:"name"`
			Pattern     string `json:"pattern"`
			PatternType string `json:"pattern_type"`
			AttackType  string `json:"attack_type"`
			RiskLevel   string `json:"risk_level"`
			Description string `json:"description"`
		}

		var exportData []exportPattern
		for _, p := range patterns {
			exportData = append(exportData, exportPattern{
				Name:        p.Name,
				Pattern:     p.Pattern,
				PatternType: p.PatternType,
				AttackType:  p.AttackType,
				RiskLevel:   p.RiskLevel,
				Description: p.Description,
			})
		}

		c.JSON(http.StatusOK, exportData)
	}
}

// ImportPatternsFromURL 从URL导入攻击特征
func ImportPatternsFromURL(c *gin.Context) {
	var req struct {
		URL string `json:"url" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// 获取远程JSON
	resp, err := http.Get(req.URL)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无法访问URL: " + err.Error()})
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("URL返回错误状态码: %d", resp.StatusCode)})
		return
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "读取响应失败"})
		return
	}

	var patterns []struct {
		Name        string `json:"name"`
		Pattern     string `json:"pattern"`
		PatternType string `json:"pattern_type"`
		AttackType  string `json:"attack_type"`
		RiskLevel   string `json:"risk_level"`
		Description string `json:"description"`
	}

	if err := json.Unmarshal(data, &patterns); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "JSON格式错误: " + err.Error()})
		return
	}

	var inserted, skipped int
	for _, p := range patterns {
		if p.Name == "" || p.Pattern == "" {
			skipped++
			continue
		}

		var existing database.AttackPattern
		if database.DB.Where("pattern = ?", p.Pattern).First(&existing).Error == nil {
			skipped++
			continue
		}

		newPattern := database.AttackPattern{
			Name:        p.Name,
			Pattern:     p.Pattern,
			PatternType: p.PatternType,
			AttackType:  p.AttackType,
			RiskLevel:   p.RiskLevel,
			Description: p.Description,
			Enabled:     true,
			Source:      "import",
			RuleSetID:   1,
		}
		if newPattern.PatternType == "" {
			newPattern.PatternType = "regex"
		}
		if newPattern.RiskLevel == "" {
			newPattern.RiskLevel = "medium"
		}

		if err := database.DB.Create(&newPattern).Error; err == nil {
			inserted++
		} else {
			skipped++
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"message":  fmt.Sprintf("导入完成：新增 %d 条，跳过 %d 条", inserted, skipped),
		"inserted": inserted,
		"skipped":  skipped,
	})
}

// MigrateOldPatterns 迁移旧数据：根据auto_added和ruleset_id设置source字段
func MigrateOldPatterns(c *gin.Context) {
	// 将 auto_added=true 的设为 ai
	result1 := database.DB.Model(&database.AttackPattern{}).
		Where("auto_added = ? AND (source = '' OR source IS NULL)", true).
		Update("source", "ai")

	// 将 ruleset_id=2 (AI规则库) 的设为 ai
	result2 := database.DB.Model(&database.AttackPattern{}).
		Where("ruleset_id = ? AND (source = '' OR source IS NULL)", 2).
		Update("source", "ai")

	// 其余的设为 manual
	result3 := database.DB.Model(&database.AttackPattern{}).
		Where("source = '' OR source IS NULL").
		Update("source", "manual")

	c.JSON(http.StatusOK, gin.H{
		"message": fmt.Sprintf("迁移完成：AI规则 %d 条，手动规则 %d 条",
			result1.RowsAffected+result2.RowsAffected, result3.RowsAffected),
	})
}

// GetSourceLabel 获取来源标签（用于前端显示）
func getSourceLabel(source string) string {
	switch strings.ToLower(source) {
	case "ai":
		return "AI添加"
	case "import":
		return "导入"
	case "attack_log":
		return "攻击日志"
	default:
		return "手动添加"
	}
}
