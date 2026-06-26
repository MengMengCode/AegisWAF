package handlers

import (
	"aegiswaf/database"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
)

// GetHumanTrustStats 获取人类信任分数统计
func GetHumanTrustStats(c *gin.Context) {
	var stats struct {
		TotalUsers        int64   `json:"total_users"`
		HighTrustUsers    int64   `json:"high_trust_users"`
		MediumTrustUsers  int64   `json:"medium_trust_users"`
		LowTrustUsers     int64   `json:"low_trust_users"`
		AvgTrustScore     float64 `json:"avg_trust_score"`
		TotalPOWCompleted int64   `json:"total_pow_completed"`
		EasyCompleted     int64   `json:"easy_completed"`
		MediumCompleted   int64   `json:"medium_completed"`
		HardCompleted     int64   `json:"hard_completed"`
		ExtremeCompleted  int64   `json:"extreme_completed"`
	}

	database.DB.Model(&database.HumanTrustScore{}).Count(&stats.TotalUsers)
	database.DB.Model(&database.HumanTrustScore{}).Where("trust_score >= ?", 80).Count(&stats.HighTrustUsers)
	database.DB.Model(&database.HumanTrustScore{}).Where("trust_score >= ? AND trust_score < ?", 50, 80).Count(&stats.MediumTrustUsers)
	database.DB.Model(&database.HumanTrustScore{}).Where("trust_score < ?", 50).Count(&stats.LowTrustUsers)

	database.DB.Model(&database.HumanTrustScore{}).Select("COALESCE(AVG(trust_score), 50)").Scan(&stats.AvgTrustScore)
	database.DB.Model(&database.HumanTrustScore{}).Select("COALESCE(SUM(total_pow_completed), 0)").Scan(&stats.TotalPOWCompleted)
	database.DB.Model(&database.HumanTrustScore{}).Select("COALESCE(SUM(easy_completed), 0)").Scan(&stats.EasyCompleted)
	database.DB.Model(&database.HumanTrustScore{}).Select("COALESCE(SUM(medium_completed), 0)").Scan(&stats.MediumCompleted)
	database.DB.Model(&database.HumanTrustScore{}).Select("COALESCE(SUM(hard_completed), 0)").Scan(&stats.HardCompleted)
	database.DB.Model(&database.HumanTrustScore{}).Select("COALESCE(SUM(extreme_completed), 0)").Scan(&stats.ExtremeCompleted)

	c.JSON(http.StatusOK, stats)
}

// GetHumanTrustList 获取人类信任分数列表
func GetHumanTrustList(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	sortBy := c.DefaultQuery("sort_by", "updated_at")
	sortOrder := c.DefaultQuery("sort_order", "desc")

	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}

	var list []database.HumanTrustScore
	var total int64

	query := database.DB.Model(&database.HumanTrustScore{})

	if ip := c.Query("ip"); ip != "" {
		query = query.Where("client_ip LIKE ?", "%"+ip+"%")
	}

	if trustLevel := c.Query("trust_level"); trustLevel != "" {
		switch trustLevel {
		case "high":
			query = query.Where("trust_score >= ?", 80)
		case "medium":
			query = query.Where("trust_score >= ? AND trust_score < ?", 50, 80)
		case "low":
			query = query.Where("trust_score < ?", 50)
		}
	}

	if minScore := c.Query("min_score"); minScore != "" {
		if score, err := strconv.ParseFloat(minScore, 64); err == nil {
			query = query.Where("trust_score >= ?", score)
		}
	}
	if maxScore := c.Query("max_score"); maxScore != "" {
		if score, err := strconv.ParseFloat(maxScore, 64); err == nil {
			query = query.Where("trust_score <= ?", score)
		}
	}

	query.Count(&total)

	orderStr := sortBy
	if sortOrder == "desc" {
		orderStr += " DESC"
	}
	query.Order(orderStr).Offset((page - 1) * pageSize).Limit(pageSize).Find(&list)

	c.JSON(http.StatusOK, gin.H{
		"data":      list,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

// DeleteHumanTrust 删除人类信任记录
func DeleteHumanTrust(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的ID"})
		return
	}

	if err := database.DB.Delete(&database.HumanTrustScore{}, id).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
}

// BatchDeleteHumanTrust 批量删除人类信任记录
func BatchDeleteHumanTrust(c *gin.Context) {
	var req struct {
		IDs []uint `json:"ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || len(req.IDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的请求"})
		return
	}

	if err := database.DB.Delete(&database.HumanTrustScore{}, req.IDs).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "删除成功", "count": len(req.IDs)})
}

// ResetHumanTrustScore 重置人类信任分数
func ResetHumanTrustScore(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的ID"})
		return
	}

	updates := map[string]interface{}{
		"trust_score":          50,
		"enhanced_trust_score": 50,
		"behavior_score":       50,
		"device_score":         70,
		"location_score":       60,
		"temporal_score":       50,
		"consistency_score":    60,
	}

	if err := database.DB.Model(&database.HumanTrustScore{}).Where("id = ?", id).Updates(updates).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "重置失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "重置成功"})
}

// GetEnhancedHumanTrustStats 获取增强人类信任分数统计
func GetEnhancedHumanTrustStats(c *gin.Context) {
	var stats struct {
		TotalUsers          int64   `json:"total_users"`
		HighTrustUsers      int64   `json:"high_trust_users"`
		MediumTrustUsers    int64   `json:"medium_trust_users"`
		LowTrustUsers       int64   `json:"low_trust_users"`
		AvgTrustScore       float64 `json:"avg_trust_score"`
		AvgEnhancedScore    float64 `json:"avg_enhanced_score"`
		TotalPOWCompleted   int64   `json:"total_pow_completed"`
		AvgBehaviorScore    float64 `json:"avg_behavior_score"`
		AvgDeviceScore      float64 `json:"avg_device_score"`
		AvgLocationScore    float64 `json:"avg_location_score"`
		AvgTemporalScore    float64 `json:"avg_temporal_score"`
		AvgConsistencyScore float64 `json:"avg_consistency_score"`
		DesktopUsers        int64   `json:"desktop_users"`
		MobileUsers         int64   `json:"mobile_users"`
		TabletUsers         int64   `json:"tablet_users"`
		ChromeUsers         int64   `json:"chrome_users"`
		FirefoxUsers        int64   `json:"firefox_users"`
		SafariUsers         int64   `json:"safari_users"`
		EdgeUsers           int64   `json:"edge_users"`
		OtherBrowserUsers   int64   `json:"other_browser_users"`
	}

	database.DB.Model(&database.HumanTrustScore{}).Count(&stats.TotalUsers)

	database.DB.Model(&database.HumanTrustScore{}).Where("trust_score >= ?", 80).Count(&stats.HighTrustUsers)
	database.DB.Model(&database.HumanTrustScore{}).Where("trust_score >= ? AND trust_score < ?", 50, 80).Count(&stats.MediumTrustUsers)
	database.DB.Model(&database.HumanTrustScore{}).Where("trust_score < ?", 50).Count(&stats.LowTrustUsers)

	database.DB.Model(&database.HumanTrustScore{}).Select("COALESCE(AVG(trust_score), 50)").Scan(&stats.AvgTrustScore)
	database.DB.Model(&database.HumanTrustScore{}).Select("COALESCE(AVG(enhanced_trust_score), 50)").Scan(&stats.AvgEnhancedScore)
	database.DB.Model(&database.HumanTrustScore{}).Select("COALESCE(AVG(behavior_score), 50)").Scan(&stats.AvgBehaviorScore)
	database.DB.Model(&database.HumanTrustScore{}).Select("COALESCE(AVG(device_score), 70)").Scan(&stats.AvgDeviceScore)
	database.DB.Model(&database.HumanTrustScore{}).Select("COALESCE(AVG(location_score), 60)").Scan(&stats.AvgLocationScore)
	database.DB.Model(&database.HumanTrustScore{}).Select("COALESCE(AVG(temporal_score), 50)").Scan(&stats.AvgTemporalScore)
	database.DB.Model(&database.HumanTrustScore{}).Select("COALESCE(AVG(consistency_score), 60)").Scan(&stats.AvgConsistencyScore)

	database.DB.Model(&database.HumanTrustScore{}).Select("COALESCE(SUM(total_pow_completed), 0)").Scan(&stats.TotalPOWCompleted)

	database.DB.Model(&database.HumanTrustScore{}).Where("last_device_type = ?", "desktop").Count(&stats.DesktopUsers)
	database.DB.Model(&database.HumanTrustScore{}).Where("last_device_type = ?", "mobile").Count(&stats.MobileUsers)
	database.DB.Model(&database.HumanTrustScore{}).Where("last_device_type = ?", "tablet").Count(&stats.TabletUsers)

	database.DB.Model(&database.HumanTrustScore{}).Where("last_browser_family = ?", "chrome").Count(&stats.ChromeUsers)
	database.DB.Model(&database.HumanTrustScore{}).Where("last_browser_family = ?", "firefox").Count(&stats.FirefoxUsers)
	database.DB.Model(&database.HumanTrustScore{}).Where("last_browser_family = ?", "safari").Count(&stats.SafariUsers)
	database.DB.Model(&database.HumanTrustScore{}).Where("last_browser_family = ?", "edge").Count(&stats.EdgeUsers)
	database.DB.Model(&database.HumanTrustScore{}).Where("last_browser_family NOT IN (?, ?, ?, ?)", "chrome", "firefox", "safari", "edge").Count(&stats.OtherBrowserUsers)

	c.JSON(http.StatusOK, stats)
}

// GetPOWCompletionLogs 获取 POW 完成日志
func GetPOWCompletionLogs(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))

	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}

	var logs []database.POWCompletionLog
	var total int64

	query := database.DB.Model(&database.POWCompletionLog{})

	if level := c.Query("level"); level != "" {
		query = query.Where("challenge_level = ?", level)
	}
	if ip := c.Query("ip"); ip != "" {
		query = query.Where("client_ip LIKE ?", "%"+ip+"%")
	}
	if triggeredAttack := c.Query("triggered_attack"); triggeredAttack == "true" {
		query = query.Where("triggered_attack = ?", true)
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

// GetHumanTrustDetail 获取人类信任详情（包含POW历史和分数变更）
func GetHumanTrustDetail(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的ID"})
		return
	}

	var trust database.HumanTrustScore
	if err := database.DB.First(&trust, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
		return
	}

	var powLogs []database.POWCompletionLog
	database.DB.Where("ray_id = ?", trust.RayID).
		Order("created_at DESC").
		Limit(100).
		Find(&powLogs)

	type ScoreChange struct {
		Time        time.Time `json:"time"`
		Type        string    `json:"type"`
		Description string    `json:"description"`
		Delta       float64   `json:"delta"`
		Level       string    `json:"level"`
	}

	scoreChanges := make([]ScoreChange, 0)

	for _, pow := range powLogs {
		var delta float64
		switch pow.ChallengeLevel {
		case "easy":
			delta = 1.0
		case "medium":
			delta = 3.0
		case "hard":
			delta = 5.0
		case "extreme":
			delta = 8.0
		default:
			delta = 1.0
		}

		desc := fmt.Sprintf("完成 %s 难度 POW 挑战", pow.ChallengeLevel)
		if pow.CompletionTime > 0 {
			desc += fmt.Sprintf("，耗时 %dms", pow.CompletionTime)
		}

		change := ScoreChange{
			Time:        pow.CreatedAt,
			Type:        "pow_complete",
			Description: desc,
			Delta:       delta,
			Level:       pow.ChallengeLevel,
		}

		if pow.TriggeredAttack {
			scoreChanges = append(scoreChanges, ScoreChange{
				Time:        pow.CreatedAt.Add(time.Second),
				Type:        "attack_attempt",
				Description: "POW通过后触发攻击检测",
				Delta:       -10.0,
				Level:       "",
			})
		}

		scoreChanges = append(scoreChanges, change)
	}

	c.JSON(http.StatusOK, gin.H{
		"data": gin.H{
			"trust":         trust,
			"pow_logs":      powLogs,
			"score_changes": scoreChanges,
		},
	})
}

// GetHumanTrustTTL 获取人类信任的 POW 白名单剩余有效期
func GetHumanTrustTTL(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的ID"})
		return
	}

	var trust database.HumanTrustScore
	if err := database.DB.First(&trust, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
		return
	}

	// 从 Redis 获取 POW 白名单剩余时间
	var ttlSeconds int64 = -1
	if database.RedisClient != nil {
		ctx := c.Request.Context()
		// 使用 RayID+IP 作为白名单键
		key := fmt.Sprintf("pow:passed:%s:%s", trust.RayID, trust.ClientIP)
		ttl, err := database.RedisClient.TTL(ctx, key).Result()
		if err == nil && ttl > 0 {
			ttlSeconds = int64(ttl.Seconds())
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"id":          trust.ID,
		"ray_id":      trust.RayID,
		"client_ip":   trust.ClientIP,
		"ttl_seconds": ttlSeconds, // -1 表示已过期或不存在
	})
}

// RevokePOWTrust 吊销 POW 信任（清除白名单，强制重新挑战）
func RevokePOWTrust(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的ID"})
		return
	}

	var trust database.HumanTrustScore
	if err := database.DB.First(&trust, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "记录不存在"})
		return
	}

	// 从 Redis 删除 POW 白名单记录
	if database.RedisClient != nil {
		ctx := c.Request.Context()
		// 删除 POW 通过记录
		key := fmt.Sprintf("pow:passed:%s:%s", trust.RayID, trust.ClientIP)
		database.RedisClient.Del(ctx, key)
		// 删除指纹记录
		fpKey := fmt.Sprintf("pow:fp:%s", trust.ClientIP)
		database.RedisClient.Del(ctx, fpKey)
	}

	c.JSON(http.StatusOK, gin.H{
		"message":   "已吊销 POW 信任，该用户下次访问将需要重新完成 POW 挑战",
		"ray_id":    trust.RayID,
		"client_ip": trust.ClientIP,
	})
}

// BatchRevokePOWTrust 批量吊销 POW 信任
func BatchRevokePOWTrust(c *gin.Context) {
	var req struct {
		IDs []uint `json:"ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || len(req.IDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的请求"})
		return
	}

	var trusts []database.HumanTrustScore
	if err := database.DB.Where("id IN ?", req.IDs).Find(&trusts).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询失败"})
		return
	}

	revokedCount := 0
	if database.RedisClient != nil {
		ctx := c.Request.Context()
		for _, trust := range trusts {
			key := fmt.Sprintf("pow:passed:%s:%s", trust.RayID, trust.ClientIP)
			database.RedisClient.Del(ctx, key)
			fpKey := fmt.Sprintf("pow:fp:%s", trust.ClientIP)
			database.RedisClient.Del(ctx, fpKey)
			revokedCount++
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"message": fmt.Sprintf("已吊销 %d 个用户的 POW 信任", revokedCount),
		"count":   revokedCount,
	})
}
