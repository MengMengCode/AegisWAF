package proxy

import (
	"aegiswaf/database"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// HumanTrustManager 人类信任分数管理器
type HumanTrustManager struct{}

// RequestFingerprint 请求指纹
type RequestFingerprint struct {
	UserAgent       string `json:"user_agent"`
	AcceptLanguage  string `json:"accept_language"`
	AcceptEncoding  string `json:"accept_encoding"`
	SecChUa         string `json:"sec_ch_ua"`
	SecChUaPlatform string `json:"sec_ch_ua_platform"`
	SecChUaMobile   string `json:"sec_ch_ua_mobile"`
}

// EnhancedFingerprint 增强指纹 - 包含更多稳定特征
type EnhancedFingerprint struct {
	RequestFingerprint
	BrowserFamily    string `json:"browser_family"`    // 浏览器家族
	BrowserVersion   string `json:"browser_version"`   // 浏览器主版本
	OSFamily         string `json:"os_family"`         // 操作系统家族
	DeviceType       string `json:"device_type"`       // 设备类型
	ScreenResolution string `json:"screen_resolution"` // 屏幕分辨率
	Timezone         string `json:"timezone"`          // 时区
	Fonts            string `json:"fonts"`             // 字体列表
	CanvasHash       string `json:"canvas_hash"`       // Canvas指纹
	WebGLHash        string `json:"webgl_hash"`        // WebGL指纹
	IPSubnet         string `json:"ip_subnet"`         // IP子网段
}

// ExtractFingerprint 从请求中提取指纹
func ExtractFingerprint(r *http.Request) RequestFingerprint {
	return RequestFingerprint{
		UserAgent:       r.Header.Get("User-Agent"),
		AcceptLanguage:  r.Header.Get("Accept-Language"),
		AcceptEncoding:  r.Header.Get("Accept-Encoding"),
		SecChUa:         r.Header.Get("Sec-CH-UA"),
		SecChUaPlatform: r.Header.Get("Sec-CH-UA-Platform"),
		SecChUaMobile:   r.Header.Get("Sec-CH-UA-Mobile"),
	}
}

// ExtractEnhancedFingerprint 提取增强指纹
func ExtractEnhancedFingerprint(r *http.Request, clientIP string) EnhancedFingerprint {
	basicFp := ExtractFingerprint(r)

	enhanced := EnhancedFingerprint{
		RequestFingerprint: basicFp,
		BrowserFamily:      parseBrowserFamily(basicFp.UserAgent),
		BrowserVersion:     parseBrowserVersion(basicFp.UserAgent),
		OSFamily:           parseOSFamily(basicFp.UserAgent),
		DeviceType:         parseDeviceType(basicFp.UserAgent),
		ScreenResolution:   r.Header.Get("X-Screen-Resolution"),
		Timezone:           r.Header.Get("X-Timezone"),
		Fonts:              r.Header.Get("X-Fonts"),
		CanvasHash:         r.Header.Get("X-Canvas-Hash"),
		WebGLHash:          r.Header.Get("X-WebGL-Hash"),
		IPSubnet:           extractIPSubnet(clientIP),
	}

	return enhanced
}

// ComputeHash 计算指纹哈希
func (fp *RequestFingerprint) ComputeHash() string {
	data := fmt.Sprintf("%s|%s|%s|%s|%s",
		fp.UserAgent,
		fp.AcceptLanguage,
		fp.SecChUa,
		fp.SecChUaPlatform,
		fp.SecChUaMobile,
	)
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:16]) // 使用前16字节
}

// ComputeEnhancedHash 计算增强指纹哈希（使用模糊匹配）
func (efp *EnhancedFingerprint) ComputeEnhancedHash() string {
	// 使用更稳定的特征进行哈希计算
	stableFeatures := fmt.Sprintf("%s|%s|%s|%s|%s|%s",
		efp.BrowserFamily,
		efp.OSFamily,
		efp.DeviceType,
		efp.IPSubnet,
		efp.CanvasHash,
		efp.WebGLHash,
	)
	hash := sha256.Sum256([]byte(stableFeatures))
	return hex.EncodeToString(hash[:16])
}

// ComputeFuzzyHash 计算模糊哈希（用于相似度匹配）
func (efp *EnhancedFingerprint) ComputeFuzzyHash() string {
	// 使用模糊特征进行哈希，允许一定程度的差异
	fuzzyFeatures := fmt.Sprintf("%s|%s|%s|%s",
		efp.BrowserFamily,
		efp.OSFamily,
		efp.DeviceType,
		efp.IPSubnet,
	)
	hash := sha256.Sum256([]byte(fuzzyFeatures))
	return hex.EncodeToString(hash[:20]) // 使用更长的哈希减少冲突
}

// GetHumanTrustScore 获取人类信任分数
// 返回 0-100 的分数，越高越可信
func GetHumanTrustScore(r *http.Request, clientIP string) float64 {
	rayID := r.Header.Get("X-Ray-ID")
	if rayID == "" {
		rayID = r.Header.Get("X-WAF-Ray-ID")
	}
	return GetEnhancedTrustScoreByRayID(rayID, r, clientIP).OverallScore
}

// GetEnhancedTrustScore 获取增强信任分数（多维度评估）- 兼容旧接口
func GetEnhancedTrustScore(r *http.Request, clientIP string) *EnhancedTrustScore {
	rayID := r.Header.Get("X-Ray-ID")
	if rayID == "" {
		rayID = r.Header.Get("X-WAF-Ray-ID")
	}
	return GetEnhancedTrustScoreByRayID(rayID, r, clientIP)
}

// GetEnhancedTrustScoreByRayID 根据 RayID 获取增强信任分数
func GetEnhancedTrustScoreByRayID(rayID string, r *http.Request, clientIP string) *EnhancedTrustScore {
	if rayID == "" {
		// 没有 RayID，返回默认分数
		return &EnhancedTrustScore{
			OverallScore:     50,
			BehaviorScore:    50,
			DeviceScore:      70,
			LocationScore:    60,
			TemporalScore:    50,
			ConsistencyScore: 60,
		}
	}

	enhancedFp := ExtractEnhancedFingerprint(r, clientIP)

	// 先从 Redis 缓存获取
	if database.RedisClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		key := fmt.Sprintf("human:trust:%s", rayID)
		if cached, err := database.RedisClient.Get(ctx, key).Result(); err == nil {
			var score EnhancedTrustScore
			if json.Unmarshal([]byte(cached), &score) == nil {
				return &score
			}
		}
	}

	// 从数据库获取基础信任数据
	var trust database.HumanTrustScore
	if database.DB != nil {
		if err := database.DB.Where("ray_id = ?", rayID).First(&trust).Error; err != nil {
			// 新用户，返回默认分数
			trust = database.HumanTrustScore{
				RayID:      rayID,
				ClientIP:   clientIP,
				TrustScore: 50,
			}
		}
	}

	// 计算增强信任分数
	enhancedScore := CalculateEnhancedTrustScore(&trust, clientIP, &enhancedFp)

	// 缓存到 Redis
	if database.RedisClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		key := fmt.Sprintf("human:trust:%s", rayID)
		if data, err := json.Marshal(enhancedScore); err == nil {
			database.RedisClient.Set(ctx, key, string(data), 5*time.Minute)
		}
	}

	return enhancedScore
}

// AdjustPOWDifficulty 根据人类信任分数调整 POW 难度
// 信任分数高的用户可以降低一个难度等级
func AdjustPOWDifficulty(originalLevel POWDifficultyLevel, trustScore float64) POWDifficultyLevel {
	// 信任分数阈值
	const (
		HighTrust     = 80 // 高信任，降低一级
		VeryHighTrust = 95 // 非常高信任，降低两级
	)

	if trustScore >= VeryHighTrust {
		// 非常高信任，降低两级
		switch originalLevel {
		case POWDifficultyExtreme:
			return POWDifficultyMedium
		case POWDifficultyHard:
			return POWDifficultyEasy
		case POWDifficultyMedium:
			return POWDifficultyEasy
		case POWDifficultyEasy:
			return POWDifficultyNone // 直接放行
		}
	} else if trustScore >= HighTrust {
		// 高信任，降低一级
		switch originalLevel {
		case POWDifficultyExtreme:
			return POWDifficultyHard
		case POWDifficultyHard:
			return POWDifficultyMedium
		case POWDifficultyMedium:
			return POWDifficultyEasy
		case POWDifficultyEasy:
			return POWDifficultyNone // 直接放行
		}
	}

	return originalLevel
}

// RecordPOWCompletion 记录 POW 完成情况
func RecordPOWCompletion(r *http.Request, clientIP string, rayID string, level POWDifficultyLevel, completionTimeMs int64, originalRiskScore float64, siteID uint, siteDomain string) {
	if database.DB == nil {
		return
	}

	enhancedFp := ExtractEnhancedFingerprint(r, clientIP)

	// 记录完成日志
	powLog := database.POWCompletionLog{
		SiteID:            siteID,
		SiteDomain:        siteDomain,
		RayID:             rayID,
		ClientIP:          clientIP,
		ChallengeLevel:    string(level),
		CompletionTime:    completionTimeMs,
		OriginalRiskScore: originalRiskScore,
		UserAgent:         enhancedFp.UserAgent,
		AcceptLanguage:    enhancedFp.AcceptLanguage,
		AcceptEncoding:    enhancedFp.AcceptEncoding,
		SecChUa:           enhancedFp.SecChUa,
		SecChUaPlatform:   enhancedFp.SecChUaPlatform,
		SecChUaMobile:     enhancedFp.SecChUaMobile,
		Referer:           r.Header.Get("Referer"),
		FingerprintHash:   enhancedFp.ComputeEnhancedHash(),
	}
	database.DB.Create(&powLog)

	// 更新 ML 检测日志中的 POW 完成信息
	// 查找最近的该 RayID+IP 的检测日志并更新
	go func() {
		var detectionLog database.MLDetectionLog
		// 查找最近5分钟内该 RayID 的 challenge 决策记录
		fiveMinAgo := time.Now().Add(-5 * time.Minute)
		err := database.DB.Where("ray_id = ? AND source_ip = ? AND decision = ? AND created_at > ?",
			rayID, clientIP, "challenge", fiveMinAgo).
			Order("created_at DESC").
			First(&detectionLog).Error
		if err == nil {
			// 更新 POW 完成信息
			database.DB.Model(&detectionLog).Updates(map[string]interface{}{
				"challenge_status":  "passed",
				"challenge_time_ms": completionTimeMs,
			})
		}
	}()

	// 更新人类信任分数（使用 RayID）
	go updateHumanTrustScoreByRayID(rayID, clientIP, level, &enhancedFp)
}

// updateHumanTrustScoreByRayID 异步更新人类信任分数（基于 RayID）
func updateHumanTrustScoreByRayID(rayID string, clientIP string, level POWDifficultyLevel, enhancedFp *EnhancedFingerprint) {
	if database.DB == nil || rayID == "" {
		return
	}

	var trust database.HumanTrustScore
	err := database.DB.Where("ray_id = ?", rayID).First(&trust).Error

	now := time.Now()
	if err != nil {
		// 新记录
		trust = database.HumanTrustScore{
			RayID:              rayID,
			ClientIP:           clientIP,
			TrustScore:         50, // 初始分数
			EnhancedTrustScore: 50,
			BehaviorScore:      50,
			DeviceScore:        70,
			LocationScore:      60,
			TemporalScore:      50,
			ConsistencyScore:   60,
			LastUserAgent:      enhancedFp.UserAgent,
			LastAcceptLanguage: enhancedFp.AcceptLanguage,
			LastBrowserFamily:  enhancedFp.BrowserFamily,
			LastOSFamily:       enhancedFp.OSFamily,
			LastDeviceType:     enhancedFp.DeviceType,
			LastIPSubnet:       enhancedFp.IPSubnet,
			LastSeenAt:         &now,
		}
	} else {
		trust.ClientIP = clientIP
		trust.LastUserAgent = enhancedFp.UserAgent
		trust.LastAcceptLanguage = enhancedFp.AcceptLanguage
		trust.LastBrowserFamily = enhancedFp.BrowserFamily
		trust.LastOSFamily = enhancedFp.OSFamily
		trust.LastDeviceType = enhancedFp.DeviceType
		trust.LastIPSubnet = enhancedFp.IPSubnet
		trust.LastSeenAt = &now
	}

	// 更新完成次数
	trust.TotalPOWCompleted++
	switch level {
	case POWDifficultyEasy:
		trust.EasyCompleted++
	case POWDifficultyMedium:
		trust.MediumCompleted++
	case POWDifficultyHard:
		trust.HardCompleted++
	case POWDifficultyExtreme:
		trust.ExtremeCompleted++
	}

	// 计算新的信任分数（基础版）
	trust.TrustScore = calculateTrustScore(&trust)

	// 计算增强信任分数（多维度评估）
	enhancedScore := CalculateEnhancedTrustScore(&trust, clientIP, enhancedFp)
	trust.EnhancedTrustScore = enhancedScore.OverallScore
	trust.BehaviorScore = enhancedScore.BehaviorScore
	trust.DeviceScore = enhancedScore.DeviceScore
	trust.LocationScore = enhancedScore.LocationScore
	trust.TemporalScore = enhancedScore.TemporalScore
	trust.ConsistencyScore = enhancedScore.ConsistencyScore

	// 保存
	if trust.ID == 0 {
		database.DB.Create(&trust)
	} else {
		database.DB.Save(&trust)
	}

	// 更新 Redis 缓存
	if database.RedisClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		key := fmt.Sprintf("human:trust:%s", rayID)
		if data, err := json.Marshal(enhancedScore); err == nil {
			database.RedisClient.Set(ctx, key, string(data), 5*time.Minute)
		}
	}

	log.Printf("[HumanTrust] Updated trust score for RayID %s: %.2f (Behavior:%.2f, Device:%.2f, Location:%.2f)",
		rayID[:8], trust.EnhancedTrustScore, trust.BehaviorScore, trust.DeviceScore, trust.LocationScore)
}

// calculateTrustScore 计算信任分数
// 基于：完成的 POW 难度、完成次数、是否触发过攻击检测
func calculateTrustScore(trust *database.HumanTrustScore) float64 {
	// 基础分数 50
	score := 50.0

	// 根据完成的 POW 难度加分
	// 难度越高，加分越多（表明更可能是人类）
	score += float64(trust.EasyCompleted) * 1     // 简单 +1
	score += float64(trust.MediumCompleted) * 3   // 中等 +3
	score += float64(trust.HardCompleted) * 6     // 困难 +6
	score += float64(trust.ExtremeCompleted) * 10 // 终极 +10

	// 正常请求数加分（通过 POW 后的正常行为）
	normalBonus := float64(trust.TotalNormalRequests) * 0.01
	if normalBonus > 10 {
		normalBonus = 10 // 最多 +10
	}
	score += normalBonus

	// 攻击尝试扣分
	score -= float64(trust.AttackAttempts) * 15

	// 限制在 0-100 范围
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	return score
}

// IncrementNormalRequestsByRayID 增加正常请求计数（基于 RayID）
func IncrementNormalRequestsByRayID(rayID string) {
	if database.DB == nil || rayID == "" {
		return
	}

	database.DB.Model(&database.HumanTrustScore{}).
		Where("ray_id = ?", rayID).
		UpdateColumn("total_normal_requests", database.DB.Raw("total_normal_requests + 1"))
}

// IncrementAttackAttemptsByRayID 增加攻击尝试计数（当用户通过POW后仍触发攻击检测时调用）
func IncrementAttackAttemptsByRayID(rayID string) {
	if database.DB == nil || rayID == "" {
		return
	}

	// 增加攻击计数
	database.DB.Model(&database.HumanTrustScore{}).
		Where("ray_id = ?", rayID).
		UpdateColumn("attack_attempts", database.DB.Raw("attack_attempts + 1"))

	// 重新计算并更新信任分数
	var trust database.HumanTrustScore
	if err := database.DB.Where("ray_id = ?", rayID).First(&trust).Error; err == nil {
		trust.TrustScore = calculateTrustScore(&trust)
		database.DB.Model(&trust).UpdateColumn("trust_score", trust.TrustScore)

		// 更新 Redis 缓存
		if database.RedisClient != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			key := fmt.Sprintf("human:trust:%s", rayID)
			database.RedisClient.Set(ctx, key, trust.TrustScore, 10*time.Minute)
		}
	}

	// 更新 POWCompletionLog 中的 triggered_attack 标记
	database.DB.Model(&database.POWCompletionLog{}).
		Where("ray_id = ?", rayID).
		Order("created_at DESC").
		Limit(1).
		UpdateColumn("triggered_attack", true)
}

// GetTrustScoreStats 获取信任分数统计（用于前端展示）
type TrustScoreStats struct {
	TotalUsers        int64   `json:"total_users"`
	HighTrustUsers    int64   `json:"high_trust_users"`   // >= 80
	MediumTrustUsers  int64   `json:"medium_trust_users"` // 50-79
	LowTrustUsers     int64   `json:"low_trust_users"`    // < 50
	AvgTrustScore     float64 `json:"avg_trust_score"`
	TotalPOWCompleted int64   `json:"total_pow_completed"`
}

func GetTrustScoreStats() *TrustScoreStats {
	if database.DB == nil {
		return nil
	}

	stats := &TrustScoreStats{}

	database.DB.Model(&database.HumanTrustScore{}).Count(&stats.TotalUsers)
	database.DB.Model(&database.HumanTrustScore{}).Where("trust_score >= ?", 80).Count(&stats.HighTrustUsers)
	database.DB.Model(&database.HumanTrustScore{}).Where("trust_score >= ? AND trust_score < ?", 50, 80).Count(&stats.MediumTrustUsers)
	database.DB.Model(&database.HumanTrustScore{}).Where("trust_score < ?", 50).Count(&stats.LowTrustUsers)

	var avgScore float64
	database.DB.Model(&database.HumanTrustScore{}).Select("COALESCE(AVG(trust_score), 50)").Scan(&avgScore)
	stats.AvgTrustScore = avgScore

	var totalPOW int64
	database.DB.Model(&database.HumanTrustScore{}).Select("COALESCE(SUM(total_pow_completed), 0)").Scan(&totalPOW)
	stats.TotalPOWCompleted = totalPOW

	return stats
}

// ExportPOWCompletionData 导出 POW 完成数据用于 ML 训练
func ExportPOWCompletionData(limit int) ([]map[string]interface{}, error) {
	if database.DB == nil {
		return nil, fmt.Errorf("database not initialized")
	}

	var logs []database.POWCompletionLog
	if err := database.DB.Order("created_at DESC").Limit(limit).Find(&logs).Error; err != nil {
		return nil, err
	}

	result := make([]map[string]interface{}, 0, len(logs))
	for _, l := range logs {
		result = append(result, map[string]interface{}{
			"fingerprint_hash":    l.FingerprintHash,
			"challenge_level":     l.ChallengeLevel,
			"completion_time":     l.CompletionTime,
			"original_risk_score": l.OriginalRiskScore,
			"user_agent":          l.UserAgent,
			"accept_language":     l.AcceptLanguage,
			"sec_ch_ua":           l.SecChUa,
			"sec_ch_ua_platform":  l.SecChUaPlatform,
			"triggered_attack":    l.TriggeredAttack,
			"subsequent_requests": l.SubsequentRequests,
		})
	}

	return result, nil
}

// SerializeTrustInfo 序列化信任信息用于传递
func SerializeTrustInfo(r *http.Request, trustScore float64) string {
	fp := ExtractFingerprint(r)
	info := map[string]interface{}{
		"fingerprint_hash": fp.ComputeHash(),
		"trust_score":      trustScore,
	}
	data, _ := json.Marshal(info)
	return string(data)
}

// ==================== 增强指纹解析函数 ====================

// parseBrowserFamily 解析浏览器家族
func parseBrowserFamily(userAgent string) string {
	ua := strings.ToLower(userAgent)

	switch {
	case strings.Contains(ua, "chrome") && !strings.Contains(ua, "edg"):
		return "chrome"
	case strings.Contains(ua, "firefox"):
		return "firefox"
	case strings.Contains(ua, "safari") && !strings.Contains(ua, "chrome"):
		return "safari"
	case strings.Contains(ua, "edg"):
		return "edge"
	case strings.Contains(ua, "opera"):
		return "opera"
	default:
		return "unknown"
	}
}

// parseBrowserVersion 解析浏览器主版本
func parseBrowserVersion(userAgent string) string {
	// Chrome/版本号 模式
	if match := regexp.MustCompile(`Chrome/(\d+)`).FindStringSubmatch(userAgent); len(match) > 1 {
		return match[1]
	}
	// Firefox/版本号 模式
	if match := regexp.MustCompile(`Firefox/(\d+)`).FindStringSubmatch(userAgent); len(match) > 1 {
		return match[1]
	}
	// Safari/版本号 模式
	if match := regexp.MustCompile(`Version/(\d+)`).FindStringSubmatch(userAgent); len(match) > 1 {
		return match[1]
	}

	return "unknown"
}

// parseOSFamily 解析操作系统家族
func parseOSFamily(userAgent string) string {
	ua := strings.ToLower(userAgent)

	switch {
	case strings.Contains(ua, "windows"):
		return "windows"
	case strings.Contains(ua, "mac os") || strings.Contains(ua, "macos"):
		return "macos"
	case strings.Contains(ua, "linux"):
		return "linux"
	case strings.Contains(ua, "android"):
		return "android"
	case strings.Contains(ua, "iphone") || strings.Contains(ua, "ipad"):
		return "ios"
	default:
		return "unknown"
	}
}

// parseDeviceType 解析设备类型
func parseDeviceType(userAgent string) string {
	ua := strings.ToLower(userAgent)

	switch {
	case strings.Contains(ua, "mobile") || strings.Contains(ua, "android") || strings.Contains(ua, "iphone"):
		return "mobile"
	case strings.Contains(ua, "tablet") || strings.Contains(ua, "ipad"):
		return "tablet"
	default:
		return "desktop"
	}
}

// extractIPSubnet 提取IP子网段
func extractIPSubnet(clientIP string) string {
	ip := net.ParseIP(clientIP)
	if ip == nil {
		return "unknown"
	}

	if ip.To4() != nil {
		// IPv4: 提取前3个字节作为子网
		parts := strings.Split(clientIP, ".")
		if len(parts) >= 3 {
			return fmt.Sprintf("%s.%s.%s.0/24", parts[0], parts[1], parts[2])
		}
	} else {
		// IPv6: 提取前64位作为子网
		parts := strings.Split(clientIP, ":")
		if len(parts) >= 4 {
			return fmt.Sprintf("%s:%s:%s:%s::/64", parts[0], parts[1], parts[2], parts[3])
		}
	}

	return "unknown"
}

// ==================== 多维度信任评估函数 ====================

// EnhancedTrustScore 增强信任分数结构
type EnhancedTrustScore struct {
	OverallScore     float64 `json:"overall_score"`     // 总体信任分数
	BehaviorScore    float64 `json:"behavior_score"`    // 行为信任分数
	DeviceScore      float64 `json:"device_score"`      // 设备信任分数
	LocationScore    float64 `json:"location_score"`    // 地理位置信任分数
	TemporalScore    float64 `json:"temporal_score"`    // 时间模式信任分数
	ConsistencyScore float64 `json:"consistency_score"` // 一致性信任分数
}

// CalculateEnhancedTrustScore 计算多维度增强信任分数
func CalculateEnhancedTrustScore(trust *database.HumanTrustScore, clientIP string, enhancedFp *EnhancedFingerprint) *EnhancedTrustScore {
	score := &EnhancedTrustScore{}

	// 1. 行为信任分数（基于POW完成情况）
	score.BehaviorScore = calculateBehaviorScore(trust)

	// 2. 设备信任分数（基于设备指纹稳定性）
	score.DeviceScore = calculateDeviceScore(enhancedFp)

	// 3. 地理位置信任分数（基于IP地理位置稳定性）
	score.LocationScore = calculateLocationScore(clientIP, trust)

	// 4. 时间模式信任分数（基于访问时间模式）
	score.TemporalScore = calculateTemporalScore(trust)

	// 5. 一致性信任分数（基于行为一致性）
	score.ConsistencyScore = calculateConsistencyScore(trust)

	// 6. 总体信任分数（加权平均）
	score.OverallScore = (score.BehaviorScore*0.4 + score.DeviceScore*0.2 +
		score.LocationScore*0.15 + score.TemporalScore*0.15 + score.ConsistencyScore*0.1)

	return score
}

// calculateBehaviorScore 计算行为信任分数
func calculateBehaviorScore(trust *database.HumanTrustScore) float64 {
	// 基础分数基于POW完成情况
	baseScore := trust.TrustScore

	// 攻击尝试扣分
	if trust.AttackAttempts > 0 {
		baseScore -= float64(trust.AttackAttempts) * 10
	}

	// 正常请求加分
	if trust.TotalNormalRequests > 10 {
		baseScore += math.Min(float64(trust.TotalNormalRequests)*0.5, 20)
	}

	return math.Max(0, math.Min(100, baseScore))
}

// calculateDeviceScore 计算设备信任分数
func calculateDeviceScore(enhancedFp *EnhancedFingerprint) float64 {
	score := 70.0 // 基础分数

	// 浏览器家族稳定性加分
	if enhancedFp.BrowserFamily != "unknown" {
		score += 10
	}

	// 操作系统稳定性加分
	if enhancedFp.OSFamily != "unknown" {
		score += 10
	}

	// Canvas/WebGL指纹存在加分
	if enhancedFp.CanvasHash != "" {
		score += 5
	}
	if enhancedFp.WebGLHash != "" {
		score += 5
	}

	return math.Min(100, score)
}

// calculateLocationScore 计算地理位置信任分数
func calculateLocationScore(clientIP string, trust *database.HumanTrustScore) float64 {
	score := 60.0 // 基础分数

	// 如果IP稳定且没有频繁变化，加分
	if trust.ClientIP == clientIP && trust.LastSeenAt != nil {
		// 最近活动时间在合理范围内加分
		if time.Since(*trust.LastSeenAt) < 24*time.Hour {
			score += 20
		}
	}

	return math.Min(100, score)
}

// calculateTemporalScore 计算时间模式信任分数
func calculateTemporalScore(trust *database.HumanTrustScore) float64 {
	score := 50.0 // 基础分数

	// 如果有足够的历史数据，分析时间模式
	if trust.TotalPOWCompleted > 5 && trust.LastSeenAt != nil {
		// 检查是否在正常活动时间段（9:00-18:00）
		hour := trust.LastSeenAt.Hour()
		if hour >= 9 && hour <= 18 {
			score += 20
		}
	}

	return math.Min(100, score)
}

// calculateConsistencyScore 计算一致性信任分数
func calculateConsistencyScore(trust *database.HumanTrustScore) float64 {
	score := 60.0 // 基础分数

	// 基于POW完成难度的一致性
	totalCompleted := trust.TotalPOWCompleted
	if totalCompleted > 0 {
		// 计算难度分布的一致性
		easyRatio := float64(trust.EasyCompleted) / float64(totalCompleted)
		hardRatio := float64(trust.HardCompleted+trust.ExtremeCompleted) / float64(totalCompleted)

		// 如果难度分布合理，加分
		if easyRatio < 0.8 && hardRatio < 0.5 {
			score += 20
		}
	}

	return math.Min(100, score)
}

// updateMLDetectionLogChallengeStatus 更新 ML 检测日志的挑战状态
// 当用户已有有效 POW cookie 时，将日志状态从 pending 更新为 passed
func updateMLDetectionLogChallengeStatus(rayID string, status string) {
	if database.DB == nil || rayID == "" {
		return
	}

	// 查找最近5分钟内该 RayID 的 challenge 决策记录并更新状态
	fiveMinAgo := time.Now().Add(-5 * time.Minute)
	result := database.DB.Model(&database.MLDetectionLog{}).
		Where("ray_id = ? AND decision = ? AND challenge_status = ? AND created_at > ?",
			rayID, "challenge", "pending", fiveMinAgo).
		Updates(map[string]interface{}{
			"challenge_status": status,
		})

	if result.RowsAffected > 0 {
		log.Printf("[POW] Updated ML detection log challenge_status to '%s' for RayID=%s (affected: %d)",
			status, rayID, result.RowsAffected)
	}
}

// updateMLDetectionLogToPassedByRayID 将指定 RayID 的最新 challenge 日志更新为 passed
// 用于用户已通过 POW 验证后，更新刚创建的日志记录
// 使用重试机制确保日志已创建后再更新
func updateMLDetectionLogToPassedByRayID(rayID string) {
	if database.DB == nil || rayID == "" {
		return
	}

	// 重试机制：日志创建是异步的，可能还没完成
	// 最多重试5次，每次间隔递增
	maxRetries := 5
	baseDelay := 200 * time.Millisecond

	for attempt := 1; attempt <= maxRetries; attempt++ {
		// 等待一段时间，让日志有机会被创建
		delay := time.Duration(attempt) * baseDelay
		time.Sleep(delay)

		// 查找最近10分钟内该 RayID 的 pending 状态记录并更新
		tenMinAgo := time.Now().Add(-10 * time.Minute)
		result := database.DB.Model(&database.MLDetectionLog{}).
			Where("ray_id = ? AND challenge_status = ? AND created_at > ?",
				rayID, "pending", tenMinAgo).
			Updates(map[string]interface{}{
				"challenge_status": "passed",
				"decision":         "allow", // 同时更新决策为 allow
			})

		if result.RowsAffected > 0 {
			log.Printf("[POW] Updated ML detection log to passed for RayID=%s (affected: %d, attempt: %d)",
				rayID, result.RowsAffected, attempt)
			return
		}

		// 如果没有找到记录，可能日志还没创建，继续重试
		if attempt < maxRetries {
			log.Printf("[POW] No pending log found for RayID=%s, retrying (%d/%d)...",
				rayID, attempt, maxRetries)
		}
	}

	log.Printf("[POW] Failed to update ML detection log for RayID=%s after %d attempts",
		rayID, maxRetries)
}
