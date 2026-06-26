package waf

import (
	"aegiswaf/database"
	"log"
	"math"
	"sync"
	"time"
)

// DynamicThresholdManager 动态阈值管理器
type DynamicThresholdManager struct {
	mu              sync.RWMutex
	lastAdjustTime  time.Time
	adjustCooldown  time.Duration // 调整冷却时间
	maxAdjustStep   float64       // 单次最大调整幅度
	initialized     bool          // 是否已初始化
}

var thresholdManager = &DynamicThresholdManager{
	adjustCooldown: 5 * time.Minute, // 5分钟冷却
	maxAdjustStep:  5.0,             // 单次最多调整5分
	initialized:    false,
}

// POW 耗时基准值 (毫秒) - 基于难度级别的预期完成时间
// 这些值是根据 POW 难度位数计算的合理范围
var POWExpectedTime = map[string]struct {
	Min int64 // 最小合理耗时 (低于此值视为异常快)
	Max int64 // 最大合理耗时 (高于此值视为异常慢)
	Avg int64 // 预期平均耗时
}{
	"easy":    {Min: 500, Max: 15000, Avg: 3000},     // 3位前导零: 0.5-15秒，预期3秒
	"medium":  {Min: 2000, Max: 30000, Avg: 8000},    // 4位前导零: 2-30秒，预期8秒
	"hard":    {Min: 5000, Max: 60000, Avg: 15000},   // 5位前导零: 5-60秒，预期15秒
	"extreme": {Min: 10000, Max: 120000, Avg: 30000}, // 6位前导零: 10-120秒，预期30秒
}

// GetEffectiveThresholds 获取当前生效的阈值
// 如果启用动态调整，返回动态阈值；否则返回手动设置的阈值
// 如果动态阈值为0（未初始化），则使用静态阈值作为默认值
func GetEffectiveThresholds(cfg *database.MLWAFConfig) (easy, medium, hard, extreme float64) {
	if cfg.DynamicThresholdEnabled {
		// 使用动态阈值，但如果为0则回退到静态阈值
		easy = cfg.CurrentEasyThreshold
		if easy == 0 {
			easy = cfg.POWEasyThreshold
		}
		medium = cfg.CurrentMediumThreshold
		if medium == 0 {
			medium = cfg.POWMediumThreshold
		}
		hard = cfg.CurrentHardThreshold
		if hard == 0 {
			hard = cfg.POWHardThreshold
		}
		extreme = cfg.CurrentExtremeThreshold
		if extreme == 0 {
			extreme = cfg.POWExtremeThreshold
		}
		return easy, medium, hard, extreme
	}
	return cfg.POWEasyThreshold, cfg.POWMediumThreshold,
		cfg.POWHardThreshold, cfg.POWExtremeThreshold
}

// AdjustThresholds 根据攻击情况动态调整阈值
// 安全原则：
// 1. 只能向上调整（更严格），不能向下调整（除非非常安全）
// 2. 有冷却时间，防止频繁调整
// 3. 有调整上限，防止过度调整
// 4. 基于攻击率、挑战通过率、POW耗时综合判断
// 5. POW耗时异常（过快）会触发更严格的阈值
func AdjustThresholds() {
	thresholdManager.mu.Lock()
	defer thresholdManager.mu.Unlock()

	// 首次运行跳过冷却检查
	if thresholdManager.initialized {
		// 检查冷却时间
		if time.Since(thresholdManager.lastAdjustTime) < thresholdManager.adjustCooldown {
			return
		}
	}
	thresholdManager.initialized = true

	// 获取配置
	var cfg database.MLWAFConfig
	if err := database.DB.First(&cfg).Error; err != nil {
		return
	}

	// 计算统计数据
	stats := calculateAttackStats()
	powStats := calculatePOWTimeStats()

	// 更新统计数据到数据库
	updates := map[string]interface{}{
		"attack_rate_last_1h":     stats.AttackRate,
		"challenge_pass_rate":     stats.ChallengePassRate,
		"avg_pow_time_easy":       powStats.AvgTimeEasy,
		"avg_pow_time_medium":     powStats.AvgTimeMedium,
		"avg_pow_time_hard":       powStats.AvgTimeHard,
		"avg_pow_time_extreme":    powStats.AvgTimeExtreme,
		"pow_time_anomaly_rate":   powStats.AnomalyRate,
	}

	if !cfg.DynamicThresholdEnabled {
		// 即使未启用动态调整，也更新统计数据供前端显示
		database.DB.Model(&cfg).Updates(updates)
		return
	}

	// 更新配置对象
	cfg.AttackRateLast1h = stats.AttackRate
	cfg.ChallengePassRate = stats.ChallengePassRate
	cfg.AvgPOWTimeEasy = powStats.AvgTimeEasy
	cfg.AvgPOWTimeMedium = powStats.AvgTimeMedium
	cfg.AvgPOWTimeHard = powStats.AvgTimeHard
	cfg.AvgPOWTimeExtreme = powStats.AvgTimeExtreme
	cfg.POWTimeAnomalyRate = powStats.AnomalyRate

	// 根据攻击情况和POW耗时调整阈值
	adjustFactor := calculateAdjustFactor(stats, powStats)

	// 记录调整前的值
	oldEasy := cfg.CurrentEasyThreshold
	oldMedium := cfg.CurrentMediumThreshold
	oldHard := cfg.CurrentHardThreshold
	oldExtreme := cfg.CurrentExtremeThreshold

	// 应用调整（只能在配置的范围内调整）
	cfg.CurrentEasyThreshold = clamp(
		cfg.CurrentEasyThreshold+adjustFactor,
		cfg.DynamicEasyMin,
		cfg.DynamicEasyMax,
	)
	cfg.CurrentMediumThreshold = clamp(
		cfg.CurrentMediumThreshold+adjustFactor,
		cfg.DynamicMediumMin,
		cfg.DynamicMediumMax,
	)
	cfg.CurrentHardThreshold = clamp(
		cfg.CurrentHardThreshold+adjustFactor,
		cfg.DynamicHardMin,
		cfg.DynamicHardMax,
	)
	cfg.CurrentExtremeThreshold = clamp(
		cfg.CurrentExtremeThreshold+adjustFactor,
		cfg.DynamicExtremeMin,
		cfg.DynamicExtremeMax,
	)

	// 保存更新
	now := time.Now()
	cfg.LastThresholdAdjustAt = &now
	database.DB.Save(&cfg)

	// 清除配置缓存，让新阈值立即生效
	ClearMLConfigCache()

	thresholdManager.lastAdjustTime = now

	// 只有实际发生变化时才打印日志
	if oldEasy != cfg.CurrentEasyThreshold || oldMedium != cfg.CurrentMediumThreshold ||
		oldHard != cfg.CurrentHardThreshold || oldExtreme != cfg.CurrentExtremeThreshold {
		log.Printf("[DynamicThreshold] 阈值调整: Easy=%.1f→%.1f, Medium=%.1f→%.1f, Hard=%.1f→%.1f, Extreme=%.1f→%.1f (攻击率=%.2f%%, 通过率=%.2f%%, POW异常率=%.2f%%, 调整因子=%.1f)",
			oldEasy, cfg.CurrentEasyThreshold,
			oldMedium, cfg.CurrentMediumThreshold,
			oldHard, cfg.CurrentHardThreshold,
			oldExtreme, cfg.CurrentExtremeThreshold,
			stats.AttackRate*100, stats.ChallengePassRate*100, powStats.AnomalyRate*100, adjustFactor)
	} else {
		log.Printf("[DynamicThreshold] 统计更新: 攻击率=%.2f%%, 通过率=%.2f%%, POW异常率=%.2f%% (阈值无变化)",
			stats.AttackRate*100, stats.ChallengePassRate*100, powStats.AnomalyRate*100)
	}
}

// AttackStats 攻击统计
type AttackStats struct {
	TotalRequests      int64   // 总请求数
	ChallengeCount     int64   // 触发挑战数
	ChallengePassCount int64   // 挑战通过数
	AttackCount        int64   // 攻击数（规则拦截）
	AttackRate         float64 // 攻击率
	ChallengePassRate  float64 // 挑战通过率
}

// POWTimeStats POW耗时统计
type POWTimeStats struct {
	AvgTimeEasy    int64   // Easy 平均耗时 (ms)
	AvgTimeMedium  int64   // Medium 平均耗时 (ms)
	AvgTimeHard    int64   // Hard 平均耗时 (ms)
	AvgTimeExtreme int64   // Extreme 平均耗时 (ms)
	AnomalyRate    float64 // 异常率 (过快完成的比例)
	TotalCount     int64   // 总完成数
	AnomalyCount   int64   // 异常数
}

// calculateAttackStats 计算最近1小时的攻击统计
func calculateAttackStats() AttackStats {
	stats := AttackStats{}
	oneHourAgo := time.Now().Add(-1 * time.Hour)

	// 统计 ML 检测日志
	database.DB.Model(&database.MLDetectionLog{}).
		Where("created_at > ?", oneHourAgo).
		Count(&stats.TotalRequests)

	database.DB.Model(&database.MLDetectionLog{}).
		Where("created_at > ? AND decision = ?", oneHourAgo, "challenge").
		Count(&stats.ChallengeCount)

	// 统计 POW 完成数
	database.DB.Model(&database.POWCompletionLog{}).
		Where("created_at > ?", oneHourAgo).
		Count(&stats.ChallengePassCount)

	// 统计攻击日志
	database.DB.Model(&database.AttackLog{}).
		Where("created_at > ?", oneHourAgo).
		Count(&stats.AttackCount)

	// 计算比率
	if stats.TotalRequests > 0 {
		stats.AttackRate = float64(stats.AttackCount) / float64(stats.TotalRequests)
	}
	if stats.ChallengeCount > 0 {
		stats.ChallengePassRate = float64(stats.ChallengePassCount) / float64(stats.ChallengeCount)
	}

	log.Printf("[DynamicThreshold] 统计数据: 总请求=%d, 挑战=%d, 通过=%d, 攻击=%d",
		stats.TotalRequests, stats.ChallengeCount, stats.ChallengePassCount, stats.AttackCount)

	return stats
}

// calculatePOWTimeStats 计算POW耗时统计
func calculatePOWTimeStats() POWTimeStats {
	stats := POWTimeStats{}
	oneHourAgo := time.Now().Add(-1 * time.Hour)

	// 按难度级别统计平均耗时
	type AvgResult struct {
		Level   string
		AvgTime float64
		Count   int64
	}

	var results []AvgResult
	database.DB.Model(&database.POWCompletionLog{}).
		Select("challenge_level as level, AVG(completion_time) as avg_time, COUNT(*) as count").
		Where("created_at > ?", oneHourAgo).
		Group("challenge_level").
		Scan(&results)

	for _, r := range results {
		avgTime := int64(r.AvgTime)
		switch r.Level {
		case "easy":
			stats.AvgTimeEasy = avgTime
		case "medium":
			stats.AvgTimeMedium = avgTime
		case "hard":
			stats.AvgTimeHard = avgTime
		case "extreme":
			stats.AvgTimeExtreme = avgTime
		}
		stats.TotalCount += r.Count
	}

	// 统计异常快速完成的数量
	// 异常定义：完成时间低于该难度最小合理耗时的 50%
	for level, expected := range POWExpectedTime {
		minThreshold := expected.Min / 2 // 低于最小值的一半视为异常
		var count int64
		database.DB.Model(&database.POWCompletionLog{}).
			Where("created_at > ? AND challenge_level = ? AND completion_time < ?", oneHourAgo, level, minThreshold).
			Count(&count)
		stats.AnomalyCount += count
	}

	// 计算异常率
	if stats.TotalCount > 0 {
		stats.AnomalyRate = float64(stats.AnomalyCount) / float64(stats.TotalCount)
	}

	return stats
}

// calculateAdjustFactor 计算调整因子
// 返回值：正数表示提高阈值（更宽松），负数表示降低阈值（更严格）
// 安全原则：
// 1. 倾向于更严格，只有在非常确定安全时才放宽
// 2. POW耗时异常会触发更严格的阈值（防止攻击者利用）
// 3. 放宽阈值的条件非常严格，需要多个指标同时满足
func calculateAdjustFactor(stats AttackStats, powStats POWTimeStats) float64 {
	// 如果没有足够的数据，不做调整
	if stats.TotalRequests < 10 {
		return 0
	}

	// 基础调整因子
	factor := 0.0

	// ========== 1. 攻击率影响（攻击率高 -> 降低阈值，更严格）==========
	if stats.AttackRate > 0.1 { // 攻击率超过10%
		factor -= 3.0 // 大幅降低阈值
	} else if stats.AttackRate > 0.05 { // 攻击率超过5%
		factor -= 1.5
	} else if stats.AttackRate > 0.02 { // 攻击率超过2%
		factor -= 0.5
	}

	// ========== 2. POW耗时异常影响（关键安全指标）==========
	// 如果有大量异常快速完成，说明可能有攻击者使用高性能设备
	// 必须降低阈值，增加挑战难度
	if powStats.AnomalyRate > 0.2 { // 异常率超过20%
		factor -= 4.0 // 大幅降低阈值
		log.Printf("[DynamicThreshold] 警告: POW异常率过高(%.1f%%)，可能存在攻击，强制降低阈值", powStats.AnomalyRate*100)
	} else if powStats.AnomalyRate > 0.1 { // 异常率超过10%
		factor -= 2.0
	} else if powStats.AnomalyRate > 0.05 { // 异常率超过5%
		factor -= 1.0
	}

	// ========== 3. 检查各难度级别的平均耗时是否异常 ==========
	// 如果某个难度的平均耗时明显低于预期，说明可能有攻击者
	for level, expected := range POWExpectedTime {
		var avgTime int64
		switch level {
		case "easy":
			avgTime = powStats.AvgTimeEasy
		case "medium":
			avgTime = powStats.AvgTimeMedium
		case "hard":
			avgTime = powStats.AvgTimeHard
		case "extreme":
			avgTime = powStats.AvgTimeExtreme
		}

		if avgTime > 0 && avgTime < expected.Min {
			// 平均耗时低于最小合理值，可能有攻击
			factor -= 1.5
			log.Printf("[DynamicThreshold] 警告: %s级别平均耗时(%dms)低于预期最小值(%dms)", level, avgTime, expected.Min)
		}
	}

	// ========== 4. 挑战通过率影响（只有在有挑战数据时才考虑）==========
	if stats.ChallengeCount > 0 {
		// 通过率低说明挑战有效，可以维持或降低阈值
		if stats.ChallengePassRate < 0.3 { // 通过率低于30%
			// 挑战非常有效，可以适当降低阈值
			factor -= 1.0
		} else if stats.ChallengePassRate > 0.9 && stats.AttackRate < 0.01 && powStats.AnomalyRate < 0.02 {
			// 放宽条件非常严格：
			// - 通过率很高 (>90%)
			// - 攻击率很低 (<1%)
			// - POW异常率很低 (<2%)
			// 只有同时满足这三个条件才考虑小幅放宽
			factor += math.Min(0.3, thresholdManager.maxAdjustStep*0.05)
		}
	}

	// ========== 5. 限制调整幅度 ==========
	// 向下调整（更严格）可以更大幅度
	if factor < -thresholdManager.maxAdjustStep {
		factor = -thresholdManager.maxAdjustStep
	}
	// 向上调整（更宽松）限制更严格
	if factor > thresholdManager.maxAdjustStep*0.2 {
		factor = thresholdManager.maxAdjustStep * 0.2 // 最多只能放宽 1 分
	}

	return factor
}

// clamp 限制值在范围内
func clamp(value, min, max float64) float64 {
	if value < min {
		return min
	}
	if value > max {
		return max
	}
	return value
}

// StartDynamicThresholdAdjuster 启动动态阈值调整器
func StartDynamicThresholdAdjuster() {
	// 启动后立即执行一次
	go func() {
		time.Sleep(5 * time.Second) // 等待数据库连接稳定
		AdjustThresholds()
	}()

	// 定时执行
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()

		for range ticker.C {
			AdjustThresholds()
		}
	}()
	log.Println("[DynamicThreshold] 动态阈值调整器已启动")
}
