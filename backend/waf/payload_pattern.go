package waf

import (
	"aegiswaf/database"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"sync"
	"time"
)

// ==================== Payload变化检测引擎 ====================
// 核心思路：
// 1. 记录每个端点已知的payload模式（签名）
// 2. 新的payload模式第一次出现时，触发AI审查
// 3. AI审查后产生规则建议，添加到WAF规则库
// 4. 相同的payload模式不再重复触发AI审查
// 5. WAF根据规则自主拦截，不需要每次调用AI

// PayloadPatternEngine payload模式检测引擎
type PayloadPatternEngine struct {
	mu              sync.RWMutex
	config          *database.MLBaselineConfig
	patternCache    map[string]*database.PayloadPattern // key: patternHash
	lastConfigLoad  time.Time
	lastCacheUpdate time.Time
}

var payloadEngine *PayloadPatternEngine
var payloadEngineOnce sync.Once

// GetPayloadEngine 获取Payload引擎单例
func GetPayloadEngine() *PayloadPatternEngine {
	payloadEngineOnce.Do(func() {
		payloadEngine = &PayloadPatternEngine{
			patternCache: make(map[string]*database.PayloadPattern),
		}
	})
	return payloadEngine
}

// PayloadCheckResult 检测结果
type PayloadCheckResult struct {
	IsNewPattern    bool   // 是否为新模式
	TriggerAI       bool   // 是否触发AI审查
	PatternID       uint   // 模式ID（如果已存在）
	PatternHash     string // 模式哈希
	Signature       string // payload签名
	Reason          string // 原因说明
	ShouldBlock     bool   // 是否应该拦截（根据已有规则）
	MatchedRuleID   uint   // 匹配的规则ID
	MatchedRuleName string // 匹配的规则名称
}

// CheckPayloadPattern 检查payload模式
// 返回是否需要触发AI审查
func (e *PayloadPatternEngine) CheckPayloadPattern(
	siteID uint,
	method string,
	path string,
	query string,
	body string,
	contentType string,
	sourceIP string,
	rayID string,
) PayloadCheckResult {
	result := PayloadCheckResult{}

	// 获取配置
	config := e.getConfig()
	if config == nil || !config.Enabled {
		return result
	}

	// 提取payload签名
	signature := ExtractPayloadSignature(method, path, query, body, contentType)
	patternHash := hashPayloadSignature(signature, siteID)

	result.Signature = signature
	result.PatternHash = patternHash

	// 检查是否已知模式
	pattern := e.getPattern(patternHash)
	if pattern != nil {
		result.PatternID = pattern.ID
		result.IsNewPattern = false

		// 检查该模式的状态
		switch pattern.Status {
		case "safe":
			// 已确认安全，不需要处理
			return result
		case "attack":
			// 已确认为攻击，应该由WAF规则拦截
			// 这里不直接拦截，而是依赖WAF规则库
			if pattern.BlockRuleID != nil && *pattern.BlockRuleID > 0 {
				result.MatchedRuleID = *pattern.BlockRuleID
				// 检查规则是否启用
				var rule database.AttackPattern
				if err := database.DB.First(&rule, *pattern.BlockRuleID).Error; err == nil && rule.Enabled {
					result.ShouldBlock = true
					result.MatchedRuleName = rule.Name
				}
			}
			return result
		case "pending":
			// 正在等待AI审查，不重复触发
			return result
		case "reviewing":
			// 正在AI审查中，不重复触发
			return result
		}
	}

	// 新模式，需要记录并触发AI审查
	result.IsNewPattern = true
	result.TriggerAI = true
	result.Reason = "新的payload模式首次出现"

	// 异步创建模式记录
	go e.createPattern(siteID, method, path, signature, patternHash, sourceIP, rayID)

	return result
}

// getConfig 获取配置
func (e *PayloadPatternEngine) getConfig() *database.MLBaselineConfig {
	e.mu.RLock()
	if e.config != nil && time.Since(e.lastConfigLoad) < 5*time.Minute {
		config := e.config
		e.mu.RUnlock()
		return config
	}
	e.mu.RUnlock()

	e.mu.Lock()
	defer e.mu.Unlock()

	var config database.MLBaselineConfig
	if err := database.DB.First(&config).Error; err != nil {
		config = database.MLBaselineConfig{
			Enabled: false,
		}
	}
	e.config = &config
	e.lastConfigLoad = time.Now()
	return e.config
}

// getPattern 获取模式（带缓存）
func (e *PayloadPatternEngine) getPattern(patternHash string) *database.PayloadPattern {
	e.mu.RLock()
	if pattern, ok := e.patternCache[patternHash]; ok {
		e.mu.RUnlock()
		return pattern
	}
	e.mu.RUnlock()

	// 从数据库加载
	var pattern database.PayloadPattern
	if err := database.DB.Where("pattern_hash = ?", patternHash).First(&pattern).Error; err != nil {
		return nil
	}

	e.mu.Lock()
	e.patternCache[patternHash] = &pattern
	e.mu.Unlock()

	return &pattern
}

// createPattern 创建新模式记录
func (e *PayloadPatternEngine) createPattern(siteID uint, method, path, signature, patternHash, sourceIP, rayID string) {
	// 检查是否已存在
	var count int64
	database.DB.Model(&database.PayloadPattern{}).Where("pattern_hash = ?", patternHash).Count(&count)
	if count > 0 {
		return
	}

	pattern := database.PayloadPattern{
		SiteID:       siteID,
		Method:       method,
		PathPattern:  normalizePathPattern(path),
		Signature:    signature,
		PatternHash:  patternHash,
		Status:       "pending", // 等待AI审查
		FirstSeenAt:  time.Now(),
		LastSeenAt:   time.Now(),
		HitCount:     1,
		FirstSeenIP:  sourceIP,
		FirstSeenRay: rayID,
	}

	if err := database.DB.Create(&pattern).Error; err != nil {
		log.Printf("创建Payload模式失败: %v", err)
		return
	}

	// 更新缓存
	e.mu.Lock()
	e.patternCache[patternHash] = &pattern
	e.mu.Unlock()

	log.Printf("发现新Payload模式: %s %s [%s]", method, path, patternHash[:16])
}

// UpdatePatternFromAIReview 根据AI审查结果更新模式
func (e *PayloadPatternEngine) UpdatePatternFromAIReview(patternHash string, isAttack bool, attackType string, ruleID *uint, reason string) error {
	var pattern database.PayloadPattern
	if err := database.DB.Where("pattern_hash = ?", patternHash).First(&pattern).Error; err != nil {
		return err
	}

	now := time.Now()
	if isAttack {
		pattern.Status = "attack"
		pattern.AttackType = attackType
		pattern.BlockRuleID = ruleID
	} else {
		pattern.Status = "safe"
	}
	pattern.AIReviewedAt = &now
	pattern.AIReason = reason

	if err := database.DB.Save(&pattern).Error; err != nil {
		return err
	}

	// 更新缓存
	e.mu.Lock()
	e.patternCache[patternHash] = &pattern
	e.mu.Unlock()

	return nil
}

// RecordPatternHit 记录模式命中
func (e *PayloadPatternEngine) RecordPatternHit(patternHash string) {
	e.mu.Lock()
	if pattern, ok := e.patternCache[patternHash]; ok {
		pattern.HitCount++
		pattern.LastSeenAt = time.Now()
	}
	e.mu.Unlock()

	// 异步更新数据库
	go func() {
		database.DB.Model(&database.PayloadPattern{}).
			Where("pattern_hash = ?", patternHash).
			Updates(map[string]interface{}{
				"hit_count":    database.DB.Raw("hit_count + 1"),
				"last_seen_at": time.Now(),
			})
	}()
}

// ClearCache 清除缓存
func (e *PayloadPatternEngine) ClearCache() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.patternCache = make(map[string]*database.PayloadPattern)
	e.config = nil
}

// hashPayloadSignature 计算签名哈希
func hashPayloadSignature(signature string, siteID uint) string {
	data := fmt.Sprintf("%d:%s", siteID, signature)
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])
}

// ==================== 辅助函数 ====================

// LearnFromTrafficLogWithPayload 从流量日志学习Payload模式
// 现在改为记录payload模式，而不是学习统计基线
func LearnFromTrafficLogWithPayload(trafficLog *database.TrafficLog) {
	// 获取配置
	engine := GetMLEngine()
	config := engine.getConfig()
	if config == nil || !config.Enabled {
		return
	}

	// 只从正常响应中学习
	if trafficLog.ResponseCode >= 400 {
		return
	}

	// 使用Payload引擎记录模式
	payloadEngine := GetPayloadEngine()
	result := payloadEngine.CheckPayloadPattern(
		trafficLog.SiteID,
		trafficLog.RequestMethod,
		trafficLog.RequestPath,
		trafficLog.RequestQuery,
		trafficLog.RequestBody,
		"", // contentType从headers解析
		trafficLog.SourceIP,
		trafficLog.RayID,
	)

	// 如果是新模式且需要AI审查，创建AI审查任务
	if result.TriggerAI {
		go createAIReviewTask(trafficLog, result.PatternHash)
	}
}

// createAIReviewTask 创建AI审查任务
func createAIReviewTask(trafficLog *database.TrafficLog, patternHash string) {
	// 检查是否已存在相同的待审查任务
	var count int64
	database.DB.Model(&database.AIAutoReviewItem{}).
		Where("group_key = ? AND human_status = ?", patternHash, "pending").
		Count(&count)
	if count > 0 {
		return
	}

	// 构建审查任务
	item := database.AIAutoReviewItem{
		SiteID:       trafficLog.SiteID,
		SiteDomain:   trafficLog.SiteDomain,
		GroupKey:     patternHash,
		ExampleLogID: trafficLog.ID,
		ExampleRayID: trafficLog.RayID,
		Method:       trafficLog.RequestMethod,
		Path:         trafficLog.RequestPath,
		Query:        trafficLog.RequestQuery,
		SourceIP:     trafficLog.SourceIP,
		ResponseCode: trafficLog.ResponseCode,
		HitCount:     1,
		Status:       "pending",
		HumanStatus:  "pending",
	}

	if err := database.DB.Create(&item).Error; err != nil {
		log.Printf("创建AI审查任务失败: %v", err)
	}
}

// GetPendingPatterns 获取待审查的模式
func GetPendingPatterns(siteID uint, limit int) ([]database.PayloadPattern, error) {
	var patterns []database.PayloadPattern
	query := database.DB.Where("status = ?", "pending")
	if siteID > 0 {
		query = query.Where("site_id = ?", siteID)
	}
	err := query.Order("created_at DESC").Limit(limit).Find(&patterns).Error
	return patterns, err
}

// GetPatternStats 获取模式统计
func GetPatternStats(siteID uint) (map[string]int64, error) {
	stats := make(map[string]int64)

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

	if err := query.Find(&results).Error; err != nil {
		return nil, err
	}

	for _, r := range results {
		stats[r.Status] = r.Count
	}

	return stats, nil
}
