package handlers

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"aegiswaf/database"
	"aegiswaf/waf"

	"gorm.io/gorm"
)

var aiAutoReviewRunning int32

type autoReviewAgg struct {
	SiteID     uint
	SiteDomain string
	GroupKey   string
	HitCount   int64
	Best       database.TrafficLog
	BestScore  float64
}

type aiAutoSuggestion struct {
	RiskScore         float64 `json:"risk_score"`
	AttackType        string  `json:"attack_type"`
	ShouldBlock       bool    `json:"should_block"`
	Reason            string  `json:"reason"`
	EnvRiskScore      float64 `json:"env_risk_score"`
	RequestRiskScore  float64 `json:"request_risk_score"`
	ResponseRiskScore float64 `json:"response_risk_score"`
	EnvReason         string  `json:"env_reason"`
	RequestReason     string  `json:"request_reason"`
	ResponseReason    string  `json:"response_reason"`
	BaselineDeviation float64 `json:"baseline_deviation"`
	BaselineNote      string  `json:"baseline_note"`
	BlockCondition    string  `json:"block_condition"`
	SuggestPattern    *struct {
		Name        string `json:"name"`
		PatternType string `json:"pattern_type"`
		Pattern     string `json:"pattern"`
		RiskLevel   string `json:"risk_level"`
		AttackType  string `json:"attack_type"`
	} `json:"suggest_pattern"`
}

func StartAIAutoReviewWorker(ctx context.Context) {
	t := time.NewTimer(45 * time.Second)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return
	case <-t.C:
	}

	for {
		intervalSec := getSettingInt("ai_auto_review_interval_seconds", 300)
		if intervalSec < 30 {
			intervalSec = 30
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(intervalSec) * time.Second):
		}

		runAIAutoReviewOnce()
	}
}

func runAIAutoReviewOnce() {
	if !atomic.CompareAndSwapInt32(&aiAutoReviewRunning, 0, 1) {
		return
	}
	defer atomic.StoreInt32(&aiAutoReviewRunning, 0)

	if !getSettingBool("ai_auto_review_enabled", false) {
		return
	}

	var aiConfig database.AIConfig
	if err := database.DB.First(&aiConfig).Error; err != nil {
		return
	}
	if strings.TrimSpace(aiConfig.APIEndpoint) == "" || strings.TrimSpace(aiConfig.APIKey) == "" {
		return
	}

	windowMin := getSettingInt("ai_auto_review_window_minutes", 60)
	if windowMin < 5 {
		windowMin = 5
	}
	maxCalls := getSettingInt("ai_auto_review_max_ai_calls", 10)
	if maxCalls < 1 {
		maxCalls = 1
	}
	if maxCalls > 50 {
		maxCalls = 50
	}
	minHits := getSettingInt("ai_auto_review_min_hits", 3)
	if minHits < 1 {
		minHits = 1
	}
	cooldownHours := getSettingInt("ai_auto_review_cooldown_hours", 24)
	if cooldownHours < 1 {
		cooldownHours = 1
	}
	
	// 从 MLWAFConfig 读取 AI 审判阈值（ML 检测日志风险分超过此值提交 AI 研判）
	var mlWAFConfig database.MLWAFConfig
	if err := database.DB.First(&mlWAFConfig).Error; err != nil {
		mlWAFConfig.AIReviewThreshold = 60.0 // 默认值
	}
	mlRiskThreshold := mlWAFConfig.AIReviewThreshold

	now := time.Now()
	windowStart := now.Add(-time.Duration(windowMin) * time.Minute)

	cursor := ensureAIAutoReviewCursor()
	
	// ========== 1. 扫描 TrafficLog ==========
	var logs []database.TrafficLog
	if err := database.DB.
		Where("created_at >= ? AND id > ?", windowStart, cursor.LastTrafficLogID).
		Order("id ASC").
		Limit(5000).
		Find(&logs).Error; err != nil {
		cursor.LastRunAt = now
		cursor.LastError = err.Error()
		_ = database.DB.Save(&cursor).Error
		return
	}

	maxID := cursor.LastTrafficLogID
	groups := map[string]*autoReviewAgg{}
	
	for _, row := range logs {
		if row.ID > maxID {
			maxID = row.ID
		}

		gk := buildAutoReviewGroupKey(&row)
		if gk == "" {
			continue
		}
		score := calcSuspicionScore(&row)
		g, ok := groups[gk]
		if !ok {
			groups[gk] = &autoReviewAgg{
				SiteID:     row.SiteID,
				SiteDomain: row.SiteDomain,
				GroupKey:   gk,
				HitCount:   1,
				Best:       row,
				BestScore:  score,
			}
			continue
		}
		g.HitCount++
		if score > g.BestScore {
			g.BestScore = score
			g.Best = row
		}
	}

	cursor.LastTrafficLogID = maxID
	
	// ========== 2. 扫描 MLDetectionLog（高风险记录）==========
	var mlLogs []database.MLDetectionLog
	if err := database.DB.
		Where("created_at >= ? AND id > ? AND risk_score >= ? AND ai_review_status != ?", 
			windowStart, cursor.LastMLDetectionLogID, mlRiskThreshold, "reviewed").
		Order("id ASC").
		Limit(1000).
		Find(&mlLogs).Error; err != nil {
		log.Printf("[AI研判] 扫描ML检测日志失败: %v", err)
	}
	
	maxMLID := cursor.LastMLDetectionLogID
	for _, mlLog := range mlLogs {
		if mlLog.ID > maxMLID {
			maxMLID = mlLog.ID
		}
		
		// 将 MLDetectionLog 转换为 TrafficLog 格式
		trafficLog := convertMLLogToTrafficLog(&mlLog)
		gk := buildAutoReviewGroupKey(&trafficLog)
		if gk == "" {
			continue
		}
		
		// ML 检测的风险分直接使用
		score := mlLog.RiskScore / 100.0 // 转换为 0-1 范围
		if score > 1.0 {
			score = 1.0
		}
		
		g, ok := groups[gk]
		if !ok {
			groups[gk] = &autoReviewAgg{
				SiteID:     mlLog.SiteID,
				SiteDomain: mlLog.SiteDomain,
				GroupKey:   gk,
				HitCount:   1,
				Best:       trafficLog,
				BestScore:  score,
			}
			continue
		}
		g.HitCount++
		if score > g.BestScore {
			g.BestScore = score
			g.Best = trafficLog
		}
	}
	
	cursor.LastMLDetectionLogID = maxMLID
	cursor.LastRunAt = now
	cursor.LastError = ""
	_ = database.DB.Save(&cursor).Error

	if len(groups) == 0 {
		return
	}

	skip := loadAutoReviewSkipSet(now, groups)

	candidates := make([]*autoReviewAgg, 0, len(groups))
	for _, g := range groups {
		if int(g.HitCount) < minHits {
			continue
		}
		if skip[makeSkipKey(g.SiteID, g.GroupKey)] {
			continue
		}
		candidates = append(candidates, g)
	}
	if len(candidates) == 0 {
		return
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].BestScore != candidates[j].BestScore {
			return candidates[i].BestScore > candidates[j].BestScore
		}
		if candidates[i].HitCount != candidates[j].HitCount {
			return candidates[i].HitCount > candidates[j].HitCount
		}
		return candidates[i].GroupKey < candidates[j].GroupKey
	})

	if len(candidates) > maxCalls {
		candidates = candidates[:maxCalls]
	}

	for _, g := range candidates {
		processAutoReviewCandidate(g, &aiConfig, now, time.Duration(cooldownHours)*time.Hour)
	}
}

func ensureAIAutoReviewCursor() database.AIAutoReviewCursor {
	var cursor database.AIAutoReviewCursor
	err := database.DB.First(&cursor, 1).Error
	if err == nil {
		return cursor
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return database.AIAutoReviewCursor{ID: 1}
	}
	cursor = database.AIAutoReviewCursor{ID: 1}
	_ = database.DB.Create(&cursor).Error
	return cursor
}

func loadAutoReviewSkipSet(now time.Time, groupsMap map[string]*autoReviewAgg) map[string]bool {
	skip := map[string]bool{}

	bySite := map[uint][]string{}
	for _, g := range groupsMap {
		bySite[g.SiteID] = append(bySite[g.SiteID], g.GroupKey)
	}

	for siteID, keys := range bySite {
		keys = uniqStrings(keys)
		if len(keys) == 0 {
			continue
		}

		var mems []database.AIAutoReviewMemory
		_ = database.DB.
			Where("site_id = ? AND group_key IN ? AND (expires_at IS NULL OR expires_at > ?)", siteID, keys, now).
			Find(&mems).Error
		for _, m := range mems {
			skip[makeSkipKey(siteID, m.GroupKey)] = true
		}

		type row struct {
			GroupKey      string
			CooldownUntil *time.Time
			HumanStatus   string
			Decision      string
			Status        string
		}
		var existing []row
		_ = database.DB.Model(&database.AIAutoReviewItem{}).
			Select("group_key, cooldown_until, human_status, decision, status").
			Where("site_id = ? AND group_key IN ? AND human_status = ?", siteID, keys, "pending").
			Find(&existing).Error
		for _, e := range existing {
			if e.CooldownUntil != nil && e.CooldownUntil.After(now) {
				skip[makeSkipKey(siteID, e.GroupKey)] = true
			}
		}
	}

	return skip
}

func processAutoReviewCandidate(g *autoReviewAgg, aiConfig *database.AIConfig, now time.Time, cooldown time.Duration) {
	cooldownUntil := now.Add(cooldown)

	item := database.AIAutoReviewItem{
		SiteID:        g.SiteID,
		SiteDomain:    g.SiteDomain,
		GroupKey:      g.GroupKey,
		ExampleLogID:  g.Best.ID,
		ExampleRayID:  g.Best.RayID,
		Method:        g.Best.RequestMethod,
		Path:          g.Best.RequestPath,
		Query:         g.Best.RequestQuery,
		SourceIP:      g.Best.SourceIP,
		UserAgent:     "",
		ResponseCode:  g.Best.ResponseCode,
		HitCount:      g.HitCount,
		Status:        "running",
		Decision:      "none",
		HumanStatus:   "pending",
		CooldownUntil: &cooldownUntil,
	}

	if err := database.DB.Create(&item).Error; err != nil {
		log.Printf("AI自动研判：创建队列项失败: %v", err)
		return
	}

	content := buildAutoReviewAIContent(&g.Best)
	sug, raw, err := callAutoReviewAI(content, aiConfig)
	if err != nil {
		item.Status = "failed"
		item.AIError = err.Error()
		_ = database.DB.Save(&item).Error
		return
	}

	item.Status = "success"
	item.RiskScore = sug.RiskScore
	item.AttackType = attackTypeCodeFromAny(sug.AttackType)
	item.ShouldBlock = sug.ShouldBlock
	item.Reason = strings.TrimSpace(sug.Reason)
	if item.AttackType == "" {
		item.AttackType = "unknown"
	}
	if item.Reason == "" {
		item.Reason = "AI研判完成"
	}

	item.EnvRiskScore = sug.EnvRiskScore
	item.RequestRiskScore = sug.RequestRiskScore
	item.ResponseRiskScore = sug.ResponseRiskScore
	item.EnvReason = strings.TrimSpace(sug.EnvReason)
	item.RequestReason = strings.TrimSpace(sug.RequestReason)
	item.ResponseReason = strings.TrimSpace(sug.ResponseReason)

	item.BaselineDeviation = sug.BaselineDeviation
	item.BaselineNote = strings.TrimSpace(sug.BaselineNote)

	item.BlockCondition = strings.TrimSpace(sug.BlockCondition)

	if sug.SuggestPattern != nil {
		item.SuggestPatternName = clampStr(strings.TrimSpace(sug.SuggestPattern.Name), 200)
		item.SuggestPatternType = strings.TrimSpace(sug.SuggestPattern.PatternType)
		item.SuggestPattern = strings.TrimSpace(sug.SuggestPattern.Pattern)
		item.SuggestPatternRiskLevel = strings.TrimSpace(sug.SuggestPattern.RiskLevel)
		item.SuggestPatternAttackType = attackTypeCodeFromAny(sug.SuggestPattern.AttackType)
		if item.SuggestPatternAttackType == "" {
			item.SuggestPatternAttackType = item.AttackType
		}
	}

	_ = raw

	riskLevel := normalizeRiskLevel(item.SuggestPatternRiskLevel, item.RiskScore)

	isHighRiskAndBlock := (riskLevel == "high" || riskLevel == "critical") && item.ShouldBlock

	// AI 建议拦截且有建议规则时，自动添加到攻击特征库
	canAutoBlock := item.ShouldBlock && strings.TrimSpace(item.SuggestPattern) != ""

	var blockPatternID *uint

	if canAutoBlock {
		// 只要 AI 建议拦截且有规则，就自动添加
		desc := "AI研判自动添加"
		if isHighRiskAndBlock {
			desc = "AI研判高危自动添加"
		}
		if pid, err := ensurePatternFromSuggestion(&item, desc, true); err == nil {
			item.BlockPatternID = &pid
			blockPatternID = &pid
			item.Decision = "auto_block"
			item.HumanStatus = "approved_block"
			item.CooldownUntil = nil
			_ = upsertAutoReviewMemory(item.SiteID, "blacklist", item.GroupKey, nil, "auto_block")
		} else {
			log.Printf("[AI研判] 添加攻击特征失败: %v", err)
			item.Decision = "need_review"
			item.HumanStatus = "pending"
		}
	} else {
		item.Decision = "need_review"
		item.HumanStatus = "pending"
	}

	_ = database.DB.Save(&item).Error

	updatePayloadPatternFromReview(item.GroupKey, item.ShouldBlock, item.AttackType, blockPatternID, item.Reason)
	
	// 根据 AI 判级自动收纳到训练集
	go addAIReviewToTrainingSet(&item)
}

func callAutoReviewAI(userContent string, cfg *database.AIConfig) (*aiAutoSuggestion, string, error) {
	sys := "你是WAF安全研判引擎。\n" +
		"请严格仅输出JSON（不要输出多余文字）。\n" +
		"\n" +
		"必须字段：\n" +
		"- risk_score(0-1): 综合风险评分\n" +
		"- attack_type: 攻击类型（必须输出英文 code，小写+下划线；只能从以下中选择：unknown, info_disclosure, file_upload, rce, xss, sql_injection, resource_probing, path_traversal, ssrf, sensitive_file, generic）\n" +
		"- should_block(true/false): 是否建议拦截\n" +
		"- reason: 综合判断理由\n" +
		"\n" +
		"多维度风控评分(0-1, 必须全部输出)：\n" +
		"- env_risk_score: 环境风控值（必须是0-1之间的数字，研判User-Agent/指纹/地理位置/请求频率等环境因素）\n" +
		"- request_risk_score: 请求风控值（必须是0-1之间的数字，研判请求头/路径/参数/Body，是否有Shell注入/越权操控/高危脚本）\n" +
		"- response_risk_score: 响应风控值（必须是0-1之间的数字，研判响应码/响应头/响应Body，是否数据泄露/高危返回）\n" +
		"- env_reason: 环境评价简述（必须输出）\n" +
		"- request_reason: 请求评价简述（必须输出）\n" +
		"- response_reason: 响应评价简述（必须输出）\n" +
		"\n" +
		"历史基线对比：\n" +
		"- baseline_deviation(0-1): 与历史正常请求的偏离度（必须是0-1之间的数字，若无历史数据则设为0）\n" +
		"- baseline_note: 基线对比说明（必须输出，无基线时说明'无历史数据'）\n" +
		"\n" +
		"精细化拦截条件：\n" +
		"- block_condition: 描述应拦截的特定请求特征（例如：缺少Authorization头、UA异常、参数格式不符等），而非直接拦截整个路径\n" +
		"\n" +
		"拦截规则（当 should_block=true 时必须提供）：\n" +
		"- suggest_pattern: 对象，包含以下字段：\n" +
		"  - name: 规则名称（简短描述，如\"SQL注入-UNION攻击\"）\n" +
		"  - pattern_type: 匹配类型，只能是 \"regex\"（正则表达式）或 \"string\"（字符串匹配）\n" +
		"  - pattern: 匹配模式（正则表达式或字符串）\n" +
		"    - 正则表达式示例：\"(?i)(union\\\\s+select|sleep\\\\s*\\\\(|benchmark\\\\s*\\\\()\" 用于SQL注入\n" +
		"    - 正则表达式示例：\"(?i)(<script|javascript:|on\\\\w+\\\\s*=)\" 用于XSS\n" +
		"    - 正则表达式示例：\"(?i)(\\\\.\\\\./|%2e%2e/)\" 用于路径遍历\n" +
		"    - 字符串示例：\"/etc/passwd\" 用于敏感文件访问\n" +
		"  - risk_level: 风险等级（low/medium/high/critical）\n" +
		"  - attack_type: 攻击类型（使用上述英文code）\n" +
		"\n" +
		"重要：当 should_block=true 时，必须提供 suggest_pattern，且 pattern 必须是可执行的正则表达式或字符串，能够精准匹配攻击特征。\n" +
		"如果 should_block=false，则不需要提供 suggest_pattern。"

	raw, err := callAIForChat(sys, userContent, cfg)
	if err != nil {
		return nil, "", err
	}
	text := strings.TrimSpace(raw)

	var sug aiAutoSuggestion
	if err := json.Unmarshal([]byte(text), &sug); err != nil {
		if jsonObj := extractFirstJSONObject(text); jsonObj != "" {
			if err2 := json.Unmarshal([]byte(jsonObj), &sug); err2 != nil {
				return nil, text, err2
			}
		} else {
			return nil, text, err
		}
	}

	if sug.EnvRiskScore == 0 && sug.RequestRiskScore == 0 && sug.ResponseRiskScore == 0 && sug.RiskScore > 0 {
		sug.RequestRiskScore = sug.RiskScore * 0.4
		sug.EnvRiskScore = sug.RiskScore * 0.3
		sug.ResponseRiskScore = sug.RiskScore * 0.3
		log.Printf("AI未返回多维度评分，使用默认分配: env=%.2f, req=%.2f, resp=%.2f", sug.EnvRiskScore, sug.RequestRiskScore, sug.ResponseRiskScore)
	}

	log.Printf("AI多维度评分: risk=%.2f, env=%.2f, req=%.2f, resp=%.2f, baseline=%.2f",
		sug.RiskScore, sug.EnvRiskScore, sug.RequestRiskScore, sug.ResponseRiskScore, sug.BaselineDeviation)

	return &sug, text, nil
}

func ensurePatternFromSuggestion(item *database.AIAutoReviewItem, desc string, enable bool) (uint, error) {
	pt := strings.TrimSpace(item.SuggestPatternType)
	if pt == "" {
		pt = "regex"
	}
	if pt != "regex" && pt != "string" {
		pt = "regex"
	}
	pattern := strings.TrimSpace(item.SuggestPattern)
	if pattern == "" {
		return 0, errors.New("empty suggest_pattern")
	}

	risk := normalizeRiskLevel(item.SuggestPatternRiskLevel, item.RiskScore)
	atk := strings.TrimSpace(item.SuggestPatternAttackType)
	if atk == "" {
		atk = strings.TrimSpace(item.AttackType)
	}
	name := strings.TrimSpace(item.SuggestPatternName)
	if name == "" {
		name = "AI规则：" + attackTypeCNFromCode(atk)
	}
	name = clampStr(name, 200)

	var existing database.AttackPattern
	if err := database.DB.Where("rule_set_id = ? AND pattern = ? AND pattern_type = ?", 2, pattern, pt).First(&existing).Error; err == nil {
		if enable && !existing.Enabled {
			_ = database.DB.Model(&database.AttackPattern{}).Where("id = ?", existing.ID).Update("enabled", true).Error
		}
		// 更新来源为 AI 研判
		if existing.Source != "ai" {
			_ = database.DB.Model(&database.AttackPattern{}).Where("id = ?", existing.ID).Update("source", "ai").Error
		}
		if enable {
			_ = database.DB.Model(&database.RuleSet{}).Where("id = ?", 2).Update("enabled", true).Error
		}
		return existing.ID, nil
	}

	newPattern := database.AttackPattern{
		RuleSetID:   2,
		Name:        name,
		Pattern:     pattern,
		PatternType: pt,
		AttackType:  atk,
		RiskLevel:   risk,
		Enabled:     enable,
		Description: desc,
		AutoAdded:   true,
		MatchCount:  0,
		Source:      "ai", // 来源设置为 AI 研判
	}

	if err := database.DB.Create(&newPattern).Error; err != nil {
		return 0, err
	}

	if enable {
		_ = database.DB.Model(&database.RuleSet{}).Where("id = ?", 2).Update("enabled", true).Error
	}
	return newPattern.ID, nil
}

func setBlockPatternEnabled(id uint, enabled bool) error {
	return database.DB.Model(&database.AttackPattern{}).
		Where("id = ?", id).
		Update("enabled", enabled).Error
}

func upsertAutoReviewMemory(siteID uint, kind string, groupKey string, expiresAt *time.Time, note string) error {
	kind = strings.TrimSpace(kind)
	if kind != "whitelist" && kind != "blacklist" {
		return errors.New("invalid kind")
	}
	groupKey = strings.TrimSpace(groupKey)
	if groupKey == "" {
		return errors.New("empty group_key")
	}

	var mem database.AIAutoReviewMemory
	err := database.DB.Where("site_id = ? AND kind = ? AND group_key = ?", siteID, kind, groupKey).First(&mem).Error
	if err == nil {
		mem.ExpiresAt = expiresAt
		if strings.TrimSpace(note) != "" {
			mem.Note = note
		}
		return database.DB.Save(&mem).Error
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}

	mem = database.AIAutoReviewMemory{
		SiteID:    siteID,
		Kind:      kind,
		GroupKey:  groupKey,
		Note:      note,
		ExpiresAt: expiresAt,
	}
	return database.DB.Create(&mem).Error
}

var rePathNumSeg = regexp.MustCompile(`/\d+`)

func buildAutoReviewGroupKey(row *database.TrafficLog) string {
	if row == nil {
		return ""
	}

	fp := strings.TrimSpace(row.Fingerprint)
	if fp != "" {
		return "fp:" + shortHash(fp)
	}

	method := strings.ToUpper(strings.TrimSpace(row.RequestMethod))
	path := strings.TrimSpace(row.RequestPath)
	if path == "" {
		path = "/"
	}
	path = rePathNumSeg.ReplaceAllString(path, "/{n}")
	qKeys := normalizeQueryKeys(row.RequestQuery)
	base := method + " " + path
	if qKeys != "" {
		base += "?" + qKeys
	}
	return "feat:" + shortHash(base)
}

func normalizeQueryKeys(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	vals, err := url.ParseQuery(raw)
	if err != nil {
		return ""
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		k = strings.TrimSpace(k)
		if k != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return strings.Join(keys, "&")
}

func shortHash(s string) string {
	h := sha1.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

func updatePayloadPatternFromReview(groupKey string, isAttack bool, attackType string, blockRuleID *uint, reason string) {
	if groupKey == "" {
		return
	}

	var pattern database.PayloadPattern
	if err := database.DB.Where("pattern_hash = ?", groupKey).First(&pattern).Error; err != nil {
		return
	}

	now := time.Now()
	if isAttack {
		pattern.Status = "attack"
		pattern.AttackType = attackType
		pattern.BlockRuleID = blockRuleID
	} else {
		pattern.Status = "safe"
	}
	pattern.AIReviewedAt = &now
	pattern.AIReason = reason

	if err := database.DB.Save(&pattern).Error; err != nil {
		log.Printf("更新PayloadPattern状态失败: %v", err)
	}
}

// addAIReviewToTrainingSet 根据 AI 判级自动收纳到训练集
// 收纳策略：
// - 高风险(risk_score >= 0.7)且建议拦截：标记为攻击样本，高质量
// - 中风险(0.4 <= risk_score < 0.7)且建议拦截：标记为攻击样本，普通质量
// - 低风险(risk_score < 0.4)且不建议拦截：标记为正常样本，普通质量
// - 中间地带(0.3 <= risk_score < 0.7)且不建议拦截：不收纳，等待人工确认
func addAIReviewToTrainingSet(item *database.AIAutoReviewItem) {
	if item == nil {
		return
	}
	
	// 检查是否已存在
	var count int64
	database.DB.Model(&database.MLTrainingSample{}).
		Where("source_type = ? AND source_id = ?", "ai_review", item.ID).
		Count(&count)
	if count > 0 {
		return
	}
	
	// 根据风险分和是否建议拦截决定是否收纳
	riskScore := item.RiskScore
	shouldBlock := item.ShouldBlock
	
	var label string
	var isHighQuality bool
	var shouldAdd bool
	
	if shouldBlock {
		// AI 建议拦截
		if riskScore >= 0.7 {
			// 高风险攻击，高质量样本
			label = "attack"
			isHighQuality = true
			shouldAdd = true
			log.Printf("[AI训练集] 高风险攻击样本 (risk=%.2f): %s %s", riskScore, item.Method, item.Path)
		} else if riskScore >= 0.4 {
			// 中风险攻击，普通质量样本
			label = "attack"
			isHighQuality = false
			shouldAdd = true
			log.Printf("[AI训练集] 中风险攻击样本 (risk=%.2f): %s %s", riskScore, item.Method, item.Path)
		} else {
			// 低风险但建议拦截，可能是误判，不自动收纳
			log.Printf("[AI训练集] 低风险但建议拦截，跳过自动收纳 (risk=%.2f): %s %s", riskScore, item.Method, item.Path)
			shouldAdd = false
		}
	} else {
		// AI 不建议拦截
		if riskScore < 0.3 {
			// 低风险，标记为正常样本
			label = "normal"
			isHighQuality = false
			shouldAdd = true
			log.Printf("[AI训练集] 低风险正常样本 (risk=%.2f): %s %s", riskScore, item.Method, item.Path)
		} else {
			// 中间地带，不自动收纳，等待人工确认
			log.Printf("[AI训练集] 中间风险，跳过自动收纳 (risk=%.2f): %s %s", riskScore, item.Method, item.Path)
			shouldAdd = false
		}
	}
	
	if !shouldAdd {
		return
	}
	
	// 获取请求详情
	var trafficLog database.TrafficLog
	if item.ExampleLogID > 0 {
		database.DB.First(&trafficLog, item.ExampleLogID)
	}
	
	sample := database.MLTrainingSample{
		SourceType:     "ai_review",
		SourceID:       item.ID,
		SiteID:         item.SiteID,
		SiteDomain:     item.SiteDomain,
		RayID:          item.ExampleRayID,
		SourceIP:       item.SourceIP,
		SourceCountry:  waf.GetCountry(item.SourceIP),
		Method:         item.Method,
		Path:           item.Path,
		QueryString:    item.Query,
		RequestHeaders: trafficLog.RequestHeaders,
		RequestBody:    trafficLog.RequestBody,
		UserAgent:      item.UserAgent,
		Label:          label,
		IsHighQuality:  isHighQuality,
		LabelSource:    "ai",
		AttackType:     item.AttackType,
	}
	
	if err := database.DB.Create(&sample).Error; err != nil {
		log.Printf("[AI训练集] 创建训练样本失败: %v", err)
	} else {
		log.Printf("[AI训练集] 成功添加训练样本: label=%s, high_quality=%v, attack_type=%s", label, isHighQuality, item.AttackType)
	}
}

func calcSuspicionScore(row *database.TrafficLog) float64 {
	if row == nil {
		return 0
	}
	s := 0.0

	path := strings.ToLower(row.RequestPath)
	query := strings.ToLower(row.RequestQuery)
	body := strings.ToLower(row.RequestBody)

	if row.ResponseCode == 401 || row.ResponseCode == 403 {
		s += 0.2
	}
	if strings.Contains(path, "..") || strings.Contains(path, "%2e%2e") {
		s += 0.6
	}
	if strings.Contains(query, "union") || strings.Contains(query, "select") || strings.Contains(query, "sleep(") {
		s += 0.4
	}
	if strings.Contains(query, "<script") || strings.Contains(body, "<script") {
		s += 0.4
	}
	if strings.Contains(query, "../") || strings.Contains(body, "../") {
		s += 0.4
	}
	if strings.Contains(query, " or 1=1") || strings.Contains(query, "'or'") {
		s += 0.3
	}
	if row.RequestMethod != "GET" && row.RequestMethod != "POST" {
		s += 0.1
	}

	return s
}

func buildAutoReviewAIContent(row *database.TrafficLog) string {
	if row == nil {
		return ""
	}

	reqHeaders := strings.TrimSpace(row.RequestHeaders)
	if len(reqHeaders) > 4096 {
		reqHeaders = reqHeaders[:4096]
	}
	reqBody := strings.TrimSpace(row.RequestBody)
	if len(reqBody) > 4096 {
		reqBody = reqBody[:4096]
	}
	respHeaders := strings.TrimSpace(row.ResponseHeaders)
	if len(respHeaders) > 4096 {
		respHeaders = respHeaders[:4096]
	}
	respBody := strings.TrimSpace(row.ResponseBody)
	if len(respBody) > 4096 {
		respBody = respBody[:4096]
	}

	var site database.Site
	siteContext := ""
	if err := database.DB.Where("domain = ?", row.SiteDomain).First(&site).Error; err == nil {
		siteContext = strings.TrimSpace(site.AIContext)
	}

	content := "请对以下 Web 流量进行多维度安全审查（环境/请求/响应），判断是否存在攻击/异常行为，并给出精细化拦截条件。\n" +
		"---\n" +
		"[基本信息]\n" +
		"RayID: " + row.RayID + "\n" +
		"IP: " + row.SourceIP + "\n" +
		"Host: " + row.SiteDomain + "\n" +
		"\n"

	if siteContext != "" {
		content += "[站点信息]\n" +
			"站点描述: " + siteContext + "\n" +
			"\n"
	}

	content += "[请求信息]\n" +
		"Method: " + row.RequestMethod + "\n" +
		"Path: " + row.RequestPath + "\n" +
		"Query: " + row.RequestQuery + "\n" +
		"RequestHeaders(JSON): " + reqHeaders + "\n" +
		"Fingerprint(Code): " + row.Fingerprint + "\n" +
		"RequestBody: " + reqBody + "\n" +
		"\n" +
		"[响应信息]\n" +
		"ResponseCode: " + strconv.Itoa(row.ResponseCode) + "\n" +
		"ResponseHeaders(JSON): " + respHeaders + "\n" +
		"ResponseBody: " + respBody + "\n"

	baseline := fetchBaseline(row.SiteDomain, row.RequestMethod, row.RequestPath)
	if len(baseline) > 0 {
		content += "\n[历史正常请求基线(最近7天内200成功请求)]\n"
		for i, b := range baseline {
			content += fmt.Sprintf("基线样本%d:\n", i+1)
			content += "  Headers: " + clampStr(b.RequestHeaders, 512) + "\n"
			content += "  Body: " + clampStr(b.RequestBody, 256) + "\n"
			content += "  ResponseCode: " + strconv.Itoa(b.ResponseCode) + "\n"
			content += "  Fingerprint: " + b.Fingerprint + "\n"
		}
	}

	content += "---\n"
	return content
}

func fetchBaseline(siteDomain, method, path string) []database.TrafficLog {
	var logs []database.TrafficLog
	sevenDaysAgo := time.Now().Add(-7 * 24 * time.Hour)
	database.DB.Where("site_domain=? AND request_method=? AND request_path=? AND response_code=200 AND created_at>=?",
		siteDomain, method, path, sevenDaysAgo).
		Order("created_at DESC").
		Limit(3).
		Find(&logs)
	return logs
}

func normalizeRiskLevel(v string, score float64) string {
	v = strings.ToLower(strings.TrimSpace(v))
	switch v {
	case "low", "medium", "high", "critical":
		return v
	default:
	}
	if score >= 0.9 {
		return "critical"
	}
	if score >= 0.75 {
		return "high"
	}
	if score >= 0.5 {
		return "medium"
	}
	return "low"
}

func clampStr(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func uniqStrings(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func makeSkipKey(siteID uint, groupKey string) string {
	return strconv.FormatUint(uint64(siteID), 10) + ":" + groupKey
}

func getSettingBool(key string, def bool) bool {
	v, ok := database.GetSetting(key)
	if !ok {
		return def
	}
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "true" || v == "1" || v == "yes" {
		return true
	}
	if v == "false" || v == "0" || v == "no" {
		return false
	}
	return def
}

func getSettingInt(key string, def int) int {
	v, ok := database.GetSetting(key)
	if !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func getSettingFloat(key string, def float64) float64 {
	v, ok := database.GetSetting(key)
	if !ok {
		return def
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil {
		return def
	}
	return n
}

// convertMLLogToTrafficLog 将 MLDetectionLog 转换为 TrafficLog 格式（用于 AI 研判）
func convertMLLogToTrafficLog(mlLog *database.MLDetectionLog) database.TrafficLog {
	if mlLog == nil {
		return database.TrafficLog{}
	}
	return database.TrafficLog{
		ID:              mlLog.ID,
		CreatedAt:       mlLog.CreatedAt,
		RayID:           mlLog.RayID,
		SiteID:          mlLog.SiteID,
		SiteDomain:      mlLog.SiteDomain,
		SourceIP:        mlLog.SourceIP,
		SourceCountry:   mlLog.SourceCountry,
		RequestMethod:   mlLog.Method,
		RequestPath:     mlLog.Path,
		RequestQuery:    mlLog.QueryString,
		RequestHeaders:  mlLog.RequestHeaders,
		RequestBody:     mlLog.RequestBody,
		Fingerprint:     "", // MLDetectionLog 没有指纹字段
		ResponseCode:    0,  // MLDetectionLog 没有响应码
		ResponseHeaders: "",
		ResponseBody:    "",
	}
}
