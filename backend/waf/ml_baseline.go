package waf

import (
	"aegiswaf/database"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ==================== ML基线检测引擎 ====================
// 通过学习API端点的正常请求模式，检测异常请求

// MLBaselineEngine ML基线检测引擎
type MLBaselineEngine struct {
	mu              sync.RWMutex
	config          *database.MLBaselineConfig
	baselineCache   map[string]*database.EndpointBaseline // key: pathHash
	lastConfigLoad  time.Time
	lastCacheUpdate time.Time
}

var mlEngine *MLBaselineEngine
var mlEngineOnce sync.Once

// GetMLEngine 获取ML引擎单例
func GetMLEngine() *MLBaselineEngine {
	mlEngineOnce.Do(func() {
		mlEngine = &MLBaselineEngine{
			baselineCache: make(map[string]*database.EndpointBaseline),
		}
	})
	return mlEngine
}

// MLCheckResult ML检测结果
type MLCheckResult struct {
	Enabled       bool    // ML检测是否启用
	HasBaseline   bool    // 是否有可用基线
	AnomalyScore  float64 // 异常分数（0-100）
	ShouldBlock   bool    // 是否应该拦截
	TriggerAI     bool    // 是否应该触发AI审计
	NeedLog       bool    // 是否需要记录
	Details       string  // 详细说明
	ParamScore    float64 // 参数异常分数
	HeaderScore   float64 // 请求头异常分数
	BodyScore     float64 // 请求体异常分数
	TimeScore     float64 // 时间异常分数
	BaselineID    uint    // 使用的基线ID
	LearningPhase string  // 基线学习阶段
}

// CheckRequest 对请求进行ML基线检测
func (e *MLBaselineEngine) CheckRequest(r *http.Request, body string, siteID uint, responseCode int, responseSize int64) MLCheckResult {
	result := MLCheckResult{Enabled: false}

	// 加载配置
	config := e.getConfig()
	if config == nil || !config.Enabled {
		return result
	}
	result.Enabled = true

	// 检查是否在排除列表
	if e.isExcluded(r, config) {
		return result
	}

	// 获取或创建基线
	baseline := e.getBaseline(siteID, r.Method, r.URL.Path)
	if baseline == nil {
		// 没有基线，创建新的（学习阶段）
		go e.createBaseline(siteID, r.Method, r.URL.Path)
		return result
	}

	result.BaselineID = baseline.ID
	result.LearningPhase = baseline.LearningPhase
	result.HasBaseline = true

	// 如果还在学习阶段，不做检测
	if baseline.LearningPhase == "learning" && baseline.SampleCount < int64(config.MinSamples) {
		return result
	}

	// 计算各维度异常分数
	paramScore := e.calcParamAnomalyScore(r, baseline, config)
	headerScore := e.calcHeaderAnomalyScore(r, baseline, config)
	bodyScore := e.calcBodyAnomalyScore(body, baseline, config)
	timeScore := e.calcTimeAnomalyScore(baseline, config)

	result.ParamScore = paramScore
	result.HeaderScore = headerScore
	result.BodyScore = bodyScore
	result.TimeScore = timeScore

	// 计算综合异常分数（加权平均）
	totalWeight := config.WeightParam + config.WeightHeader + config.WeightBody + config.WeightTime
	if totalWeight == 0 {
		totalWeight = 1
	}

	result.AnomalyScore = (paramScore*config.WeightParam +
		headerScore*config.WeightHeader +
		bodyScore*config.WeightBody +
		timeScore*config.WeightTime) / totalWeight

	// 使用自定义阈值（如果有）
	aiThreshold := config.AITriggerThreshold
	logThreshold := config.LogThreshold
	blockThreshold := config.BlockThreshold
	if baseline.CustomThreshold != nil {
		aiThreshold = *baseline.CustomThreshold
	}

	// 根据分数判断处理方式
	var details []string
	if paramScore > 50 {
		details = append(details, fmt.Sprintf("参数异常(%.1f)", paramScore))
	}
	if headerScore > 50 {
		details = append(details, fmt.Sprintf("请求头异常(%.1f)", headerScore))
	}
	if bodyScore > 50 {
		details = append(details, fmt.Sprintf("请求体异常(%.1f)", bodyScore))
	}
	if timeScore > 50 {
		details = append(details, fmt.Sprintf("时间异常(%.1f)", timeScore))
	}
	result.Details = strings.Join(details, "; ")

	if result.AnomalyScore >= blockThreshold {
		result.ShouldBlock = true
		result.TriggerAI = true
		result.NeedLog = true
	} else if result.AnomalyScore >= aiThreshold {
		result.TriggerAI = true
		result.NeedLog = true
	} else if result.AnomalyScore >= logThreshold {
		result.NeedLog = true
	}

	return result
}

// getConfig 获取配置（带缓存）
func (e *MLBaselineEngine) getConfig() *database.MLBaselineConfig {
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
		// 使用默认配置
		config = database.MLBaselineConfig{
			Enabled:            false,
			MinSamples:         100,
			LearningWindowDays: 7,
			UpdateIntervalMins: 60,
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
	e.config = &config
	e.lastConfigLoad = time.Now()
	return e.config
}

// isExcluded 检查是否在排除列表
func (e *MLBaselineEngine) isExcluded(r *http.Request, config *database.MLBaselineConfig) bool {
	// 检查排除方法
	if config.ExcludedMethods != "" {
		var methods []string
		if err := json.Unmarshal([]byte(config.ExcludedMethods), &methods); err == nil {
			for _, m := range methods {
				if strings.EqualFold(r.Method, m) {
					return true
				}
			}
		}
	}

	// 检查排除路径
	if config.ExcludedPaths != "" {
		var paths []string
		if err := json.Unmarshal([]byte(config.ExcludedPaths), &paths); err == nil {
			for _, p := range paths {
				if strings.HasPrefix(r.URL.Path, p) {
					return true
				}
			}
		}
	}

	return false
}

// getBaseline 获取端点基线（带缓存）
func (e *MLBaselineEngine) getBaseline(siteID uint, method, path string) *database.EndpointBaseline {
	pathPattern := normalizePathPattern(path)
	pathHash := computePathHash(siteID, method, pathPattern)

	e.mu.RLock()
	if baseline, ok := e.baselineCache[pathHash]; ok {
		e.mu.RUnlock()
		return baseline
	}
	e.mu.RUnlock()

	// 从数据库加载
	var baseline database.EndpointBaseline
	if err := database.DB.Where("path_hash = ? AND enabled = ?", pathHash, true).First(&baseline).Error; err != nil {
		return nil
	}

	e.mu.Lock()
	e.baselineCache[pathHash] = &baseline
	e.mu.Unlock()

	return &baseline
}

// createBaseline 创建新基线
func (e *MLBaselineEngine) createBaseline(siteID uint, method, path string) {
	pathPattern := normalizePathPattern(path)
	pathHash := computePathHash(siteID, method, pathPattern)

	// 检查是否已存在
	var count int64
	database.DB.Model(&database.EndpointBaseline{}).Where("path_hash = ?", pathHash).Count(&count)
	if count > 0 {
		return
	}

	// 创建新基线
	baseline := database.EndpointBaseline{
		SiteID:        siteID,
		Method:        method,
		PathPattern:   pathPattern,
		PathHash:      pathHash,
		SampleCount:   0,
		LearningPhase: "learning",
		LastLearnedAt: time.Now(),
		Enabled:       true,
	}

	if err := database.DB.Create(&baseline).Error; err != nil {
		log.Printf("ML基线：创建基线失败: %v", err)
	}
}

// normalizePathPattern 将路径规范化为模式（参数化）
func normalizePathPattern(path string) string {
	// 将路径中的数字ID替换为占位符
	// 例如: /api/user/123 -> /api/user/:id
	// /api/post/456/comments -> /api/post/:id/comments
	parts := strings.Split(path, "/")
	for i, part := range parts {
		// UUID格式
		if isUUID(part) {
			parts[i] = ":uuid"
			continue
		}
		// 纯数字
		if isNumeric(part) {
			parts[i] = ":id"
			continue
		}
		// 长十六进制字符串（可能是哈希或ID）
		if isHexString(part) && len(part) >= 16 {
			parts[i] = ":hash"
			continue
		}
	}
	return strings.Join(parts, "/")
}

// computePathHash 计算路径哈希
func computePathHash(siteID uint, method, pathPattern string) string {
	data := fmt.Sprintf("%d:%s:%s", siteID, method, pathPattern)
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:16]) // 使用前16字节
}

// isUUID 检查是否是UUID格式
func isUUID(s string) bool {
	uuidRegex := regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	return uuidRegex.MatchString(s)
}

// isNumeric 检查是否是纯数字
func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// isHexString 检查是否是十六进制字符串
func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// ==================== 异常分数计算 ====================

// calcParamAnomalyScore 计算参数异常分数
func (e *MLBaselineEngine) calcParamAnomalyScore(r *http.Request, baseline *database.EndpointBaseline, config *database.MLBaselineConfig) float64 {
	if baseline.ParamStats == "" {
		return 0
	}

	var stats database.EndpointBaselineParamStats
	if err := json.Unmarshal([]byte(baseline.ParamStats), &stats); err != nil {
		return 0
	}

	params := r.URL.Query()
	var scores []float64

	// 1. 参数数量异常
	paramCount := len(params)
	if stats.ParamCountStdDev > 0 {
		zScore := math.Abs(float64(paramCount)-stats.ParamCountMean) / stats.ParamCountStdDev
		scores = append(scores, zScoreToAnomalyScore(zScore))
	}

	// 2. 未知参数键
	unknownKeyCount := 0
	for key := range params {
		if _, ok := stats.ParamKeys[key]; !ok {
			unknownKeyCount++
		}
	}
	if len(stats.ParamKeys) > 0 && unknownKeyCount > 0 {
		unknownRatio := float64(unknownKeyCount) / float64(len(params))
		scores = append(scores, unknownRatio*100)
	}

	// 3. 参数值长度异常
	for key, values := range params {
		if lengthStats, ok := stats.ParamValueLengths[key]; ok {
			for _, value := range values {
				valueLen := len(value)
				if lengthStats.StdDev > 0 {
					zScore := math.Abs(float64(valueLen)-lengthStats.Mean) / lengthStats.StdDev
					scores = append(scores, zScoreToAnomalyScore(zScore))
				}
				// 超过P95长度
				if valueLen > lengthStats.P95 && lengthStats.P95 > 0 {
					overRatio := float64(valueLen-lengthStats.P95) / float64(lengthStats.P95)
					scores = append(scores, math.Min(overRatio*50, 100))
				}
			}
		}
	}

	if len(scores) == 0 {
		return 0
	}

	// 返回最高分和平均分的加权组合
	sort.Float64s(scores)
	maxScore := scores[len(scores)-1]
	avgScore := average(scores)
	return maxScore*0.6 + avgScore*0.4
}

// calcHeaderAnomalyScore 计算请求头异常分数
func (e *MLBaselineEngine) calcHeaderAnomalyScore(r *http.Request, baseline *database.EndpointBaseline, config *database.MLBaselineConfig) float64 {
	if baseline.HeaderStats == "" {
		return 0
	}

	var stats database.EndpointBaselineHeaderStats
	if err := json.Unmarshal([]byte(baseline.HeaderStats), &stats); err != nil {
		return 0
	}

	var scores []float64

	// 1. User-Agent异常
	ua := r.Header.Get("User-Agent")
	if len(stats.UAHashes) > 0 {
		uaHash := hashString(ua)
		if _, ok := stats.UAHashes[uaHash]; !ok {
			// 未见过的UA，计算相似度
			scores = append(scores, 60) // 基础异常分
		}
	}

	// 2. Content-Type异常
	ct := r.Header.Get("Content-Type")
	if ct != "" && len(stats.ContentTypes) > 0 {
		ctBase := strings.Split(ct, ";")[0]
		if _, ok := stats.ContentTypes[ctBase]; !ok {
			scores = append(scores, 70)
		}
	}

	// 3. 异常Header
	unusualHeaderCount := 0
	for key := range r.Header {
		normalizedKey := strings.ToLower(key)
		if _, ok := stats.HeaderKeys[normalizedKey]; !ok {
			// 检查是否是常见的安全Header（不算异常）
			if !isCommonHeader(normalizedKey) {
				unusualHeaderCount++
			}
		}
	}
	if unusualHeaderCount > 0 {
		scores = append(scores, float64(unusualHeaderCount)*15)
	}

	if len(scores) == 0 {
		return 0
	}

	return math.Min(average(scores), 100)
}

// calcBodyAnomalyScore 计算请求体异常分数
func (e *MLBaselineEngine) calcBodyAnomalyScore(body string, baseline *database.EndpointBaseline, config *database.MLBaselineConfig) float64 {
	if baseline.BodyStats == "" || body == "" {
		return 0
	}

	var stats database.EndpointBaselineBodyStats
	if err := json.Unmarshal([]byte(baseline.BodyStats), &stats); err != nil {
		return 0
	}

	var scores []float64
	bodyLen := int64(len(body))

	// 1. 大小异常
	if stats.SizeStdDev > 0 {
		zScore := math.Abs(float64(bodyLen)-stats.SizeMean) / stats.SizeStdDev
		scores = append(scores, zScoreToAnomalyScore(zScore))
	}

	// 超过历史最大值
	if bodyLen > stats.SizeMax && stats.SizeMax > 0 {
		overRatio := float64(bodyLen-stats.SizeMax) / float64(stats.SizeMax)
		scores = append(scores, math.Min(overRatio*30, 80))
	}

	// 2. JSON结构异常（如果是JSON）
	if len(stats.JSONKeys) > 0 {
		var jsonBody map[string]interface{}
		if err := json.Unmarshal([]byte(body), &jsonBody); err == nil {
			// 检查未知键
			unknownKeyCount := 0
			for key := range jsonBody {
				if _, ok := stats.JSONKeys[key]; !ok {
					unknownKeyCount++
				}
			}
			if unknownKeyCount > 0 {
				unknownRatio := float64(unknownKeyCount) / float64(len(jsonBody))
				scores = append(scores, unknownRatio*80)
			}

			// 检查深度
			depth := calcJSONDepth(jsonBody)
			if depth > stats.JSONDepthMax && stats.JSONDepthMax > 0 {
				scores = append(scores, float64(depth-stats.JSONDepthMax)*20)
			}
		}
	}

	if len(scores) == 0 {
		return 0
	}

	return math.Min(average(scores), 100)
}

// calcTimeAnomalyScore 计算时间异常分数
func (e *MLBaselineEngine) calcTimeAnomalyScore(baseline *database.EndpointBaseline, config *database.MLBaselineConfig) float64 {
	if baseline.TimeStats == "" {
		return 0
	}

	var stats database.EndpointBaselineTimeStats
	if err := json.Unmarshal([]byte(baseline.TimeStats), &stats); err != nil {
		return 0
	}

	now := time.Now()
	hour := now.Hour()
	weekday := int(now.Weekday())

	var scores []float64

	// 1. 小时分布异常
	hourlyFreq := stats.HourlyDistribution[hour]
	if hourlyFreq < 0.01 { // 该时段几乎没有请求
		scores = append(scores, 50)
	} else if hourlyFreq < 0.03 {
		scores = append(scores, 30)
	}

	// 2. 星期分布异常
	weekdayFreq := stats.WeekdayDistribution[weekday]
	if weekdayFreq < 0.05 { // 该天几乎没有请求
		scores = append(scores, 40)
	}

	if len(scores) == 0 {
		return 0
	}

	return average(scores)
}

// ==================== 辅助函数 ====================

// zScoreToAnomalyScore 将Z-Score转换为异常分数（0-100）
func zScoreToAnomalyScore(zScore float64) float64 {
	// Z-Score 映射：
	// < 1: 正常 (0-20)
	// 1-2: 轻度异常 (20-40)
	// 2-3: 中度异常 (40-70)
	// > 3: 高度异常 (70-100)
	if zScore < 1 {
		return zScore * 20
	} else if zScore < 2 {
		return 20 + (zScore-1)*20
	} else if zScore < 3 {
		return 40 + (zScore-2)*30
	} else {
		return math.Min(70+(zScore-3)*10, 100)
	}
}

// average 计算平均值
func average(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sum := 0.0
	for _, v := range values {
		sum += v
	}
	return sum / float64(len(values))
}

// hashString 计算字符串哈希（用于UA等）
func hashString(s string) string {
	hash := sha256.Sum256([]byte(s))
	return hex.EncodeToString(hash[:8])
}

// isCommonHeader 检查是否是常见Header
func isCommonHeader(header string) bool {
	commonHeaders := map[string]bool{
		"accept":                    true,
		"accept-encoding":           true,
		"accept-language":           true,
		"authorization":             true,
		"cache-control":             true,
		"connection":                true,
		"content-length":            true,
		"content-type":              true,
		"cookie":                    true,
		"host":                      true,
		"origin":                    true,
		"referer":                   true,
		"user-agent":                true,
		"x-forwarded-for":           true,
		"x-forwarded-proto":         true,
		"x-real-ip":                 true,
		"x-requested-with":          true,
		"sec-ch-ua":                 true,
		"sec-ch-ua-mobile":          true,
		"sec-ch-ua-platform":        true,
		"sec-fetch-dest":            true,
		"sec-fetch-mode":            true,
		"sec-fetch-site":            true,
		"upgrade-insecure-requests": true,
		"dnt":                       true,
	}
	return commonHeaders[header]
}

// calcJSONDepth 计算JSON深度
func calcJSONDepth(v interface{}) int {
	switch val := v.(type) {
	case map[string]interface{}:
		maxDepth := 0
		for _, child := range val {
			depth := calcJSONDepth(child)
			if depth > maxDepth {
				maxDepth = depth
			}
		}
		return maxDepth + 1
	case []interface{}:
		maxDepth := 0
		for _, child := range val {
			depth := calcJSONDepth(child)
			if depth > maxDepth {
				maxDepth = depth
			}
		}
		return maxDepth + 1
	default:
		return 1
	}
}

// ==================== 基线学习 ====================

// LearnFromTrafficLog 从流量日志学习基线
func (e *MLBaselineEngine) LearnFromTrafficLog(trafficLog *database.TrafficLog) {
	config := e.getConfig()
	if config == nil || !config.Enabled {
		return
	}

	// 只学习正常响应（2xx, 3xx）
	if trafficLog.ResponseCode < 200 || trafficLog.ResponseCode >= 400 {
		return
	}

	// 同时调用Payload模式检测
	LearnFromTrafficLogWithPayload(trafficLog)

	pathPattern := normalizePathPattern(trafficLog.RequestPath)
	pathHash := computePathHash(trafficLog.SiteID, trafficLog.RequestMethod, pathPattern)

	// 获取或创建基线
	var baseline database.EndpointBaseline
	result := database.DB.Where("path_hash = ?", pathHash).First(&baseline)
	if result.Error != nil {
		// 创建新基线
		baseline = database.EndpointBaseline{
			SiteID:        trafficLog.SiteID,
			Method:        trafficLog.RequestMethod,
			PathPattern:   pathPattern,
			PathHash:      pathHash,
			SampleCount:   0,
			LearningPhase: "learning",
			LastLearnedAt: time.Now(),
			Enabled:       true,
		}
		if err := database.DB.Create(&baseline).Error; err != nil {
			return
		}
	}

	// 更新统计数据
	e.updateParamStats(&baseline, trafficLog)
	e.updateHeaderStats(&baseline, trafficLog)
	e.updateBodyStats(&baseline, trafficLog)
	e.updateTimeStats(&baseline, trafficLog)
	e.updateResponseStats(&baseline, trafficLog)

	// 更新样本计数和学习时间
	baseline.SampleCount++
	baseline.LastLearnedAt = time.Now()

	// 检查是否可以进入稳定期
	if baseline.LearningPhase == "learning" && baseline.SampleCount >= int64(config.MinSamples) {
		baseline.LearningPhase = "stable"
		now := time.Now()
		baseline.StableAt = &now
	}

	// 保存更新
	database.DB.Save(&baseline)

	// 更新缓存
	e.mu.Lock()
	e.baselineCache[pathHash] = &baseline
	e.mu.Unlock()
}

// updateParamStats 更新参数统计
func (e *MLBaselineEngine) updateParamStats(baseline *database.EndpointBaseline, log *database.TrafficLog) {
	var stats database.EndpointBaselineParamStats
	if baseline.ParamStats != "" {
		json.Unmarshal([]byte(baseline.ParamStats), &stats)
	}
	if stats.ParamKeys == nil {
		stats.ParamKeys = make(map[string]float64)
	}
	if stats.ParamValueLengths == nil {
		stats.ParamValueLengths = make(map[string]database.ValueLengthStats)
	}
	if stats.ParamValueTypes == nil {
		stats.ParamValueTypes = make(map[string]map[string]float64)
	}

	// 解析查询参数
	query, _ := url.ParseQuery(log.RequestQuery)
	paramCount := len(query)

	// 更新参数数量统计（增量计算均值和标准差）
	n := float64(baseline.SampleCount + 1)
	oldMean := stats.ParamCountMean
	stats.ParamCountMean = oldMean + (float64(paramCount)-oldMean)/n
	if baseline.SampleCount > 0 {
		stats.ParamCountStdDev = math.Sqrt(
			(float64(baseline.SampleCount-1)*stats.ParamCountStdDev*stats.ParamCountStdDev +
				(float64(paramCount)-oldMean)*(float64(paramCount)-stats.ParamCountMean)) / float64(baseline.SampleCount))
	}

	if paramCount < stats.ParamCountMin || baseline.SampleCount == 0 {
		stats.ParamCountMin = paramCount
	}
	if paramCount > stats.ParamCountMax {
		stats.ParamCountMax = paramCount
	}

	// 更新参数键频率
	for key, values := range query {
		stats.ParamKeys[key] = stats.ParamKeys[key] + 1

		// 更新参数值长度统计
		for _, value := range values {
			valueLen := len(value)
			if ls, ok := stats.ParamValueLengths[key]; ok {
				// 增量更新
				count := ls.Mean / float64(valueLen+1) * float64(baseline.SampleCount)
				ls.Mean = ls.Mean + (float64(valueLen)-ls.Mean)/(count+1)
				if valueLen < ls.Min {
					ls.Min = valueLen
				}
				if valueLen > ls.Max {
					ls.Max = valueLen
				}
				if valueLen > ls.P95 {
					ls.P95 = valueLen // 简化处理
				}
				stats.ParamValueLengths[key] = ls
			} else {
				stats.ParamValueLengths[key] = database.ValueLengthStats{
					Mean: float64(valueLen),
					Min:  valueLen,
					Max:  valueLen,
					P95:  valueLen,
				}
			}

			// 更新值类型统计
			valueType := detectValueType(value)
			if stats.ParamValueTypes[key] == nil {
				stats.ParamValueTypes[key] = make(map[string]float64)
			}
			stats.ParamValueTypes[key][valueType]++
		}
	}

	// 归一化参数键频率
	if baseline.SampleCount > 0 {
		for key := range stats.ParamKeys {
			stats.ParamKeys[key] = stats.ParamKeys[key] / n
		}
	}

	data, _ := json.Marshal(stats)
	baseline.ParamStats = string(data)
}

// updateHeaderStats 更新请求头统计
func (e *MLBaselineEngine) updateHeaderStats(baseline *database.EndpointBaseline, log *database.TrafficLog) {
	var stats database.EndpointBaselineHeaderStats
	if baseline.HeaderStats != "" {
		json.Unmarshal([]byte(baseline.HeaderStats), &stats)
	}
	if stats.UAHashes == nil {
		stats.UAHashes = make(map[string]float64)
	}
	if stats.ContentTypes == nil {
		stats.ContentTypes = make(map[string]float64)
	}
	if stats.HeaderKeys == nil {
		stats.HeaderKeys = make(map[string]float64)
	}

	// 解析请求头
	var headers map[string]string
	if log.RequestHeaders != "" {
		json.Unmarshal([]byte(log.RequestHeaders), &headers)
	}

	// 更新UA统计
	if ua, ok := headers["user-agent"]; ok {
		uaHash := hashString(ua)
		stats.UAHashes[uaHash]++
	}

	// 更新Content-Type统计
	if ct, ok := headers["content-type"]; ok {
		ctBase := strings.Split(ct, ";")[0]
		stats.ContentTypes[ctBase]++
	}

	// 更新Header键统计
	for key := range headers {
		stats.HeaderKeys[strings.ToLower(key)]++
	}

	// 归一化
	n := float64(baseline.SampleCount + 1)
	for key := range stats.UAHashes {
		stats.UAHashes[key] = stats.UAHashes[key] / n
	}
	for key := range stats.ContentTypes {
		stats.ContentTypes[key] = stats.ContentTypes[key] / n
	}
	for key := range stats.HeaderKeys {
		stats.HeaderKeys[key] = stats.HeaderKeys[key] / n
	}

	data, _ := json.Marshal(stats)
	baseline.HeaderStats = string(data)
}

// updateBodyStats 更新请求体统计
func (e *MLBaselineEngine) updateBodyStats(baseline *database.EndpointBaseline, log *database.TrafficLog) {
	var stats database.EndpointBaselineBodyStats
	if baseline.BodyStats != "" {
		json.Unmarshal([]byte(baseline.BodyStats), &stats)
	}
	if stats.JSONKeys == nil {
		stats.JSONKeys = make(map[string]float64)
	}

	bodyLen := int64(len(log.RequestBody))

	// 更新大小统计
	n := float64(baseline.SampleCount + 1)
	oldMean := stats.SizeMean
	stats.SizeMean = oldMean + (float64(bodyLen)-oldMean)/n
	if baseline.SampleCount > 0 {
		stats.SizeStdDev = math.Sqrt(
			(float64(baseline.SampleCount-1)*stats.SizeStdDev*stats.SizeStdDev +
				(float64(bodyLen)-oldMean)*(float64(bodyLen)-stats.SizeMean)) / float64(baseline.SampleCount))
	}

	if bodyLen < stats.SizeMin || baseline.SampleCount == 0 {
		stats.SizeMin = bodyLen
	}
	if bodyLen > stats.SizeMax {
		stats.SizeMax = bodyLen
	}

	// 解析JSON请求体
	if log.RequestBody != "" {
		var jsonBody map[string]interface{}
		if err := json.Unmarshal([]byte(log.RequestBody), &jsonBody); err == nil {
			// 更新JSON键统计
			for key := range jsonBody {
				stats.JSONKeys[key]++
			}

			// 更新深度统计
			depth := calcJSONDepth(jsonBody)
			stats.JSONDepthMean = stats.JSONDepthMean + (float64(depth)-stats.JSONDepthMean)/n
			if depth > stats.JSONDepthMax {
				stats.JSONDepthMax = depth
			}
		}
	}

	// 归一化JSON键频率
	for key := range stats.JSONKeys {
		stats.JSONKeys[key] = stats.JSONKeys[key] / n
	}

	data, _ := json.Marshal(stats)
	baseline.BodyStats = string(data)
}

// updateTimeStats 更新时间统计
func (e *MLBaselineEngine) updateTimeStats(baseline *database.EndpointBaseline, log *database.TrafficLog) {
	var stats database.EndpointBaselineTimeStats
	if baseline.TimeStats != "" {
		json.Unmarshal([]byte(baseline.TimeStats), &stats)
	}

	hour := log.CreatedAt.Hour()
	weekday := int(log.CreatedAt.Weekday())

	// 更新小时分布
	stats.HourlyDistribution[hour]++

	// 更新星期分布
	stats.WeekdayDistribution[weekday]++

	// 归一化
	n := float64(baseline.SampleCount + 1)
	for i := range stats.HourlyDistribution {
		stats.HourlyDistribution[i] = stats.HourlyDistribution[i] / n
	}
	for i := range stats.WeekdayDistribution {
		stats.WeekdayDistribution[i] = stats.WeekdayDistribution[i] / n
	}

	data, _ := json.Marshal(stats)
	baseline.TimeStats = string(data)
}

// updateResponseStats 更新响应统计
func (e *MLBaselineEngine) updateResponseStats(baseline *database.EndpointBaseline, log *database.TrafficLog) {
	var stats database.EndpointBaselineResponseStats
	if baseline.ResponseStats != "" {
		json.Unmarshal([]byte(baseline.ResponseStats), &stats)
	}
	if stats.StatusCodes == nil {
		stats.StatusCodes = make(map[int]float64)
	}

	// 更新响应码分布
	stats.StatusCodes[log.ResponseCode]++

	// 更新响应体大小统计
	bodySize := int64(len(log.ResponseBody))
	n := float64(baseline.SampleCount + 1)
	oldMean := stats.BodySizeMean
	stats.BodySizeMean = oldMean + (float64(bodySize)-oldMean)/n
	if baseline.SampleCount > 0 {
		stats.BodySizeStdDev = math.Sqrt(
			(float64(baseline.SampleCount-1)*stats.BodySizeStdDev*stats.BodySizeStdDev +
				(float64(bodySize)-oldMean)*(float64(bodySize)-stats.BodySizeMean)) / float64(baseline.SampleCount))
	}

	if bodySize < stats.BodySizeMin || baseline.SampleCount == 0 {
		stats.BodySizeMin = bodySize
	}
	if bodySize > stats.BodySizeMax {
		stats.BodySizeMax = bodySize
	}

	// 归一化响应码频率
	for code := range stats.StatusCodes {
		stats.StatusCodes[code] = stats.StatusCodes[code] / n
	}

	data, _ := json.Marshal(stats)
	baseline.ResponseStats = string(data)
}

// detectValueType 检测值类型
func detectValueType(value string) string {
	// 尝试解析为数字
	if _, err := strconv.ParseInt(value, 10, 64); err == nil {
		return "integer"
	}
	if _, err := strconv.ParseFloat(value, 64); err == nil {
		return "float"
	}
	// 布尔值
	if value == "true" || value == "false" {
		return "boolean"
	}
	// UUID
	if isUUID(value) {
		return "uuid"
	}
	// 邮箱
	if strings.Contains(value, "@") && strings.Contains(value, ".") {
		return "email"
	}
	// URL
	if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
		return "url"
	}
	// 默认字符串
	return "string"
}

// ClearCache 清除缓存
func (e *MLBaselineEngine) ClearCache() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.baselineCache = make(map[string]*database.EndpointBaseline)
	e.config = nil
}
