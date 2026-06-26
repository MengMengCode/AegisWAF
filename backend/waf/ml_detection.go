package waf

import (
	"aegiswaf/database"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// ML-WAF 智能检测模块
// 调用 ML 服务（LightGBM + Isolation Forest + Logistic Regression）进行流量分析

var (
	mlServiceURL     string
	mlServiceOnce    sync.Once
	mlConfigCache    *database.MLWAFConfig
	mlConfigCacheMux sync.RWMutex
	mlConfigCacheAt  time.Time
)

func getMLServiceURL() string {
	mlServiceOnce.Do(func() {
		mlServiceURL = os.Getenv("ML_SERVICE_URL")
		if mlServiceURL == "" {
			mlServiceURL = "http://ml-service:8000"
		}
	})
	return mlServiceURL
}

// MLPredictRequest ML预测请求
type MLPredictRequest struct {
	SiteID             int               `json:"site_id"`
	ClientIP           string            `json:"client_ip"`
	Method             string            `json:"method"`
	Path               string            `json:"path"`
	QueryString        string            `json:"query_string"`
	Headers            map[string]string `json:"headers"`
	Body               string            `json:"body"`
	ResponseStatus     int               `json:"response_status"`
	ResponseTimeMs     float64           `json:"response_time_ms"`
	RequestSize        int               `json:"request_size"`
	IPRequestCount1Min int               `json:"ip_request_count_1min"`
	IPRequestCount5Min int               `json:"ip_request_count_5min"`
	IPBlockCount24H    int               `json:"ip_block_count_24h"`
	// GeoIP 信息
	IPCountry string `json:"ip_country"` // ISO 国家代码
	// 时间信息（用于 User-Agent 合理性检测）
	RequestHourUTC       int      `json:"request_hour_utc"`        // 请求时间的小时（UTC）
	ClientTimezoneOffset *float64 `json:"client_timezone_offset"`  // 客户端时区偏移（小时），可选
}

// MLPredictResponse ML预测响应
type MLPredictResponse struct {
	RiskScore    float64            `json:"risk_score"`
	LGBScore     float64            `json:"lgb_score"`
	IFScore      float64            `json:"if_score"`
	LRScore      float64            `json:"lr_score"`
	NeedAIReview bool               `json:"need_ai_review"`
	Decision     string             `json:"decision"` // allow, challenge, review, block
	Features     map[string]float64 `json:"features"`
}

// MLWAFCheckResult ML-WAF检测结果
type MLWAFCheckResult struct {
	Enabled         bool
	Checked         bool
	RiskScore       float64
	Decision        string // allow, challenge, review, block
	NeedAIReview    bool
	LGBScore        float64
	IFScore         float64
	LRScore         float64
	Features        map[string]float64
	Error           string
	InferenceTimeMs float64 // ML推理耗时(毫秒)
	ChallengeLevel  string  // easy, medium, hard, extreme (仅当 Decision=challenge 时有效)
}

// HTTP客户端
var mlHTTPClient = &http.Client{
	Timeout: 5 * time.Second, // 检测超时5秒
}

// getMLWAFConfig 获取ML-WAF配置（带缓存）
func getMLWAFConfig() *database.MLWAFConfig {
	mlConfigCacheMux.RLock()
	if mlConfigCache != nil && time.Since(mlConfigCacheAt) < 30*time.Second {
		cfg := mlConfigCache
		mlConfigCacheMux.RUnlock()
		return cfg
	}
	mlConfigCacheMux.RUnlock()

	mlConfigCacheMux.Lock()
	defer mlConfigCacheMux.Unlock()

	// 双重检查
	if mlConfigCache != nil && time.Since(mlConfigCacheAt) < 30*time.Second {
		return mlConfigCache
	}

	var config database.MLWAFConfig
	if err := database.DB.First(&config).Error; err != nil {
		// 未找到配置，创建默认启用配置
		defaultConfig := &database.MLWAFConfig{
			Enabled:             true, // 默认启用
			AutoTrainEnabled:    true,
			TrainIntervalHours:  24,
			MinSamplesForTrain:  1000,
			AIReviewThreshold:   60, // AI审判阈值（仅分析不拦截）
			POWEasyThreshold:    20, // >=20 easy POW
			POWMediumThreshold:  40, // >=40 medium POW
			POWHardThreshold:    60, // >=60 hard POW
			POWExtremeThreshold: 80, // >=80 extreme POW
			POWWhitelistMinutes: 30, // 挑战通过后白名单30分钟
			LGBWeight:           0.5,
			IFWeight:            0.3,
			LRWeight:            0.2,
		}
		database.DB.Create(defaultConfig)
		mlConfigCache = defaultConfig
		mlConfigCacheAt = time.Now()
		return defaultConfig
	}

	mlConfigCache = &config
	mlConfigCacheAt = time.Now()
	return &config
}

// getIPStats 获取IP统计信息
func getIPStats(clientIP string) (count1min, count5min, blockCount24h int) {
	if database.RedisClient == nil {
		return 0, 0, 0
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	// 1分钟请求计数
	key1m := fmt.Sprintf("ml:ip:1m:%s", clientIP)
	if v, err := database.RedisClient.Get(ctx, key1m).Int(); err == nil {
		count1min = v
	}

	// 5分钟请求计数
	key5m := fmt.Sprintf("ml:ip:5m:%s", clientIP)
	if v, err := database.RedisClient.Get(ctx, key5m).Int(); err == nil {
		count5min = v
	}

	// 24小时拦截计数
	key24h := fmt.Sprintf("ml:ip:block24h:%s", clientIP)
	if v, err := database.RedisClient.Get(ctx, key24h).Int(); err == nil {
		blockCount24h = v
	}

	return
}

// incrementIPStats 增加IP统计
func incrementIPStats(clientIP string, blocked bool) {
	if database.RedisClient == nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	// 1分钟计数
	key1m := fmt.Sprintf("ml:ip:1m:%s", clientIP)
	database.RedisClient.Incr(ctx, key1m)
	database.RedisClient.Expire(ctx, key1m, time.Minute)

	// 5分钟计数
	key5m := fmt.Sprintf("ml:ip:5m:%s", clientIP)
	database.RedisClient.Incr(ctx, key5m)
	database.RedisClient.Expire(ctx, key5m, 5*time.Minute)

	// 如果被拦截，增加24小时拦截计数
	if blocked {
		key24h := fmt.Sprintf("ml:ip:block24h:%s", clientIP)
		database.RedisClient.Incr(ctx, key24h)
		database.RedisClient.Expire(ctx, key24h, 24*time.Hour)
	}
}

// CheckWithML 使用ML服务检测请求
func CheckWithML(r *http.Request, body string, siteID uint, responseStatus int, responseTimeMs float64) MLWAFCheckResult {
	config := getMLWAFConfig()

	// 检查是否启用
	if !config.Enabled {
		return MLWAFCheckResult{Enabled: false, Checked: false}
	}

	clientIP := getClientIP(r)

	// 获取IP统计
	count1min, count5min, blockCount24h := getIPStats(clientIP)

	// 增加请求计数
	incrementIPStats(clientIP, false)

	// 构建请求头map
	headers := make(map[string]string)
	for k, v := range r.Header {
		if len(v) > 0 {
			headers[k] = v[0]
		}
	}

	// 限制body大小
	reqBody := body
	if len(reqBody) > 8192 {
		reqBody = reqBody[:8192]
	}

	// 构建预测请求
	predictReq := MLPredictRequest{
		SiteID:             int(siteID),
		ClientIP:           clientIP,
		Method:             r.Method,
		Path:               r.URL.Path,
		QueryString:        r.URL.RawQuery,
		Headers:            headers,
		Body:               reqBody,
		ResponseStatus:     responseStatus,
		ResponseTimeMs:     responseTimeMs,
		RequestSize:        int(r.ContentLength),
		IPRequestCount1Min: count1min,
		IPRequestCount5Min: count5min,
		IPBlockCount24H:    blockCount24h,
		IPCountry:          GetCountry(clientIP), // 添加 IP 国家信息用于 Referer-IP 合理性检测
		RequestHourUTC:     time.Now().UTC().Hour(), // 添加请求时间用于凌晨访问检测
	}

	// 记录开始时间
	startTime := time.Now()

	// 调用ML服务
	resp, err := callMLPredict(&predictReq)

	// 计算推理耗时
	inferenceTimeMs := float64(time.Since(startTime).Microseconds()) / 1000.0

	if err != nil {
		log.Printf("[ML-WAF] Predict error: %v", err)
		return MLWAFCheckResult{
			Enabled:         true,
			Checked:         false,
			Error:           err.Error(),
			InferenceTimeMs: inferenceTimeMs,
		}
	}

	// 根据配置的阈值决定动作
	decision, challengeLevel := determineDecision(resp.RiskScore, config)

	// 根据 AI 审判阈值决定是否需要 AI 分析（仅分析，不拦截）
	needAIReview := resp.NeedAIReview || (config.AIReviewThreshold > 0 && resp.RiskScore >= config.AIReviewThreshold)

	// 调试日志
	if resp.RiskScore >= 50 {
		log.Printf("[ML-WAF] RiskScore=%.2f, AIReviewThreshold=%.2f, NeedAIReview=%v (from ML: %v)",
			resp.RiskScore, config.AIReviewThreshold, needAIReview, resp.NeedAIReview)
	}

	return MLWAFCheckResult{
		Enabled:         true,
		Checked:         true,
		RiskScore:       resp.RiskScore,
		Decision:        decision,
		ChallengeLevel:  challengeLevel,
		NeedAIReview:    needAIReview,
		LGBScore:        resp.LGBScore,
		IFScore:         resp.IFScore,
		LRScore:         resp.LRScore,
		Features:        resp.Features,
		InferenceTimeMs: inferenceTimeMs,
	}
}

// callMLPredict 调用ML服务进行预测
func callMLPredict(req *MLPredictRequest) (*MLPredictResponse, error) {
	jsonData, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequest("POST", getMLServiceURL()+"/predict", bytes.NewBuffer(jsonData))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := mlHTTPClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("ML service error: %s", string(data))
	}

	var result MLPredictResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, err
	}

	return &result, nil
}

// determineDecision 根据风险分数和配置阈值决定动作
// 新逻辑：
// - 如果达到任何POW阈值，返回 "challenge" 和对应的挑战级别
// - AI审判阈值只是决定是否推送给AI分析，不影响拦截
// - 其他情况放行
func determineDecision(riskScore float64, config *database.MLWAFConfig) (string, string) {
	// 获取当前生效的阈值（支持动态调整）
	easyThreshold, mediumThreshold, hardThreshold, extremeThreshold := GetEffectiveThresholds(config)

	// 检查是否需要 POW 挑战（从高到低检查阈值）
	// 阈值为0表示不启用该级别
	if extremeThreshold > 0 && riskScore >= extremeThreshold {
		return "challenge", "extreme"
	}
	if hardThreshold > 0 && riskScore >= hardThreshold {
		return "challenge", "hard"
	}
	if mediumThreshold > 0 && riskScore >= mediumThreshold {
		return "challenge", "medium"
	}
	if easyThreshold > 0 && riskScore >= easyThreshold {
		return "challenge", "easy"
	}

	// 不需要 POW，放行
	// AI审判会通过 NeedAIReview 字段决定是否推送给AI，不影响这里的决策
	return "allow", ""
}

// SaveMLDetectionLog 保存ML检测日志
func SaveMLDetectionLog(r *http.Request, body string, siteID uint, siteDomain string, result MLWAFCheckResult, blocked bool) {
	if !result.Enabled || !result.Checked {
		return
	}

	clientIP := getClientIP(r)

	// 获取 RayID
	rayID := r.Header.Get("X-Ray-ID")
	if rayID == "" {
		rayID = r.Header.Get("X-WAF-Ray-ID")
	}

	// 获取国家代码
	sourceCountry := GetCountry(clientIP)

	// 构建请求头JSON
	headers := make(map[string]string)
	for k, v := range r.Header {
		if len(v) > 0 {
			headers[k] = v[0]
		}
	}
	headersJSON, _ := json.Marshal(headers)

	// 限制body大小
	reqBody := body
	if len(reqBody) > 8192 {
		reqBody = reqBody[:8192]
	}

	// 转换features为JSON
	featuresJSON, _ := json.Marshal(result.Features)

	log := database.MLDetectionLog{
		SiteID:          siteID,
		SiteDomain:      siteDomain,
		RayID:           rayID, // 添加 RayID
		SourceIP:        clientIP,
		SourceCountry:   sourceCountry, // 添加国家代码
		Method:          r.Method,
		Path:            r.URL.Path,
		QueryString:     r.URL.RawQuery,
		RequestHeaders:  string(headersJSON),
		RequestBody:     reqBody,
		RiskScore:       result.RiskScore, // ML服务已返回百分制，无需转换
		LGBScore:        result.LGBScore,
		IFScore:         result.IFScore,
		LRScore:         result.LRScore,
		Decision:        result.Decision,
		InferenceTimeMs: result.InferenceTimeMs, // 添加推理耗时
		Features:        string(featuresJSON),
		AIReviewStatus:  "", // 默认不需要审查
		// POW 挑战信息
		ChallengeLevel:  result.ChallengeLevel,
		ChallengeStatus: func() string {
			if result.Decision == "challenge" {
				return "pending" // 等待挑战
			}
			return "none" // 无需挑战
		}(),
	}

	if result.NeedAIReview {
		log.AIReviewStatus = "pending" // 设为 pending，表示等待进入队列
	}

	// 同步创建日志，确保后续的状态更新能找到记录
	if err := database.DB.Create(&log).Error; err != nil {
		fmt.Printf("[ML-WAF] Save detection log error: %v\n", err)
		return
	}

	// 如果需要 AI 研判，提交到研判队列
	if result.NeedAIReview {
		// 更新状态为 reviewing（进入队列）
		database.DB.Model(&log).Update("ai_review_status", "reviewing")
		SubmitAIReview(log.ID, log.SiteID, log.SiteDomain, log.RayID, log.Method, log.Path, log.QueryString, log.SourceIP, log.RiskScore, log.LGBScore, log.IFScore, log.LRScore)
	}

	// 如果被拦截，更新IP拦截统计
	if blocked {
		go incrementIPStats(clientIP, true)
	}
}

// triggerAIReviewForLog 触发单条日志的 AI 研判
func triggerAIReviewForLog(logID uint) {
	var aiConfig database.AIConfig
	if err := database.DB.First(&aiConfig).Error; err != nil {
		fmt.Printf("[ML-AIReview] 获取AI配置失败: %v\n", err)
		database.DB.Model(&database.MLDetectionLog{}).Where("id = ?", logID).Update("ai_review_status", "failed")
		return
	}
	if !aiConfig.Enabled || aiConfig.APIEndpoint == "" || aiConfig.APIKey == "" {
		fmt.Printf("[ML-AIReview] AI未启用或未配置\n")
		database.DB.Model(&database.MLDetectionLog{}).Where("id = ?", logID).Update("ai_review_status", "")
		return
	}

	var log database.MLDetectionLog
	if err := database.DB.First(&log, logID).Error; err != nil {
		fmt.Printf("[ML-AIReview] 获取日志失败: %v\n", err)
		return
	}

	prompt := fmt.Sprintf(`分析HTTP请求是否为攻击：
Method: %s, Path: %s, Query: %s, IP: %s
ML风险分: %.0f (LGB:%.0f, IF:%.0f, LR:%.0f)
请用JSON回复: {"is_attack":bool,"attack_type":"类型","confidence":0-100,"reason":"理由"}`,
		log.Method, log.Path, log.QueryString, log.SourceIP,
		log.RiskScore, log.LGBScore, log.IFScore, log.LRScore)

	suggestion, err := callAIForMLReview(prompt, &aiConfig)

	var status, analysis string
	if err != nil {
		status = "failed"
		analysis = fmt.Sprintf("AI分析失败: %v", err)
		fmt.Printf("[ML-AIReview] 日志 %d 研判失败: %v\n", logID, err)
	} else if suggestion != nil {
		if suggestion.IsAttack {
			status = "ai_approved_block"
			analysis = fmt.Sprintf("【判定攻击】%s (置信度: %.0f)\n理由: %s", suggestion.AttackType, suggestion.Confidence, suggestion.Reason)
		} else {
			status = "ai_approved_whitelist"
			analysis = fmt.Sprintf("【判定正常】%s", suggestion.Reason)
		}
		fmt.Printf("[ML-AIReview] 日志 %d 研判完成: %s\n", logID, status)
	} else {
		status = "failed"
		analysis = "AI返回空结果"
	}

	database.DB.Model(&database.MLDetectionLog{}).Where("id = ?", logID).Updates(map[string]interface{}{
		"ai_review_status": status,
		"ai_analysis":      analysis,
	})
}

// MLReviewSuggestion AI研判结果
type MLReviewSuggestion struct {
	IsAttack   bool    `json:"is_attack"`
	AttackType string  `json:"attack_type"`
	Confidence float64 `json:"confidence"`
	Reason     string  `json:"reason"`
}

// callAIForMLReview 调用AI进行ML日志研判
func callAIForMLReview(prompt string, config *database.AIConfig) (*MLReviewSuggestion, error) {
	client := &http.Client{Timeout: 30 * time.Second}

	reqBody := map[string]interface{}{
		"model": config.Model,
		"messages": []map[string]string{
			{"role": "system", "content": "你是安全分析专家，分析HTTP请求判断是否为攻击。"},
			{"role": "user", "content": prompt},
		},
		"temperature": 0.3,
		"max_tokens":  500,
	}
	jsonBody, _ := json.Marshal(reqBody)

	req, _ := http.NewRequest("POST", config.APIEndpoint+"/chat/completions", bytes.NewBuffer(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+config.APIKey)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API返回 %d: %s", resp.StatusCode, string(body))
	}

	var result struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	if len(result.Choices) == 0 {
		return nil, fmt.Errorf("AI无返回")
	}

	content := result.Choices[0].Message.Content
	// 提取JSON
	start := strings.Index(content, "{")
	end := strings.LastIndex(content, "}")
	if start >= 0 && end > start {
		content = content[start : end+1]
	}

	var suggestion MLReviewSuggestion
	if err := json.Unmarshal([]byte(content), &suggestion); err != nil {
		return nil, fmt.Errorf("解析AI响应失败: %v", err)
	}

	return &suggestion, nil
}

// ClearMLConfigCache 清除ML配置缓存
func ClearMLConfigCache() {
	mlConfigCacheMux.Lock()
	mlConfigCache = nil
	mlConfigCacheMux.Unlock()
}
