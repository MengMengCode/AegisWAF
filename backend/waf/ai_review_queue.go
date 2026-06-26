package waf

import (
	"aegiswaf/database"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// AI研判队列系统
// - 10个并发工作线程
// - 等待队列存放待处理任务
// - 3分钟超时机制

const (
	AIReviewWorkerCount = 10           // 并发工作线程数
	AIReviewTimeout     = 3 * time.Minute // 研判超时时间
	AIReviewQueueSize   = 10000        // 等待队列最大容量
)

// AIReviewTask 研判任务
type AIReviewTask struct {
	LogID      uint
	SiteID     uint
	SiteDomain string
	RayID      string
	Method     string
	Path       string
	Query      string
	SourceIP   string
	RiskScore  float64
	LGBScore   float64
	IFScore    float64
	LRScore    float64
	SubmitTime time.Time
}

var (
	aiReviewQueue     chan *AIReviewTask
	aiReviewOnce      sync.Once
	aiReviewWg        sync.WaitGroup
	aiReviewCtx       context.Context
	aiReviewCancel    context.CancelFunc
	aiReviewStats     AIReviewStats
	aiReviewStatsMux  sync.RWMutex
)

// AIReviewStats 研判统计
type AIReviewStats struct {
	QueueLength   int   `json:"queue_length"`    // 等待队列长度
	Processing    int   `json:"processing"`      // 正在处理数
	Completed     int64 `json:"completed"`       // 已完成数
	Failed        int64 `json:"failed"`          // 失败数
	Timeout       int64 `json:"timeout"`         // 超时数
	TotalReceived int64 `json:"total_received"`  // 总接收数
}

// InitAIReviewQueue 初始化AI研判队列
func InitAIReviewQueue() {
	aiReviewOnce.Do(func() {
		aiReviewQueue = make(chan *AIReviewTask, AIReviewQueueSize)
		aiReviewCtx, aiReviewCancel = context.WithCancel(context.Background())
		
		// 启动工作线程
		for i := 0; i < AIReviewWorkerCount; i++ {
			aiReviewWg.Add(1)
			go aiReviewWorker(i)
		}
		
		fmt.Printf("[AI-Review-Queue] 已启动 %d 个工作线程\n", AIReviewWorkerCount)
	})
}

// StopAIReviewQueue 停止AI研判队列
func StopAIReviewQueue() {
	if aiReviewCancel != nil {
		aiReviewCancel()
	}
	aiReviewWg.Wait()
}

// SubmitAIReview 提交AI研判任务
func SubmitAIReview(logID uint, siteID uint, siteDomain, rayID, method, path, query, sourceIP string, riskScore, lgbScore, ifScore, lrScore float64) bool {
	// 确保队列已初始化
	InitAIReviewQueue()
	
	task := &AIReviewTask{
		LogID:      logID,
		SiteID:     siteID,
		SiteDomain: siteDomain,
		RayID:      rayID,
		Method:     method,
		Path:       path,
		Query:      query,
		SourceIP:   sourceIP,
		RiskScore:  riskScore,
		LGBScore:   lgbScore,
		IFScore:    ifScore,
		LRScore:    lrScore,
		SubmitTime: time.Now(),
	}
	
	// 非阻塞提交
	select {
	case aiReviewQueue <- task:
		aiReviewStatsMux.Lock()
		aiReviewStats.TotalReceived++
		aiReviewStatsMux.Unlock()
		return true
	default:
		// 队列已满，标记为失败
		database.DB.Model(&database.MLDetectionLog{}).Where("id = ?", logID).Updates(map[string]interface{}{
			"ai_review_status": "failed",
			"ai_analysis":      "研判队列已满，请稍后重试",
		})
		return false
	}
}

// aiReviewWorker 研判工作线程
func aiReviewWorker(workerID int) {
	defer aiReviewWg.Done()
	
	for {
		select {
		case <-aiReviewCtx.Done():
			fmt.Printf("[AI-Review-Worker-%d] 停止\n", workerID)
			return
		case task := <-aiReviewQueue:
			if task == nil {
				continue
			}
			
			// 更新统计
			aiReviewStatsMux.Lock()
			aiReviewStats.Processing++
			aiReviewStatsMux.Unlock()
			
			// 执行研判（带超时）
			processAIReviewTask(workerID, task)
			
			// 更新统计
			aiReviewStatsMux.Lock()
			aiReviewStats.Processing--
			aiReviewStatsMux.Unlock()
		}
	}
}

// AIReviewResult AI研判结果（完整版）
type AIReviewResult struct {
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
}

// processAIReviewTask 处理研判任务
func processAIReviewTask(workerID int, task *AIReviewTask) {
	// 创建带超时的context
	ctx, cancel := context.WithTimeout(context.Background(), AIReviewTimeout)
	defer cancel()
	
	// 结果通道
	done := make(chan struct{})
	var status, analysis string
	var success bool
	var result *AIReviewResult
	
	go func() {
		defer close(done)
		
		// 获取AI配置
		var aiConfig database.AIConfig
		if err := database.DB.First(&aiConfig).Error; err != nil {
			status = "failed"
			analysis = "获取AI配置失败"
			return
		}
		if !aiConfig.Enabled || aiConfig.APIEndpoint == "" || aiConfig.APIKey == "" {
			status = ""
			analysis = ""
			return
		}
		
		// 构建详细的prompt
		prompt := fmt.Sprintf(`分析以下HTTP请求是否为攻击行为：

[请求信息]
Method: %s
Path: %s
Query: %s
IP: %s

[ML风险评分]
综合分数: %.0f
LightGBM: %.0f
Isolation Forest: %.0f
Logistic Regression: %.0f

请分析并返回JSON格式结果。`,
			task.Method, task.Path, task.Query, task.SourceIP,
			task.RiskScore, task.LGBScore, task.IFScore, task.LRScore)
		
		// 调用AI
		var err error
		result, err = callAIWithContextFull(ctx, prompt, &aiConfig)
		
		if err != nil {
			status = "failed"
			analysis = fmt.Sprintf("AI分析失败: %v", err)
			return
		}
		
		if result != nil {
			success = true
			if result.ShouldBlock {
				status = "ai_approved_block"
				analysis = fmt.Sprintf("【判定攻击】%s (置信度: %.2f)\n理由: %s", result.AttackType, result.RiskScore, result.Reason)
			} else {
				status = "ai_approved_whitelist"
				analysis = fmt.Sprintf("【判定正常】%s", result.Reason)
			}
		} else {
			status = "failed"
			analysis = "AI返回空结果"
		}
	}()
	
	// 等待完成或超时
	select {
	case <-done:
		// 正常完成
		if status != "" {
			database.DB.Model(&database.MLDetectionLog{}).Where("id = ?", task.LogID).Updates(map[string]interface{}{
				"ai_review_status": status,
				"ai_analysis":      analysis,
			})
			
			// 创建/更新 AIAutoReviewItem 记录
			createOrUpdateAIAutoReviewItem(task, status, analysis, result)
		}
		
		aiReviewStatsMux.Lock()
		if success {
			aiReviewStats.Completed++
		} else if status == "failed" {
			aiReviewStats.Failed++
		}
		aiReviewStatsMux.Unlock()
		
	case <-ctx.Done():
		// 超时
		database.DB.Model(&database.MLDetectionLog{}).Where("id = ?", task.LogID).Updates(map[string]interface{}{
			"ai_review_status": "timeout",
			"ai_analysis":      "AI研判超时（3分钟）",
		})
		
		// 创建超时的 AIAutoReviewItem 记录
		createOrUpdateAIAutoReviewItem(task, "timeout", "AI研判超时（3分钟）", nil)
		
		aiReviewStatsMux.Lock()
		aiReviewStats.Timeout++
		aiReviewStatsMux.Unlock()
		
		fmt.Printf("[AI-Review-Worker-%d] 任务 %d 超时\n", workerID, task.LogID)
	}
}

// createOrUpdateAIAutoReviewItem 创建或更新 AIAutoReviewItem 记录
func createOrUpdateAIAutoReviewItem(task *AIReviewTask, status, analysis string, result *AIReviewResult) {
	now := time.Now()
	
	// 检查是否已存在相同 GroupKey 的记录
	var existing database.AIAutoReviewItem
	groupKey := task.RayID
	if groupKey == "" {
		groupKey = fmt.Sprintf("%s:%s:%s", task.Method, task.Path, task.SourceIP)
	}
	
	err := database.DB.Where("group_key = ?", groupKey).First(&existing).Error
	
	if err == nil {
		// 已存在，更新记录
		updates := map[string]interface{}{
			"status":     status,
			"updated_at": now,
		}
		
		if result != nil {
			updates["risk_score"] = result.RiskScore
			updates["attack_type"] = result.AttackType
			updates["should_block"] = result.ShouldBlock
			updates["reason"] = result.Reason
			updates["env_risk_score"] = result.EnvRiskScore
			updates["request_risk_score"] = result.RequestRiskScore
			updates["response_risk_score"] = result.ResponseRiskScore
			updates["env_reason"] = result.EnvReason
			updates["request_reason"] = result.RequestReason
			updates["response_reason"] = result.ResponseReason
			updates["baseline_deviation"] = result.BaselineDeviation
			updates["baseline_note"] = result.BaselineNote
			updates["block_condition"] = result.BlockCondition
			if result.ShouldBlock {
				updates["decision"] = "need_review"
			} else {
				updates["decision"] = "ignored"
			}
		} else if status == "failed" || status == "timeout" {
			updates["ai_error"] = analysis
		}
		
		database.DB.Model(&existing).Updates(updates)
		return
	}
	
	// 不存在，创建新记录
	reviewItem := database.AIAutoReviewItem{
		CreatedAt:    now,
		SiteID:       task.SiteID,
		SiteDomain:   task.SiteDomain,
		GroupKey:     groupKey,
		ExampleLogID: task.LogID,
		ExampleRayID: task.RayID,
		Method:       task.Method,
		Path:         task.Path,
		Query:        task.Query,
		SourceIP:     task.SourceIP,
		HitCount:     1,
		Status:       status,
		RiskScore:    task.RiskScore,
		HumanStatus:  "pending",
		EnvReason:    "ML-WAF自动研判",
	}
	
	if result != nil {
		reviewItem.RiskScore = result.RiskScore
		reviewItem.AttackType = result.AttackType
		reviewItem.ShouldBlock = result.ShouldBlock
		reviewItem.Reason = result.Reason
		reviewItem.EnvRiskScore = result.EnvRiskScore
		reviewItem.RequestRiskScore = result.RequestRiskScore
		reviewItem.ResponseRiskScore = result.ResponseRiskScore
		reviewItem.EnvReason = result.EnvReason
		reviewItem.RequestReason = result.RequestReason
		reviewItem.ResponseReason = result.ResponseReason
		reviewItem.BaselineDeviation = result.BaselineDeviation
		reviewItem.BaselineNote = result.BaselineNote
		reviewItem.BlockCondition = result.BlockCondition
		if result.ShouldBlock {
			reviewItem.Decision = "need_review"
		} else {
			reviewItem.Decision = "ignored"
		}
	} else if status == "failed" || status == "timeout" {
		reviewItem.AIError = analysis
		reviewItem.Decision = "none"
	}
	
	if err := database.DB.Create(&reviewItem).Error; err != nil {
		fmt.Printf("[AI-Review-Queue] 创建研判记录失败: %v\n", err)
	}
}

// callAIWithContextFull 带context的AI调用（完整版，返回多维度评分）
func callAIWithContextFull(ctx context.Context, prompt string, config *database.AIConfig) (*AIReviewResult, error) {
	systemPrompt := `你是WAF安全研判引擎。仅输出JSON，必须包含以下所有字段:
- risk_score(0-1): 综合风险评分
- attack_type: 攻击类型（必须输出英文code，如sql_injection, xss, path_traversal, command_injection, normal等）
- should_block(true/false): 是否建议拦截
- reason: 综合研判理由
- env_risk_score(0-1): 环境风控评分
- request_risk_score(0-1): 请求风控评分
- response_risk_score(0-1): 响应风控评分
- env_reason: 环境评价
- request_reason: 请求评价
- response_reason: 响应评价
- baseline_deviation(0-1): 基线偏离度
- baseline_note: 基线对比说明
- block_condition: 拦截条件描述`

	if config.PresetPrompts != "" {
		systemPrompt = systemPrompt + "\n\n用户补充规则：\n" + config.PresetPrompts
	}

	reqBody := map[string]interface{}{
		"model": config.Model,
		"messages": []map[string]string{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": prompt},
		},
		"temperature": 0,
	}
	jsonBody, _ := json.Marshal(reqBody)

	endpoint := config.APIEndpoint
	if !strings.Contains(endpoint, "/chat/") {
		endpoint = strings.TrimRight(endpoint, "/") + "/chat/completions"
	}

	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewBuffer(jsonBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+config.APIKey)

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API返回 %d: %s", resp.StatusCode, string(body))
	}

	var apiResult struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&apiResult); err != nil {
		return nil, err
	}

	if len(apiResult.Choices) == 0 {
		return nil, fmt.Errorf("AI无返回")
	}

	content := strings.TrimSpace(apiResult.Choices[0].Message.Content)
	
	// 提取JSON
	jsonStr := extractJSONObject(content)
	if jsonStr == "" {
		return nil, fmt.Errorf("无法从AI响应中提取JSON")
	}

	var result AIReviewResult
	if err := json.Unmarshal([]byte(jsonStr), &result); err != nil {
		return nil, fmt.Errorf("解析AI响应失败: %v", err)
	}

	// 设置默认值
	if result.AttackType == "" {
		result.AttackType = "unknown"
	}
	if result.Reason == "" {
		result.Reason = "AI研判完成"
	}
	if result.EnvReason == "" {
		result.EnvReason = "环境信息不足，无法评估"
	}
	if result.RequestReason == "" {
		result.RequestReason = "请求特征分析完成"
	}
	if result.ResponseReason == "" {
		result.ResponseReason = "响应信息不足，无法评估"
	}
	if result.BaselineNote == "" {
		result.BaselineNote = "基线数据不足，无法对比"
	}
	if result.BlockCondition == "" {
		if result.ShouldBlock {
			result.BlockCondition = "建议拦截该请求"
		} else {
			result.BlockCondition = "无需拦截"
		}
	}

	return &result, nil
}

// extractJSONObject 从字符串中提取第一个JSON对象
func extractJSONObject(s string) string {
	start := strings.Index(s, "{")
	if start == -1 {
		return ""
	}
	depth := 0
	for i := start; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return ""
}

// GetAIReviewQueueStats 获取研判队列统计
func GetAIReviewQueueStats() AIReviewStats {
	aiReviewStatsMux.RLock()
	defer aiReviewStatsMux.RUnlock()
	
	stats := aiReviewStats
	stats.QueueLength = len(aiReviewQueue)
	return stats
}
