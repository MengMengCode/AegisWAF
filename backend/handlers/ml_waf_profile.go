package handlers

import (
	"aegiswaf/database"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// BatchCreateAttackerProfile 批量创建攻击者画像（从ML检测日志）
func BatchCreateAttackerProfile(c *gin.Context) {
	var req struct {
		IDs []uint `json:"ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if len(req.IDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请选择要分析的记录"})
		return
	}

	if len(req.IDs) > 500 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "一次最多选择500条记录"})
		return
	}

	var mlLogs []database.MLDetectionLog
	if err := database.DB.Where("id IN ?", req.IDs).Find(&mlLogs).Error; err != nil || len(mlLogs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "未找到有效的检测日志"})
		return
	}

	siteID := mlLogs[0].SiteID
	siteDomain := mlLogs[0].SiteDomain

	var windowStart, windowEnd time.Time
	for i, log := range mlLogs {
		if i == 0 {
			windowStart = log.CreatedAt
			windowEnd = log.CreatedAt
		} else {
			if log.CreatedAt.Before(windowStart) {
				windowStart = log.CreatedAt
			}
			if log.CreatedAt.After(windowEnd) {
				windowEnd = log.CreatedAt
			}
		}
	}

	ipSet := make(map[string]bool)
	rayIDSet := make(map[string]bool)
	pathSet := make(map[string]bool)
	for _, log := range mlLogs {
		ipSet[log.SourceIP] = true
		rayIDSet[log.RayID] = true
		pathSet[log.Path] = true
	}

	logIDsJSON, _ := json.Marshal(req.IDs)
	clusterKey := fmt.Sprintf("ML检测日志勾选 %d 条", len(mlLogs))

	row := database.AttackerProfile{
		SiteID:       siteID,
		SiteDomain:   siteDomain,
		ClusterType:  "ml_logs",
		ClusterKey:   clusterKey,
		WindowStart:  windowStart,
		WindowEnd:    windowEnd,
		LogIDs:       string(logIDsJSON),
		Status:       "pending",
		TotalHits:    int64(len(mlLogs)),
		UniqueIPs:    len(ipSet),
		UniqueRayIDs: len(rayIDSet),
		UniquePaths:  len(pathSet),
	}
	if err := database.DB.Create(&row).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建任务失败"})
		return
	}

	go runMLLogsProfileTask(row.ID)

	c.JSON(http.StatusOK, gin.H{
		"message":    fmt.Sprintf("已创建攻击者画像任务，包含 %d 条记录", len(mlLogs)),
		"profile_id": row.ID,
	})
}

// runMLLogsProfileTask 执行ML日志画像任务
func runMLLogsProfileTask(id uint) {
	defer func() {
		if r := recover(); r != nil {
			_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
				Updates(map[string]any{"status": "failed", "error": fmt.Sprintf("panic: %v", r)}).Error
		}
	}()

	_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).Updates(map[string]any{"status": "running", "error": ""}).Error

	var task database.AttackerProfile
	if err := database.DB.First(&task, id).Error; err != nil {
		return
	}

	var profileConfig database.AttackerProfileConfig
	if err := database.DB.First(&profileConfig).Error; err != nil || !profileConfig.Enabled {
		_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
			Updates(map[string]any{"status": "failed", "error": "攻击者画像AI功能未启用"}).Error
		return
	}

	var logIDs []uint
	if err := json.Unmarshal([]byte(task.LogIDs), &logIDs); err != nil || len(logIDs) == 0 {
		_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
			Updates(map[string]any{"status": "failed", "error": "日志ID解析失败"}).Error
		return
	}

	var mlLogs []database.MLDetectionLog
	if err := database.DB.Where("id IN ?", logIDs).Find(&mlLogs).Error; err != nil || len(mlLogs) == 0 {
		_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
			Updates(map[string]any{"status": "failed", "error": "未找到有效的ML检测日志"}).Error
		return
	}

	stats := buildMLLogsStats(mlLogs)
	statsJSON, _ := json.Marshal(stats)

	prompt := buildMLLogsProfilePrompt(mlLogs, stats)

	aiProfile, err := callProfileAI(prompt, &profileConfig)
	if err != nil {
		_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
			Updates(map[string]any{"status": "failed", "error": fmt.Sprintf("AI分析失败: %v", err)}).Error
		return
	}

	_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
		Updates(map[string]any{
			"status":     "success",
			"stats_json": string(statsJSON),
			"a_iprofile": aiProfile,
		}).Error
}

// buildMLLogsStats 构建ML日志统计
func buildMLLogsStats(logs []database.MLDetectionLog) map[string]any {
	ipCount := make(map[string]int)
	pathCount := make(map[string]int)
	decisionCount := make(map[string]int)
	hourCount := make(map[int]int)

	var totalRiskScore float64
	samples := make([]map[string]any, 0)

	for i, log := range logs {
		ipCount[log.SourceIP]++
		pathCount[log.Path]++
		decisionCount[log.Decision]++
		hourCount[log.CreatedAt.Hour()]++
		totalRiskScore += log.RiskScore

		if i < 20 {
			samples = append(samples, map[string]any{
				"created_at":     log.CreatedAt,
				"source_ip":      log.SourceIP,
				"request_method": log.Method,
				"request_path":   log.Path,
				"risk_score":     log.RiskScore,
				"decision":       log.Decision,
			})
		}
	}

	ipDist := sortMapToList(ipCount, "ip", "count")
	pathDist := sortMapToList(pathCount, "path", "count")
	decisionDist := sortMapToList(decisionCount, "decision", "count")
	hourlyDist := make([]map[string]any, 0)
	for h := 0; h < 24; h++ {
		hourlyDist = append(hourlyDist, map[string]any{"hour": fmt.Sprintf("%02d:00", h), "count": hourCount[h]})
	}

	return map[string]any{
		"ip_distribution":       ipDist,
		"path_distribution":     pathDist,
		"decision_distribution": decisionDist,
		"hourly_distribution":   hourlyDist,
		"avg_risk_score":        totalRiskScore / float64(len(logs)),
		"samples":               samples,
	}
}

// sortMapToList 将map转换为排序列表
func sortMapToList(m map[string]int, keyName, valueName string) []map[string]any {
	type kv struct {
		Key   string
		Value int
	}
	var sorted []kv
	for k, v := range m {
		sorted = append(sorted, kv{k, v})
	}
	for i := 0; i < len(sorted)-1; i++ {
		for j := i + 1; j < len(sorted); j++ {
			if sorted[j].Value > sorted[i].Value {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}
	result := make([]map[string]any, 0, len(sorted))
	for _, kv := range sorted {
		result = append(result, map[string]any{keyName: kv.Key, valueName: kv.Value})
	}
	return result
}

// buildMLLogsProfilePrompt 构建ML日志画像提示词（用户消息部分）
func buildMLLogsProfilePrompt(logs []database.MLDetectionLog, stats map[string]any) string {
	var sb strings.Builder
	sb.WriteString("请分析以下ML-WAF检测日志，生成攻击者画像报告。\n\n")

	sb.WriteString(fmt.Sprintf("【统计概览】\n"))
	sb.WriteString(fmt.Sprintf("- 日志总数: %d\n", len(logs)))
	if avgScore, ok := stats["avg_risk_score"].(float64); ok {
		sb.WriteString(fmt.Sprintf("- 平均风险分: %.1f\n", avgScore))
	}

	if ipDist, ok := stats["ip_distribution"].([]map[string]any); ok && len(ipDist) > 0 {
		sb.WriteString(fmt.Sprintf("- 不同IP数: %d\n", len(ipDist)))
		sb.WriteString("- Top IP: ")
		for i, ip := range ipDist {
			if i >= 3 {
				break
			}
			sb.WriteString(fmt.Sprintf("%s(%d) ", ip["ip"], ip["count"]))
		}
		sb.WriteString("\n")
	}

	if pathDist, ok := stats["path_distribution"].([]map[string]any); ok && len(pathDist) > 0 {
		sb.WriteString(fmt.Sprintf("- 不同路径数: %d\n", len(pathDist)))
		sb.WriteString("- Top 路径: ")
		for i, p := range pathDist {
			if i >= 3 {
				break
			}
			sb.WriteString(fmt.Sprintf("%s(%d) ", p["path"], p["count"]))
		}
		sb.WriteString("\n")
	}

	sb.WriteString("\n【样本请求】\n")
	for i, log := range logs {
		if i >= 10 {
			sb.WriteString(fmt.Sprintf("... 还有 %d 条日志\n", len(logs)-10))
			break
		}
		sb.WriteString(fmt.Sprintf("%d. [%s] %s %s (风险分:%.0f, 决策:%s)\n",
			i+1, log.CreatedAt.Format("15:04:05"), log.Method, log.Path, log.RiskScore, log.Decision))
	}

	sb.WriteString("\n请以JSON格式返回画像分析结果，包含以下字段：\n")
	sb.WriteString(`{
  "summary": "画像摘要",
  "threat_level": "low/medium/high/critical",
  "attack_purpose": "攻击目的",
  "attack_pattern": "攻击模式",
  "time_pattern": "时间规律",
  "evasion_techniques": "规避技术",
  "target_analysis": "目标分析",
  "likely_tools": "可能使用的工具",
  "automation_score": 0.0-1.0,
  "sophistication": "low/medium/high",
  "confidence": 0.0-1.0,
  "recommended_actions": [{"priority": "high/medium/low", "action": "建议措施"}]
}`)

	return sb.String()
}

// callProfileAI 调用画像AI
func callProfileAI(prompt string, config *database.AttackerProfileConfig) (string, error) {
	if config.APIEndpoint == "" || config.APIKey == "" {
		return "", fmt.Errorf("API配置不完整")
	}

	baseSystemPrompt := `你是WAF的AI攻击者画像引擎。基于给定的ML-WAF检测日志，分析攻击者行为并生成详细画像。

请严格仅输出JSON（不要输出多余文字），包含以下字段：
- summary: 攻击者画像摘要（100字以内）
- attack_purpose: 攻击目的分析
- attack_pattern: 攻击模式特征
- time_pattern: 攻击时间规律（是否集中在某时段、是否持续性攻击）
- evasion_techniques: 使用的规避检测技术（如代理池、硬件信息伪造、请求特征变换等）
- threat_level: 威胁等级（low/medium/high/critical）
- automation_score: 自动化程度评分（0-1，1表示完全自动化工具）
- sophistication: 攻击者技术水平（low/medium/high）
- likely_tools: 可能使用的攻击工具
- target_analysis: 攻击目标分析（针对什么功能/数据）
- recommended_actions: 安全加固建议（数组，每项包含 priority 和 action）
- confidence: 分析置信度（0-1）`

	systemPrompt := baseSystemPrompt
	if strings.TrimSpace(config.PresetPrompts) != "" {
		systemPrompt = baseSystemPrompt + "\n\n用户补充要求：\n" + config.PresetPrompts
	}

	reqBody := map[string]any{
		"model": config.Model,
		"messages": []map[string]string{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": prompt},
		},
		"temperature": 0.3,
		"max_tokens":  2000,
	}

	jsonData, _ := json.Marshal(reqBody)

	endpoint := strings.TrimSuffix(config.APIEndpoint, "/")
	if !strings.HasSuffix(endpoint, "/chat/completions") {
		endpoint += "/chat/completions"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewBuffer(jsonData))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+config.APIKey)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("API返回错误: %s", string(body))
	}

	var result struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return "", err
	}

	if len(result.Choices) == 0 {
		return "", fmt.Errorf("AI未返回结果")
	}

	return result.Choices[0].Message.Content, nil
}
