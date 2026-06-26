package handlers

import (
	"aegiswaf/database"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ==================== AI工具函数 ====================

type aiTextSuggestion struct {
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

// aiAutoSuggestion 定义在 ai_auto_review.go 中

func callAIForChat(systemPrompt, userContent string, cfg *database.AIConfig) (string, error) {
	trim := userContent
	if len(trim) > 12000 {
		trim = trim[:12000]
	}

	payload := map[string]any{
		"model": cfg.Model,
		"messages": []map[string]any{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": trim},
		},
		"temperature": 0,
	}
	bodyBytes, _ := json.Marshal(payload)

	endpoint := strings.TrimRight(cfg.APIEndpoint, "/")
	if !strings.Contains(endpoint, "/chat/") {
		endpoint = endpoint + "/chat/completions"
	}

	httpReq, err := http.NewRequest("POST", endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+cfg.APIKey)

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("ai http %d: %s", resp.StatusCode, string(respBytes))
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return "", err
	}
	if len(parsed.Choices) == 0 {
		return "", fmt.Errorf("ai empty choices")
	}
	return strings.TrimSpace(parsed.Choices[0].Message.Content), nil
}

func callAIForText(content string, cfg *database.AIConfig) (*aiTextSuggestion, error) {
	trim := content
	if len(trim) > 4096 {
		trim = trim[:4096]
	}

	basePrompt := `你是WAF安全研判引擎。仅输出JSON，必须包含以下所有字段:
- risk_score(0-1): 综合风险评分
- attack_type: 攻击类型（必须输出英文code）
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

	systemPrompt := basePrompt
	if strings.TrimSpace(cfg.PresetPrompts) != "" {
		systemPrompt = basePrompt + "\n\n用户补充规则：\n" + cfg.PresetPrompts
	}

	payload := map[string]any{
		"model": cfg.Model,
		"messages": []map[string]any{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": trim},
		},
		"temperature": 0,
	}
	bodyBytes, _ := json.Marshal(payload)

	endpoint := strings.TrimRight(cfg.APIEndpoint, "/")
	if !strings.Contains(endpoint, "/chat/") {
		endpoint = endpoint + "/chat/completions"
	}

	httpReq, err := http.NewRequest("POST", endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+cfg.APIKey)

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ai http %d: %s", resp.StatusCode, string(respBytes))
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return nil, err
	}
	if len(parsed.Choices) == 0 {
		return nil, fmt.Errorf("ai empty choices")
	}
	contentText := strings.TrimSpace(parsed.Choices[0].Message.Content)
	if contentText == "" {
		return nil, fmt.Errorf("ai empty content")
	}

	var suggestion aiTextSuggestion
	if err := json.Unmarshal([]byte(contentText), &suggestion); err != nil {
		jsonObj := extractFirstJSONObject(contentText)
		if jsonObj == "" {
			return nil, err
		}
		if err2 := json.Unmarshal([]byte(jsonObj), &suggestion); err2 != nil {
			return nil, err2
		}
	}
	if suggestion.AttackType == "" {
		suggestion.AttackType = "unknown"
	}
	if suggestion.Reason == "" {
		suggestion.Reason = "AI研判完成"
	}
	if suggestion.EnvReason == "" {
		suggestion.EnvReason = "环境信息不足，无法评估"
	}
	if suggestion.RequestReason == "" {
		suggestion.RequestReason = "请求特征分析完成"
	}
	if suggestion.ResponseReason == "" {
		suggestion.ResponseReason = "响应信息不足，无法评估"
	}
	if suggestion.BaselineNote == "" {
		suggestion.BaselineNote = "基线数据不足，无法对比"
	}
	if suggestion.BlockCondition == "" {
		if suggestion.ShouldBlock {
			suggestion.BlockCondition = "建议拦截该请求"
		} else {
			suggestion.BlockCondition = "无需拦截"
		}
	}

	suggestion.AttackType = attackTypeCNFromCode(attackTypeCodeFromAny(suggestion.AttackType))
	return &suggestion, nil
}

func extractFirstJSONObject(s string) string {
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
