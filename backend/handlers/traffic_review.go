package handlers

import (
	"aegiswaf/database"
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// ==================== 流量AI审查 ====================

// ReviewTrafficLogsWithAI 对选中的流量日志进行 AI 审查
func ReviewTrafficLogsWithAI(c *gin.Context) {
	var req struct {
		IDs []uint `json:"ids" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if len(req.IDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ids 不能为空"})
		return
	}
	if len(req.IDs) > 50 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "一次最多审查 50 条"})
		return
	}

	var aiConfig database.AIConfig
	if err := database.DB.First(&aiConfig).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "AI配置不完整"})
		return
	}
	if strings.TrimSpace(aiConfig.APIEndpoint) == "" || strings.TrimSpace(aiConfig.APIKey) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "AI配置不完整"})
		return
	}

	var logs []database.TrafficLog
	database.DB.Where("id IN ?", req.IDs).Find(&logs)

	type item struct {
		ID       uint   `json:"id"`
		RayID    string `json:"ray_id"`
		Analysis string `json:"analysis"`
		Error    string `json:"error"`
		ReviewID uint   `json:"review_id"`
	}
	results := make([]item, 0, len(logs))

	for _, row := range logs {
		content := buildAutoReviewAIContent(&row)
		sug, raw, err := callAutoReviewAIForTraffic(content, &aiConfig)
		if err != nil {
			results = append(results, item{ID: row.ID, RayID: row.RayID, Error: err.Error()})
			continue
		}

		analysisStr := raw
		_ = database.DB.Model(&database.TrafficLog{}).Where("id = ?", row.ID).Update("ai_analysis", analysisStr).Error

		reviewItem := database.AIAutoReviewItem{
			SiteID: row.SiteID, SiteDomain: row.SiteDomain, GroupKey: "manual_" + row.RayID,
			ExampleLogID: row.ID, ExampleRayID: row.RayID, Method: row.RequestMethod,
			Path: row.RequestPath, Query: row.RequestQuery, SourceIP: row.SourceIP,
			ResponseCode: row.ResponseCode, HitCount: 1, Status: "success",
			Decision: "need_review", HumanStatus: "pending", RiskScore: sug.RiskScore,
			AttackType: attackTypeCodeFromAny(sug.AttackType), ShouldBlock: sug.ShouldBlock,
			Reason: strings.TrimSpace(sug.Reason),
			EnvRiskScore: sug.EnvRiskScore, RequestRiskScore: sug.RequestRiskScore,
			ResponseRiskScore: sug.ResponseRiskScore, EnvReason: strings.TrimSpace(sug.EnvReason),
			RequestReason: strings.TrimSpace(sug.RequestReason), ResponseReason: strings.TrimSpace(sug.ResponseReason),
			BaselineDeviation: sug.BaselineDeviation, BaselineNote: strings.TrimSpace(sug.BaselineNote),
			BlockCondition: strings.TrimSpace(sug.BlockCondition),
		}

		if reviewItem.AttackType == "" {
			reviewItem.AttackType = "unknown"
		}
		if reviewItem.Reason == "" {
			reviewItem.Reason = "手动AI审查完成"
		}

		if sug.SuggestPattern != nil {
			reviewItem.SuggestPatternName = clampStr(strings.TrimSpace(sug.SuggestPattern.Name), 200)
			reviewItem.SuggestPatternType = strings.TrimSpace(sug.SuggestPattern.PatternType)
			reviewItem.SuggestPattern = strings.TrimSpace(sug.SuggestPattern.Pattern)
			reviewItem.SuggestPatternRiskLevel = strings.TrimSpace(sug.SuggestPattern.RiskLevel)
			reviewItem.SuggestPatternAttackType = attackTypeCodeFromAny(sug.SuggestPattern.AttackType)
		}

		if err := database.DB.Create(&reviewItem).Error; err != nil {
			results = append(results, item{ID: row.ID, RayID: row.RayID, Analysis: analysisStr, Error: "创建研判记录失败"})
		} else {
			results = append(results, item{ID: row.ID, RayID: row.RayID, Analysis: analysisStr, ReviewID: reviewItem.ID})
		}
	}

	c.JSON(http.StatusOK, gin.H{"data": results})
}

// callAutoReviewAIForTraffic 调用AI进行流量分析
func callAutoReviewAIForTraffic(userContent string, cfg *database.AIConfig) (*aiAutoSuggestionFull, string, error) {
	sys := `你是WAF安全研判引擎。
请严格仅输出JSON（不要输出多余文字）。

必须字段：
- risk_score(0-1): 综合风险评分
- attack_type: 攻击类型（英文code：unknown, info_disclosure, file_upload, rce, xss, resource_probing, path_traversal, ssrf, sensitive_file, generic）
- should_block(true/false): 是否建议拦截
- reason: 综合判断理由

多维度风控评分(0-1, 必须全部输出)：
- env_risk_score: 环境风控值
- request_risk_score: 请求风控值
- response_risk_score: 响应风控值
- env_reason: 环境评价简述
- request_reason: 请求评价简述
- response_reason: 响应评价简述

历史基线对比：
- baseline_deviation(0-1): 与历史正常请求的偏离度
- baseline_note: 基线对比说明

精细化拦截条件：
- block_condition: 描述应拦截的特定请求特征

可选字段：
- suggest_pattern: 包含 name/pattern_type/pattern/risk_level/attack_type`

	raw, err := callAIForChat(sys, userContent, cfg)
	if err != nil {
		return nil, "", err
	}
	text := strings.TrimSpace(raw)

	var sug aiAutoSuggestionFull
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

	return &sug, text, nil
}

type aiAutoSuggestionFull struct {
	RiskScore         float64              `json:"risk_score"`
	AttackType        string               `json:"attack_type"`
	ShouldBlock       bool                 `json:"should_block"`
	Reason            string               `json:"reason"`
	EnvRiskScore      float64              `json:"env_risk_score"`
	RequestRiskScore  float64              `json:"request_risk_score"`
	ResponseRiskScore float64              `json:"response_risk_score"`
	EnvReason         string               `json:"env_reason"`
	RequestReason     string               `json:"request_reason"`
	ResponseReason    string               `json:"response_reason"`
	BaselineDeviation float64              `json:"baseline_deviation"`
	BaselineNote      string               `json:"baseline_note"`
	BlockCondition    string               `json:"block_condition"`
	SuggestPattern    *suggestPatternField `json:"suggest_pattern"`
}

type suggestPatternField struct {
	Name        string `json:"name"`
	PatternType string `json:"pattern_type"`
	Pattern     string `json:"pattern"`
	RiskLevel   string `json:"risk_level"`
	AttackType  string `json:"attack_type"`
}

// clampStr 和 buildAutoReviewAIContent 定义在 ai_auto_review.go 中
