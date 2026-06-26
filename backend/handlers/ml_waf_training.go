package handlers

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"aegiswaf/database"

	"github.com/gin-gonic/gin"
)

// TriggerMLTraining 触发 ML 训练（异步）
func TriggerMLTraining(c *gin.Context) {
	var req struct {
		Force bool `json:"force"`
	}
	c.ShouldBindJSON(&req)

	data, err := callMLService("POST", "/train/async", map[string]bool{"force": req.Force})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var result map[string]interface{}
	if err := json.Unmarshal(data, &result); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "解析响应失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"data": result})
}

// TriggerMLTrainingAsync 异步触发 ML 训练
func TriggerMLTrainingAsync(c *gin.Context) {
	var req struct {
		Force bool `json:"force"`
	}
	c.ShouldBindJSON(&req)

	data, err := callMLService("POST", "/train/async", map[string]bool{"force": req.Force})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var result map[string]interface{}
	json.Unmarshal(data, &result)
	c.JSON(http.StatusOK, result)
}

// GetMLTrainingStatus 获取训练状态
func GetMLTrainingStatus(c *gin.Context) {
	data, err := callMLService("GET", "/train/status", nil)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var result map[string]interface{}
	json.Unmarshal(data, &result)
	c.JSON(http.StatusOK, gin.H{"data": result})
}

// GetMLTrainingStats 获取训练数据统计
func GetMLTrainingStats(c *gin.Context) {
	data, err := callMLService("GET", "/train/stats", nil)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var result map[string]interface{}
	json.Unmarshal(data, &result)
	c.JSON(http.StatusOK, gin.H{"data": result})
}

// GetMLTrainingCharts 获取训练图表列表
func GetMLTrainingCharts(c *gin.Context) {
	data, err := callMLService("GET", "/charts", nil)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var result map[string]interface{}
	json.Unmarshal(data, &result)
	c.JSON(http.StatusOK, gin.H{"data": result})
}

// GetMLTrainingChart 获取单个训练图表
func GetMLTrainingChart(c *gin.Context) {
	chartName := c.Param("name")

	req, err := http.NewRequest("GET", mlServiceURL+"/charts/"+chartName, nil)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	resp, err := mlHTTPClient.Do(req)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		c.JSON(resp.StatusCode, gin.H{"error": "图表不存在或尚未生成"})
		return
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.Data(http.StatusOK, "image/png", data)
}

// ==================== 模型评分 API ====================

// GetModelEvaluationSamples 获取待评分的样本
func GetModelEvaluationSamples(c *gin.Context) {
	lowCount := c.DefaultQuery("low_count", "10")
	highCount := c.DefaultQuery("high_count", "10")
	threshold := c.DefaultQuery("threshold", "50")

	url := "/evaluate/samples?low_count=" + lowCount + "&high_count=" + highCount + "&threshold=" + threshold
	data, err := callMLService("GET", url, nil)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var result map[string]interface{}
	json.Unmarshal(data, &result)
	c.JSON(http.StatusOK, gin.H{"data": result})
}

// RunModelEvaluation 执行模型评分（调用 AI 研判样本）
func RunModelEvaluation(c *gin.Context) {
	var req struct {
		LowCount   int     `json:"low_count"`
		HighCount  int     `json:"high_count"`
		Threshold  float64 `json:"threshold"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		req.LowCount = 10
		req.HighCount = 10
		req.Threshold = 50
	}

	// 1. 获取待评分样本
	url := "/evaluate/samples?low_count=" + string(rune(req.LowCount+'0')) + "&high_count=" + string(rune(req.HighCount+'0')) + "&threshold=50"
	if req.LowCount > 9 || req.HighCount > 9 {
		url = "/evaluate/samples?low_count=10&high_count=10&threshold=50"
	}
	
	data, err := callMLService("GET", url, nil)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取样本失败: " + err.Error()})
		return
	}

	var samplesResp struct {
		LowScoreSamples  []map[string]interface{} `json:"low_score_samples"`
		HighScoreSamples []map[string]interface{} `json:"high_score_samples"`
	}
	if err := json.Unmarshal(data, &samplesResp); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "解析样本失败"})
		return
	}

	// 2. 获取 AI 配置
	var aiConfig database.AIConfig
	if err := database.DB.First(&aiConfig).Error; err != nil || !aiConfig.Enabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": "AI 配置未启用，请先配置 AI 研判"})
		return
	}

	// 3. 对每个样本调用 AI 研判
	allSamples := append(samplesResp.LowScoreSamples, samplesResp.HighScoreSamples...)
	results := make([]map[string]interface{}, 0, len(allSamples))

	for _, sample := range allSamples {
		// 构建 AI 研判内容
		content := buildEvaluationAIContent(sample)
		
		// 调用 AI
		aiResult, err := callAIForText(content, &aiConfig)
		
		result := map[string]interface{}{
			"id":          sample["id"],
			"ml_score":    sample["ml_score"],
			"ml_decision": sample["ml_decision"],
			"method":      sample["method"],
			"path":        sample["path"],
		}
		
		if err != nil {
			result["ai_error"] = err.Error()
			result["ai_score"] = 0.0
			result["ai_should_block"] = false
		} else {
			result["ai_score"] = aiResult.RiskScore * 100
			result["ai_should_block"] = aiResult.ShouldBlock
			result["ai_attack_type"] = aiResult.AttackType
			result["ai_reason"] = aiResult.Reason
		}
		
		results = append(results, result)
	}

	// 4. 计算评分指标
	metricsData, err := callMLService("POST", "/evaluate/calculate", results)
	if err != nil {
		// 即使计算失败也返回原始结果
		c.JSON(http.StatusOK, gin.H{
			"data": gin.H{
				"results": results,
				"error":   "计算指标失败: " + err.Error(),
			},
		})
		return
	}

	var metrics map[string]interface{}
	json.Unmarshal(metricsData, &metrics)

	c.JSON(http.StatusOK, gin.H{
		"data": gin.H{
			"results": results,
			"metrics": metrics,
		},
	})
}

// buildEvaluationAIContent 构建评分用的 AI 研判内容
func buildEvaluationAIContent(sample map[string]interface{}) string {
	method := ""
	if v, ok := sample["method"].(string); ok {
		method = v
	}
	path := ""
	if v, ok := sample["path"].(string); ok {
		path = v
	}
	queryString := ""
	if v, ok := sample["query_string"].(string); ok {
		queryString = v
	}
	headers := ""
	if v, ok := sample["request_headers"].(string); ok {
		headers = v
	}
	body := ""
	if v, ok := sample["request_body"].(string); ok {
		body = v
	}
	sourceIP := ""
	if v, ok := sample["source_ip"].(string); ok {
		sourceIP = v
	}

	content := "请分析以下 HTTP 请求是否为攻击：\n\n"
	content += "【请求信息】\n"
	content += "IP: " + sourceIP + "\n"
	content += "方法: " + method + "\n"
	content += "路径: " + path + "\n"
	if queryString != "" {
		content += "查询参数: " + queryString + "\n"
	}
	if headers != "" && headers != "{}" {
		content += "请求头: " + headers + "\n"
	}
	if body != "" {
		if len(body) > 500 {
			body = body[:500] + "..."
		}
		content += "请求体: " + body + "\n"
	}

	return content
}

// CalculateModelEvaluationMetrics 计算评分指标
func CalculateModelEvaluationMetrics(c *gin.Context) {
	var results []map[string]interface{}
	if err := c.ShouldBindJSON(&results); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的请求数据"})
		return
	}

	data, err := callMLService("POST", "/evaluate/calculate", results)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var result map[string]interface{}
	json.Unmarshal(data, &result)
	c.JSON(http.StatusOK, gin.H{"data": result})
}


// ==================== 训练历史 API ====================

// GetMLTrainingHistory 获取训练历史列表
func GetMLTrainingHistory(c *gin.Context) {
	page := 1
	pageSize := 20
	if p := c.Query("page"); p != "" {
		if v, err := strconv.Atoi(p); err == nil && v > 0 {
			page = v
		}
	}
	if ps := c.Query("page_size"); ps != "" {
		if v, err := strconv.Atoi(ps); err == nil && v > 0 && v <= 100 {
			pageSize = v
		}
	}

	var total int64
	database.DB.Model(&database.MLTrainingHistory{}).Count(&total)

	var histories []database.MLTrainingHistory
	database.DB.Order("created_at DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&histories)

	c.JSON(http.StatusOK, gin.H{
		"data": gin.H{
			"items":     histories,
			"total":     total,
			"page":      page,
			"page_size": pageSize,
		},
	})
}

// GetMLTrainingHistoryDetail 获取单个训练历史详情
func GetMLTrainingHistoryDetail(c *gin.Context) {
	id := c.Param("id")
	var history database.MLTrainingHistory
	if err := database.DB.First(&history, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "训练记录不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": history})
}

// ==================== 模型评分 API ====================

// GetMLModelEvaluations 获取模型评分列表
func GetMLModelEvaluations(c *gin.Context) {
	page := 1
	pageSize := 20
	if p := c.Query("page"); p != "" {
		if v, err := strconv.Atoi(p); err == nil && v > 0 {
			page = v
		}
	}
	if ps := c.Query("page_size"); ps != "" {
		if v, err := strconv.Atoi(ps); err == nil && v > 0 && v <= 100 {
			pageSize = v
		}
	}

	var total int64
	database.DB.Model(&database.MLModelEvaluation{}).Count(&total)

	var evaluations []database.MLModelEvaluation
	database.DB.Order("created_at DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&evaluations)

	c.JSON(http.StatusOK, gin.H{
		"data": gin.H{
			"items":     evaluations,
			"total":     total,
			"page":      page,
			"page_size": pageSize,
		},
	})
}

// GetMLModelEvaluationDetail 获取单个评分详情
func GetMLModelEvaluationDetail(c *gin.Context) {
	id := c.Param("id")
	var evaluation database.MLModelEvaluation
	if err := database.DB.First(&evaluation, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "评分记录不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": evaluation})
}

// GetLatestModelEvaluation 获取最新的模型评分
func GetLatestModelEvaluation(c *gin.Context) {
	var evaluation database.MLModelEvaluation
	if err := database.DB.Order("created_at DESC").First(&evaluation).Error; err != nil {
		c.JSON(http.StatusOK, gin.H{"data": nil})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": evaluation})
}
