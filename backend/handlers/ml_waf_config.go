package handlers

import (
	"aegiswaf/database"
	"aegiswaf/waf"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"
)

// ML 服务地址
var mlServiceURL = getMLServiceURL()

func getMLServiceURL() string {
	url := os.Getenv("ML_SERVICE_URL")
	if url == "" {
		url = "http://ml-service:8000"
	}
	return url
}

// MLConfig ML配置
type MLConfig struct {
	Enabled            bool    `json:"enabled"`
	AutoTrainEnabled   bool    `json:"auto_train_enabled"`
	TrainIntervalHours int     `json:"train_interval_hours"`
	MinSamplesForTrain int     `json:"min_samples_for_train"`
	AIReviewThreshold  float64 `json:"ai_review_threshold"`
	BlockThreshold     float64 `json:"block_threshold"`
	ChallengeThreshold float64 `json:"challenge_threshold"`
	LGBWeight          float64 `json:"lgb_weight"`
	IFWeight           float64 `json:"if_weight"`
	LRWeight           float64 `json:"lr_weight"`
}

// MLModelStatus 模型状态
type MLModelStatus struct {
	LGBLoaded       bool    `json:"lgb_loaded"`
	IFLoaded        bool    `json:"if_loaded"`
	LRLoaded        bool    `json:"lr_loaded"`
	ScalerLoaded    bool    `json:"scaler_loaded"`
	ModelVersion    *string `json:"model_version"`
	LastTrainedAt   *string `json:"last_trained_at"`
	TrainingSamples int     `json:"training_samples"`
	FeatureCount    int     `json:"feature_count"`
}

// MLPredictRequest 预测请求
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
}

// MLPredictResponse 预测响应
type MLPredictResponse struct {
	RiskScore    float64            `json:"risk_score"`
	LGBScore     float64            `json:"lgb_score"`
	IFScore      float64            `json:"if_score"`
	LRScore      float64            `json:"lr_score"`
	NeedAIReview bool               `json:"need_ai_review"`
	Decision     string             `json:"decision"`
	Features     map[string]float64 `json:"features"`
}

// MLTrainResponse 训练响应
type MLTrainResponse struct {
	Success      bool                   `json:"success"`
	Message      string                 `json:"message"`
	ModelVersion *string                `json:"model_version"`
	Metrics      map[string]interface{} `json:"metrics"`
}

// HTTP 客户端
var mlHTTPClient = &http.Client{
	Timeout: 30 * time.Second,
}

// callMLService 调用 ML 服务
func callMLService(method, path string, body interface{}) ([]byte, error) {
	var reqBody io.Reader
	if body != nil {
		jsonData, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reqBody = bytes.NewBuffer(jsonData)
	}

	req, err := http.NewRequest(method, mlServiceURL+path, reqBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := mlHTTPClient.Do(req)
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

	return data, nil
}

// GetMLWAFConfig 获取 ML-WAF 配置
func GetMLWAFConfig(c *gin.Context) {
	data, err := callMLService("GET", "/config", nil)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var config MLConfig
	if err := json.Unmarshal(data, &config); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "解析响应失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"data": config})
}

// UpdateMLWAFConfig 更新 ML-WAF 配置
func UpdateMLWAFConfig(c *gin.Context) {
	var config MLConfig
	if err := c.ShouldBindJSON(&config); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	data, err := callMLService("PUT", "/config", config)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var result map[string]interface{}
	json.Unmarshal(data, &result)
	c.JSON(http.StatusOK, result)
}

// GetMLWAFStatus 获取 ML-WAF 模型状态
func GetMLWAFStatus(c *gin.Context) {
	data, err := callMLService("GET", "/status", nil)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var status MLModelStatus
	if err := json.Unmarshal(data, &status); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "解析响应失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"data": status})
}

// GetMLHealth 检查 ML 服务健康状态
func GetMLHealth(c *gin.Context) {
	data, err := callMLService("GET", "/health", nil)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"status":  "unhealthy",
			"error":   err.Error(),
			"service": mlServiceURL,
		})
		return
	}

	var result map[string]interface{}
	json.Unmarshal(data, &result)
	result["service"] = mlServiceURL
	c.JSON(http.StatusOK, result)
}

// MLPredict ML 预测（供内部调用）
func MLPredict(req *MLPredictRequest) (*MLPredictResponse, error) {
	data, err := callMLService("POST", "/predict", req)
	if err != nil {
		return nil, err
	}

	var resp MLPredictResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, err
	}

	return &resp, nil
}

// TestMLPredict 测试 ML 预测
func TestMLPredict(c *gin.Context) {
	var req MLPredictRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	resp, err := MLPredict(&req)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"data": resp})
}

// GetMLWAFConfigFromDB 从数据库获取 ML-WAF 配置
func GetMLWAFConfigFromDB(c *gin.Context) {
	var config database.MLWAFConfig
	if err := database.DB.First(&config).Error; err != nil {
		config = database.MLWAFConfig{
			Enabled:             false,
			AutoTrainEnabled:    false,
			TrainIntervalHours:  24,
			MinSamplesForTrain:  1000,
			LGBWeight:           0.5,
			IFWeight:            0.3,
			LRWeight:            0.2,
			AIReviewThreshold:   60,
			POWEasyThreshold:    20,
			POWMediumThreshold:  40,
			POWHardThreshold:    60,
			POWExtremeThreshold: 80,
			POWWhitelistMinutes: 30,
		}
		database.DB.Create(&config)
	}
	c.JSON(http.StatusOK, gin.H{"data": config})
}

// UpdateMLWAFConfigInDB 更新数据库中的 ML-WAF 配置
func UpdateMLWAFConfigInDB(c *gin.Context) {
	var req database.MLWAFConfig
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var config database.MLWAFConfig
	database.DB.First(&config)

	updates := map[string]interface{}{
		"enabled":                   req.Enabled,
		"auto_train_enabled":        req.AutoTrainEnabled,
		"train_interval_hours":      req.TrainIntervalHours,
		"min_samples_for_train":     req.MinSamplesForTrain,
		"lgb_weight":                req.LGBWeight,
		"if_weight":                 req.IFWeight,
		"lr_weight":                 req.LRWeight,
		"ai_review_threshold":       req.AIReviewThreshold,
		"dynamic_threshold_enabled": req.DynamicThresholdEnabled,
		"pow_easy_threshold":        req.POWEasyThreshold,
		"pow_medium_threshold":      req.POWMediumThreshold,
		"pow_hard_threshold":        req.POWHardThreshold,
		"pow_extreme_threshold":     req.POWExtremeThreshold,
		"pow_whitelist_minutes":     req.POWWhitelistMinutes,
		"trust_retention_days":      req.TrustRetentionDays,
		"log_retention_days":        req.LogRetentionDays,
		"max_log_count":             req.MaxLogCount,
		"dynamic_easy_min":          req.DynamicEasyMin,
		"dynamic_easy_max":          req.DynamicEasyMax,
		"dynamic_medium_min":        req.DynamicMediumMin,
		"dynamic_medium_max":        req.DynamicMediumMax,
		"dynamic_hard_min":          req.DynamicHardMin,
		"dynamic_hard_max":          req.DynamicHardMax,
		"dynamic_extreme_min":       req.DynamicExtremeMin,
		"dynamic_extreme_max":       req.DynamicExtremeMax,
	}

	if req.DynamicThresholdEnabled && !config.DynamicThresholdEnabled {
		updates["current_easy_threshold"] = req.POWEasyThreshold
		updates["current_medium_threshold"] = req.POWMediumThreshold
		updates["current_hard_threshold"] = req.POWHardThreshold
		updates["current_extreme_threshold"] = req.POWExtremeThreshold
	}

	if config.ID == 0 {
		database.DB.Create(&req)
	} else {
		database.DB.Model(&config).Updates(updates)
	}

	waf.ClearMLConfigCache()
	
	// 同步配置到 ML 服务（使用正确的字段名）
	mlConfig := MLConfig{
		Enabled:            req.Enabled,
		AutoTrainEnabled:   req.AutoTrainEnabled,
		TrainIntervalHours: req.TrainIntervalHours,
		MinSamplesForTrain: req.MinSamplesForTrain,
		AIReviewThreshold:  req.AIReviewThreshold,
		BlockThreshold:     req.POWExtremeThreshold, // 使用 extreme 阈值作为 block 阈值
		ChallengeThreshold: req.POWHardThreshold,    // 使用 hard 阈值作为 challenge 阈值
		LGBWeight:          req.LGBWeight,
		IFWeight:           req.IFWeight,
		LRWeight:           req.LRWeight,
	}
	callMLService("PUT", "/config", mlConfig)

	c.JSON(http.StatusOK, gin.H{"message": "配置已更新"})
}
