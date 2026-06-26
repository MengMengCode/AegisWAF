package handlers

import (
	"aegiswaf/database"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// ==================== AI配置管理 ====================

// maskAPIKey 对API密钥进行脱敏处理
func maskAPIKey(key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return ""
	}
	if len(key) <= 8 {
		return "***"
	}
	return key[:4] + "***" + key[len(key)-4:]
}

// GetAIConfig 获取AI配置
func GetAIConfig(c *gin.Context) {
	var config database.AIConfig
	if err := database.DB.First(&config).Error; err != nil {
		config = database.AIConfig{
			Enabled:           false,
			SecurityThreshold: 0.7,
			AutoBlock:         true,
			AutoAddPattern:    true,
			PresetPrompts:     "",
		}
		database.DB.Create(&config)
	}
	maskedKey := maskAPIKey(config.APIKey)
	c.JSON(http.StatusOK, gin.H{"data": gin.H{
		"id": config.ID, "enabled": config.Enabled, "api_endpoint": config.APIEndpoint,
		"api_key": maskedKey, "api_key_set": config.APIKey != "", "model": config.Model,
		"security_threshold": config.SecurityThreshold, "auto_block": config.AutoBlock,
		"auto_add_pattern": config.AutoAddPattern, "preset_prompts": config.PresetPrompts,
	}})
}

// UpdateAIConfig 更新AI配置
func UpdateAIConfig(c *gin.Context) {
	var existing database.AIConfig
	if err := database.DB.First(&existing).Error; err != nil {
		existing = database.AIConfig{
			Enabled: false, SecurityThreshold: 0.7, AutoBlock: true, AutoAddPattern: true,
			PresetPrompts: database.DefaultAIPresetPrompts(),
		}
		_ = database.DB.Create(&existing).Error
	}

	var req database.AIConfig
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	next := existing
	next.Enabled = req.Enabled
	newKey := strings.TrimSpace(req.APIKey)
	if newKey == "" || strings.Contains(newKey, "***") {
		next.APIKey = existing.APIKey
	} else {
		next.APIKey = newKey
	}
	next.APIEndpoint = strings.TrimSpace(req.APIEndpoint)
	next.Model = strings.TrimSpace(req.Model)
	if next.Model == "" {
		next.Model = "gpt-3.5-turbo"
	}
	st := req.SecurityThreshold
	if st < 0 {
		st = 0
	}
	if st > 1 {
		st = 1
	}
	next.SecurityThreshold = st
	next.AutoBlock = req.AutoBlock
	next.AutoAddPattern = req.AutoAddPattern
	next.PresetPrompts = req.PresetPrompts

	if next.Enabled {
		if strings.TrimSpace(next.APIEndpoint) == "" || strings.TrimSpace(next.APIKey) == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "未配置API，禁止开启研判"})
			return
		}
	}

	needTest := false
	if strings.TrimSpace(next.APIEndpoint) != "" && strings.TrimSpace(next.APIKey) != "" {
		if next.Enabled && !existing.Enabled {
			needTest = true
		}
		if strings.TrimSpace(next.APIEndpoint) != strings.TrimSpace(existing.APIEndpoint) {
			needTest = true
		}
		if strings.TrimSpace(next.APIKey) != strings.TrimSpace(existing.APIKey) {
			needTest = true
		}
		if strings.TrimSpace(next.Model) != strings.TrimSpace(existing.Model) {
			needTest = true
		}
	}

	if needTest {
		testCfg := next
		testCfg.PresetPrompts = ""
		_, err := callAIForChat("你是连通性测试，请回复任意非空内容。", "ping", &testCfg)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "API测试失败", "detail": err.Error()})
			return
		}
	}

	if err := database.DB.Save(&next).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存失败", "detail": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": next})
}

// PatchAIConfig 部分更新AI配置
func PatchAIConfig(c *gin.Context) {
	var existing database.AIConfig
	if err := database.DB.First(&existing).Error; err != nil {
		existing = database.AIConfig{
			Enabled: false, SecurityThreshold: 0.7, AutoBlock: true, AutoAddPattern: true,
			PresetPrompts: database.DefaultAIPresetPrompts(),
		}
		_ = database.DB.Create(&existing).Error
	}

	var req map[string]interface{}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if v, ok := req["security_threshold"]; ok {
		if f, ok := v.(float64); ok {
			if f < 0 {
				f = 0
			}
			if f > 1 {
				f = 1
			}
			existing.SecurityThreshold = f
		}
	}
	if v, ok := req["preset_prompts"]; ok {
		if s, ok := v.(string); ok {
			existing.PresetPrompts = s
		}
	}
	if v, ok := req["auto_block"]; ok {
		if b, ok := v.(bool); ok {
			existing.AutoBlock = b
		}
	}
	if v, ok := req["auto_add_pattern"]; ok {
		if b, ok := v.(bool); ok {
			existing.AutoAddPattern = b
		}
	}
	if v, ok := req["enabled"]; ok {
		if b, ok := v.(bool); ok {
			if b && (strings.TrimSpace(existing.APIEndpoint) == "" || strings.TrimSpace(existing.APIKey) == "") {
				c.JSON(http.StatusBadRequest, gin.H{"error": "未配置API，禁止开启研判"})
				return
			}
			existing.Enabled = b
		}
	}

	if err := database.DB.Save(&existing).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存失败", "detail": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"data": gin.H{
		"id": existing.ID, "enabled": existing.Enabled, "api_endpoint": existing.APIEndpoint,
		"api_key": maskAPIKey(existing.APIKey), "api_key_set": existing.APIKey != "",
		"model": existing.Model, "security_threshold": existing.SecurityThreshold,
		"auto_block": existing.AutoBlock, "auto_add_pattern": existing.AutoAddPattern,
		"preset_prompts": existing.PresetPrompts,
	}})
}

func normalizeModelsEndpoints(apiEndpoint string) []string {
	ep := strings.TrimSpace(apiEndpoint)
	ep = strings.TrimRight(ep, "/")
	if ep == "" {
		return nil
	}
	if strings.Contains(ep, "/chat/completions") {
		return []string{strings.Replace(ep, "/chat/completions", "/models", 1)}
	}
	if strings.HasSuffix(ep, "/models") {
		return []string{ep}
	}
	if strings.HasSuffix(ep, "/v1") || strings.Contains(ep, "/v1/") {
		return []string{ep + "/models"}
	}
	return []string{ep + "/v1/models", ep + "/models"}
}

// ListAIModels 拉取模型列表
func ListAIModels(c *gin.Context) {
	var req struct {
		APIEndpoint string `json:"api_endpoint"`
		APIKey      string `json:"api_key"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	apiEndpoint := strings.TrimSpace(req.APIEndpoint)
	apiKey := strings.TrimSpace(req.APIKey)

	if apiKey == "" || strings.Contains(apiKey, "***") {
		var config database.AIConfig
		if err := database.DB.First(&config).Error; err == nil {
			if apiEndpoint == "" {
				apiEndpoint = strings.TrimSpace(config.APIEndpoint)
			}
			apiKey = strings.TrimSpace(config.APIKey)
		}
	}

	candidates := normalizeModelsEndpoints(apiEndpoint)
	if len(candidates) == 0 || apiKey == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "API配置不完整"})
		return
	}

	client := &http.Client{Timeout: 15 * time.Second}
	var lastErr error
	var parsed map[string]any
	for _, endpoint := range candidates {
		httpReq, err := http.NewRequest("GET", endpoint, nil)
		if err != nil {
			lastErr = err
			continue
		}
		httpReq.Header.Set("Authorization", "Bearer "+apiKey)
		httpReq.Header.Set("Accept", "application/json")

		resp, err := client.Do(httpReq)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", endpoint, err)
			continue
		}
		respBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("%s: http %d: %s", endpoint, resp.StatusCode, string(respBytes))
			continue
		}

		var obj map[string]any
		if err := json.Unmarshal(respBytes, &obj); err != nil {
			lastErr = fmt.Errorf("%s: %w", endpoint, err)
			continue
		}
		parsed = obj
		lastErr = nil
		break
	}
	if lastErr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "获取模型失败", "detail": lastErr.Error()})
		return
	}

	idsSet := map[string]bool{}
	addID := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" {
			idsSet[s] = true
		}
	}

	if v, ok := parsed["data"]; ok {
		if arr, ok := v.([]any); ok {
			for _, it := range arr {
				switch x := it.(type) {
				case map[string]any:
					if idv, ok := x["id"]; ok {
						if s, ok := idv.(string); ok {
							addID(s)
						}
					}
				case string:
					addID(x)
				}
			}
		}
	}
	if v, ok := parsed["models"]; ok {
		if arr, ok := v.([]any); ok {
			for _, it := range arr {
				switch x := it.(type) {
				case map[string]any:
					if idv, ok := x["id"]; ok {
						if s, ok := idv.(string); ok {
							addID(s)
						}
					}
				case string:
					addID(x)
				}
			}
		}
	}

	ids := make([]string, 0, len(idsSet))
	for id := range idsSet {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "未获取到任何模型"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"data": gin.H{"models": ids}})
}

// AnalyzeWithAI AI分析请求
func AnalyzeWithAI(c *gin.Context) {
	var req struct {
		Content string `json:"content" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var aiConfig database.AIConfig
	if err := database.DB.First(&aiConfig).Error; err != nil || !aiConfig.Enabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": "AI研判未启用"})
		return
	}
	if strings.TrimSpace(aiConfig.APIEndpoint) == "" || strings.TrimSpace(aiConfig.APIKey) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "AI配置不完整"})
		return
	}

	result, err := callAIForText(req.Content, &aiConfig)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "AI分析失败", "detail": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"data": result})
}
