package handlers

import (
	"aegiswaf/database"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// ==================== 规则库管理 ====================

// GetRuleSets 获取规则库列表
func GetRuleSets(c *gin.Context) {
	var ruleSets []database.RuleSet
	database.DB.Order("id ASC").Find(&ruleSets)

	for i := range ruleSets {
		var count int64
		database.DB.Model(&database.AttackPattern{}).Where("ruleset_id = ?", ruleSets[i].ID).Count(&count)
		ruleSets[i].RuleCount = int(count)
	}

	c.JSON(http.StatusOK, gin.H{"data": ruleSets})
}

// GetRuleSet 获取单个规则库
func GetRuleSet(c *gin.Context) {
	id := c.Param("id")
	var ruleSet database.RuleSet
	if err := database.DB.First(&ruleSet, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "规则库不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": ruleSet})
}

// CreateRuleSet 创建规则库
func CreateRuleSet(c *gin.Context) {
	var ruleSet database.RuleSet
	if err := c.ShouldBindJSON(&ruleSet); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	ruleSet.Type = "custom"
	ruleSet.Editable = true
	if err := database.DB.Create(&ruleSet).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建规则库失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": ruleSet})
}

// UpdateRuleSet 更新规则库
func UpdateRuleSet(c *gin.Context) {
	id := c.Param("id")
	var ruleSet database.RuleSet
	if err := database.DB.First(&ruleSet, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "规则库不存在"})
		return
	}

	var req struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
		Enabled     *bool   `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "规则库名称不能为空"})
			return
		}
		ruleSet.Name = name
	}
	if req.Description != nil {
		ruleSet.Description = strings.TrimSpace(*req.Description)
	}
	if req.Enabled != nil {
		ruleSet.Enabled = *req.Enabled
	}

	database.DB.Save(&ruleSet)
	c.JSON(http.StatusOK, gin.H{"data": ruleSet})
}

// DeleteRuleSet 删除规则库
func DeleteRuleSet(c *gin.Context) {
	id := c.Param("id")
	var ruleSet database.RuleSet
	if err := database.DB.First(&ruleSet, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "规则库不存在"})
		return
	}

	if ruleSet.ID == 1 || strings.EqualFold(strings.TrimSpace(ruleSet.Source), "AI") || strings.Contains(ruleSet.Name, "AI规则") {
		c.JSON(http.StatusForbidden, gin.H{"error": "AI规则库不可删除"})
		return
	}

	database.DB.Unscoped().Where("ruleset_id = ?", id).Delete(&database.AttackPattern{})
	database.DB.Unscoped().Delete(&ruleSet)
	c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
}

// ToggleRuleSet 切换规则库启用状态
func ToggleRuleSet(c *gin.Context) {
	id := c.Param("id")
	var ruleSet database.RuleSet
	if err := database.DB.First(&ruleSet, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "规则库不存在"})
		return
	}
	ruleSet.Enabled = !ruleSet.Enabled
	database.DB.Save(&ruleSet)
	c.JSON(http.StatusOK, gin.H{"data": ruleSet})
}

// GetPatternsByRuleSet 获取指定规则库下的规则
func GetPatternsByRuleSet(c *gin.Context) {
	rulesetID := c.Param("id")
	var patterns []database.AttackPattern
	database.DB.Where("ruleset_id = ?", rulesetID).Order("created_at DESC").Find(&patterns)
	c.JSON(http.StatusOK, gin.H{"data": patterns})
}
