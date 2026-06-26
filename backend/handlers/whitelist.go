package handlers

import (
	"aegiswaf/database"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

// ==================== 白名单规则管理 ====================

// GetWhitelistRules 获取白名单规则列表
func GetWhitelistRules(c *gin.Context) {
	var rules []database.WhitelistRule
	database.DB.Order("created_at DESC").Find(&rules)
	c.JSON(http.StatusOK, gin.H{"data": rules})
}

// CreateWhitelistRule 创建白名单规则
func CreateWhitelistRule(c *gin.Context) {
	var rule database.WhitelistRule
	if err := c.ShouldBindJSON(&rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	rule.Enabled = true
	if err := database.DB.Create(&rule).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建规则失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rule})
}

// GetWhitelistRule 获取单个白名单规则
func GetWhitelistRule(c *gin.Context) {
	id := c.Param("id")
	var rule database.WhitelistRule
	if err := database.DB.First(&rule, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "规则不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": rule})
}

// UpdateWhitelistRule 更新白名单规则
func UpdateWhitelistRule(c *gin.Context) {
	id := c.Param("id")
	var rule database.WhitelistRule
	if err := database.DB.First(&rule, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "规则不存在"})
		return
	}
	if err := c.ShouldBindJSON(&rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	database.DB.Save(&rule)
	c.JSON(http.StatusOK, gin.H{"data": rule})
}

// DeleteWhitelistRule 删除白名单规则
func DeleteWhitelistRule(c *gin.Context) {
	id := c.Param("id")
	ruleID, _ := strconv.ParseUint(id, 10, 32)
	if ruleID > 0 {
		_ = database.DB.Model(&database.AIAutoReviewItem{}).Where("whitelist_rule_id = ?", ruleID).Update("whitelist_rule_id", nil).Error
	}
	if err := database.DB.Delete(&database.WhitelistRule{}, id).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除规则失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
}

// ToggleWhitelistRule 切换白名单规则启用状态
func ToggleWhitelistRule(c *gin.Context) {
	id := c.Param("id")
	var rule database.WhitelistRule
	if err := database.DB.First(&rule, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "规则不存在"})
		return
	}
	rule.Enabled = !rule.Enabled
	database.DB.Save(&rule)
	if !rule.Enabled {
		_ = database.DB.Model(&database.AIAutoReviewItem{}).Where("whitelist_rule_id = ?", rule.ID).Update("whitelist_rule_id", nil).Error
	}
	c.JSON(http.StatusOK, gin.H{"data": rule})
}

// ==================== 全局白名单 ====================

// GetGlobalWhitelist 获取全局白名单
func GetGlobalWhitelist(c *gin.Context) {
	var whitelist []database.WhitelistIP
	database.DB.Where("site_id = 0").Find(&whitelist)
	c.JSON(http.StatusOK, gin.H{"data": whitelist})
}

// AddGlobalWhitelist 添加全局白名单
func AddGlobalWhitelist(c *gin.Context) {
	var whitelist database.WhitelistIP
	if err := c.ShouldBindJSON(&whitelist); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	whitelist.SiteID = 0
	whitelist.IP = strings.TrimSpace(whitelist.IP)
	whitelist.CIDR = strings.TrimSpace(whitelist.CIDR)
	whitelist.Comment = strings.TrimSpace(whitelist.Comment)
	if whitelist.IP == "" && whitelist.CIDR != "" {
		whitelist.IP = whitelist.CIDR
	}
	if whitelist.IP == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ip 或 cidr 至少填写一个"})
		return
	}
	if err := database.DB.Create(&whitelist).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "添加白名单失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": whitelist})
}

// DeleteGlobalWhitelist 删除全局白名单
func DeleteGlobalWhitelist(c *gin.Context) {
	id := c.Param("id")
	if err := database.DB.Where("site_id = 0").Delete(&database.WhitelistIP{}, id).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除白名单失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
}
