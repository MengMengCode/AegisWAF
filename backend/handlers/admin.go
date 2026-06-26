package handlers

import (
	"aegiswaf/database"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

// ==================== 管理员设置 ====================

// GetAdminInfo 获取管理员信息
func GetAdminInfo(c *gin.Context) {
	username := c.GetString("username")
	var admin database.Admin
	if err := database.DB.Where("username = ?", username).First(&admin).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": gin.H{
		"username":        admin.Username,
		"two_fa_enabled":  admin.TwoFAEnabled,
		"last_login_ip":   admin.LastLoginIP,
		"last_login_time": admin.LastLoginTime,
	}})
}

// ChangePassword 修改密码
func ChangePassword(c *gin.Context) {
	username := c.GetString("username")
	var req struct {
		OldPassword string `json:"old_password" binding:"required"`
		NewPassword string `json:"new_password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var admin database.Admin
	if err := database.DB.Where("username = ?", username).First(&admin).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在"})
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(admin.Password), []byte(req.OldPassword)); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "旧密码错误"})
		return
	}

	hashedPassword, _ := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	admin.Password = string(hashedPassword)
	database.DB.Save(&admin)
	c.JSON(http.StatusOK, gin.H{"message": "密码修改成功"})
}

// Enable2FA 启用2FA
func Enable2FA(c *gin.Context) {
	username := c.GetString("username")
	var admin database.Admin
	if err := database.DB.Where("username = ?", username).First(&admin).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在"})
		return
	}
	key, _ := totp.Generate(totp.GenerateOpts{
		Issuer:      "AegisWAF",
		AccountName: username,
	})
	admin.TwoFASecret = key.Secret()
	admin.TwoFAEnabled = true
	database.DB.Save(&admin)
	c.JSON(http.StatusOK, gin.H{"secret": key.Secret(), "qr_url": key.URL()})
}

// Disable2FA 禁用2FA
func Disable2FA(c *gin.Context) {
	username := c.GetString("username")
	var admin database.Admin
	if err := database.DB.Where("username = ?", username).First(&admin).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在"})
		return
	}
	admin.TwoFAEnabled = false
	admin.TwoFASecret = ""
	database.DB.Save(&admin)
	c.JSON(http.StatusOK, gin.H{"message": "2FA已禁用"})
}

// ChangeUsername 修改用户名
func ChangeUsername(c *gin.Context) {
	currentUsername := c.GetString("username")
	var req struct {
		NewUsername string `json:"new_username" binding:"required"`
		Password    string `json:"password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var admin database.Admin
	if err := database.DB.Where("username = ?", currentUsername).First(&admin).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在"})
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(admin.Password), []byte(req.Password)); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "密码验证失败"})
		return
	}

	newUsername := strings.TrimSpace(req.NewUsername)
	if newUsername == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "用户名不能为空"})
		return
	}
	if newUsername == currentUsername {
		c.JSON(http.StatusBadRequest, gin.H{"error": "新用户名与当前用户名相同"})
		return
	}

	var existingAdmin database.Admin
	if err := database.DB.Where("username = ?", newUsername).First(&existingAdmin).Error; err == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "用户名已存在"})
		return
	}

	admin.Username = newUsername
	if err := database.DB.Save(&admin).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "修改用户名失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "用户名修改成功"})
}

// ClearLogs 清除日志（仅删除D+2之前的数据）
func ClearLogs(c *gin.Context) {
	currentUsername := c.GetString("username")
	var req struct {
		Password string   `json:"password" binding:"required"`
		TOTPCode string   `json:"totp_code"`
		LogTypes []string `json:"log_types" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var admin database.Admin
	if err := database.DB.Where("username = ?", currentUsername).First(&admin).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在"})
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(admin.Password), []byte(req.Password)); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "密码验证失败"})
		return
	}
	if admin.TwoFAEnabled {
		if req.TOTPCode == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "请输入2FA验证码"})
			return
		}
		if !totp.Validate(req.TOTPCode, admin.TwoFASecret) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "2FA验证码错误"})
			return
		}
	}

	cutoffTime := time.Now().AddDate(0, 0, -2)
	deletedCounts := make(map[string]int64)

	for _, logType := range req.LogTypes {
		switch logType {
		case "traffic":
			result := database.DB.Where("created_at < ?", cutoffTime).Delete(&database.TrafficLog{})
			deletedCounts["traffic"] = result.RowsAffected
		case "attack":
			result := database.DB.Where("created_at < ?", cutoffTime).Delete(&database.AttackLog{})
			deletedCounts["attack"] = result.RowsAffected
		case "ai_review":
			result := database.DB.Where("created_at < ?", cutoffTime).Delete(&database.AIAutoReviewItem{})
			deletedCounts["ai_review"] = result.RowsAffected
		case "ai_profile":
			result := database.DB.Where("created_at < ?", cutoffTime).Delete(&database.AttackerProfile{})
			deletedCounts["ai_profile"] = result.RowsAffected
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"message":        "日志清除成功",
		"deleted_counts": deletedCounts,
		"cutoff_time":    cutoffTime.Format(time.RFC3339),
	})
}
