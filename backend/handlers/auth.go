package handlers

import (
	"aegiswaf/config"
	"aegiswaf/database"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

type LoginRequest struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
}

type Verify2FARequest struct {
	Username string `json:"username" binding:"required"`
	Code     string `json:"code" binding:"required"`
	Token    string `json:"token" binding:"required"`
}

type Claims struct {
	Username string `json:"username"`
	jwt.RegisteredClaims
}

func Login(c *gin.Context) {
	var req LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数错误"})
		return
	}

	// 查询管理员
	var admin database.Admin
	if err := database.DB.Where("username = ?", req.Username).First(&admin).Error; err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "用户名或密码错误"})
		return
	}

	// 验证密码
	if err := bcrypt.CompareHashAndPassword([]byte(admin.Password), []byte(req.Password)); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "用户名或密码错误"})
		return
	}

	// 如果启用了2FA
	if admin.TwoFAEnabled {
		// 生成临时token
		tempToken := generateToken(req.Username, 5*time.Minute)
		c.JSON(http.StatusOK, gin.H{
			"require_2fa": true,
			"temp_token":  tempToken,
		})
		return
	}

	// 生成JWT token
	token := generateToken(req.Username, 24*time.Hour)

	// 更新最后登录信息
	now := time.Now()
	database.DB.Model(&admin).Updates(map[string]interface{}{
		"last_login_ip":   c.ClientIP(),
		"last_login_time": &now,
	})

	c.JSON(http.StatusOK, gin.H{
		"token": token,
		"user": gin.H{
			"username":       admin.Username,
			"two_fa_enabled": admin.TwoFAEnabled,
		},
	})
}

func Verify2FA(c *gin.Context) {
	var req Verify2FARequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数错误"})
		return
	}

	// 验证临时token
	claims := &Claims{}
	token, err := jwt.ParseWithClaims(req.Token, claims, func(token *jwt.Token) (interface{}, error) {
		return []byte(config.AppConfig.Security.JWTSecret), nil
	})

	if err != nil || !token.Valid || claims.Username != req.Username {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "临时令牌无效"})
		return
	}

	// 查询管理员
	var admin database.Admin
	if err := database.DB.Where("username = ?", req.Username).First(&admin).Error; err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "用户不存在"})
		return
	}

	// 验证2FA代码
	valid := totp.Validate(req.Code, admin.TwoFASecret)
	if !valid {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "验证码错误"})
		return
	}

	// 生成正式token
	finalToken := generateToken(req.Username, 24*time.Hour)

	// 更新最后登录信息
	now := time.Now()
	database.DB.Model(&admin).Updates(map[string]interface{}{
		"last_login_ip":   c.ClientIP(),
		"last_login_time": &now,
	})

	c.JSON(http.StatusOK, gin.H{
		"token": finalToken,
		"user": gin.H{
			"username":       admin.Username,
			"two_fa_enabled": admin.TwoFAEnabled,
		},
	})
}

func generateToken(username string, duration time.Duration) string {
	claims := Claims{
		Username: username,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(duration)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, _ := token.SignedString([]byte(config.AppConfig.Security.JWTSecret))
	return tokenString
}
