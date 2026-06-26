package middleware

import (
	"aegiswaf/config"
	"aegiswaf/database"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	Username string `json:"username"`
	jwt.RegisteredClaims
}

func AuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "未提供认证令牌"})
			c.Abort()
			return
		}

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || parts[0] != "Bearer" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "认证令牌格式错误"})
			c.Abort()
			return
		}

		tokenString := parts[1]
		claims := &Claims{}

		token, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (interface{}, error) {
			return []byte(config.AppConfig.Security.JWTSecret), nil
		})

		if err != nil || !token.Valid {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "认证令牌无效"})
			c.Abort()
			return
		}

		c.Set("username", claims.Username)
		c.Next()
	}
}

// PublicAPIGuard 用于可选关闭默认 /api 入口。
// 当 system setting public_api_enabled=false 时，/api 下的路由统一返回 404。
func PublicAPIGuard() gin.HandlerFunc {
	return func(c *gin.Context) {
		val, ok := database.GetSetting("public_api_enabled")
		if ok {
			enabled := strings.EqualFold(strings.TrimSpace(val), "true")
			if !enabled {
				c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
				c.Abort()
				return
			}
		}
		c.Next()
	}
}

// SecureEntryGuard 安全入口守卫中间件
// 当 secure_entry_enabled=true 时，保护前端页面访问
// 用户必须通过安全入口路径访问才能看到登录页面
// API 请求不受此限制
func SecureEntryGuard() gin.HandlerFunc {
	return func(c *gin.Context) {
		requestPath := c.Request.URL.Path

		// API 请求、静态资源、健康检查不受安全入口限制
		if strings.Contains(requestPath, "/api") ||
			strings.HasPrefix(requestPath, "/assets/") ||
			requestPath == "/favicon.ico" ||
			requestPath == "/favicon.svg" ||
			requestPath == "/health" {
			c.Next()
			return
		}

		// 检查是否启用安全入口
		enabledVal, ok := database.GetSetting("secure_entry_enabled")
		if !ok || !strings.EqualFold(strings.TrimSpace(enabledVal), "true") {
			c.Next()
			return
		}

		// 获取安全入口路径
		securePathVal, ok := database.GetSetting("secure_entry_path")
		securePath := ""
		if ok {
			securePath = strings.TrimSpace(securePathVal)
		}

		// 如果安全入口路径为空，不阻止（避免锁死）
		if securePath == "" {
			c.Next()
			return
		}

		if !strings.HasPrefix(securePath, "/") {
			securePath = "/" + securePath
		}
		securePath = strings.TrimRight(securePath, "/")

		// Cookie 名称
		cookieName := "aegis_entry_token"
		// 简单的验证token（基于安全路径的hash）
		expectedToken := generateEntryToken(securePath)

		// 检查是否通过安全入口路径访问
		if strings.HasPrefix(requestPath, securePath+"/") || requestPath == securePath {
			// 用户正在通过安全入口访问，设置 cookie 并重定向到根路径
			c.SetCookie(cookieName, expectedToken, 86400*7, "/", "", false, true) // 7天有效
			c.Redirect(http.StatusFound, "/")
			c.Abort()
			return
		}

		// 检查是否已有有效的入口 cookie
		token, err := c.Cookie(cookieName)
		if err == nil && token == expectedToken {
			// 已通过安全入口验证，放行
			c.Next()
			return
		}

		// 未通过安全入口，返回友好的提示页面
		c.Header("Content-Type", "text/html; charset=utf-8")
		c.String(http.StatusForbidden, secureEntryBlockedPage)
		c.Abort()
	}
}

// secureEntryBlockedPage 安全入口拦截提示页面
const secureEntryBlockedPage = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>Access Denied | 403 Forbidden</title>
	<style>
		:root {
			--primary-color: #d93025;
			--text-main: #202124;
			--text-sub: #5f6368;
			--bg-color: #ffffff;
		}

		@media (prefers-color-scheme: dark) {
			:root {
				--primary-color: #e8eaed;
				--text-main: #e8eaed;
				--text-sub: #9aa0a6;
				--bg-color: #202124;
			}
		}

		* {
			margin: 0;
			padding: 0;
			box-sizing: border-box;
		}

		body {
			font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
			background-color: var(--bg-color);
			color: var(--text-main);
			height: 100vh;
			position: relative;
			overflow: hidden;
			display: flex;
			flex-direction: column;
			justify-content: center;
			align-items: center;
			text-align: center;
			padding: 20px;
		}

		.bg-logo {
			position: fixed;
			inset: 0;
			display: flex;
			align-items: center;
			justify-content: center;
			pointer-events: none;
			z-index: 0;
		}

		.bg-logo svg {
			width: min(760px, 92vw);
			height: auto;
			opacity: 0.06;
			color: var(--text-main);
		}

		.content-wrapper {
			max-width: 500px;
			width: 100%;
			position: relative;
			z-index: 1;
		}

		.icon {
			width: 64px;
			height: 64px;
			margin-bottom: 24px;
			fill: var(--primary-color);
		}

		h1 {
			font-size: 28px;
			font-weight: 500;
			margin-bottom: 16px;
			letter-spacing: -0.5px;
		}

		p {
			color: var(--text-sub);
			font-size: 16px;
			line-height: 1.6;
			margin-bottom: 32px;
		}

		.footer {
			margin-top: 40px;
			font-size: 12px;
			color: var(--text-sub);
			opacity: 0.6;
		}
	</style>
</head>
<body>
	<div class="bg-logo" aria-hidden="true">
		<svg viewBox="0 0 1024 1024" version="1.1" xmlns="http://www.w3.org/2000/svg">
			<path d="M512 0l438.857143 256v512L512 1024l-438.857143-256v-512L512 0z m0 89.526857L146.285714 302.884571v418.157715l365.714286 213.284571 365.714286-213.357714V302.957714L512 89.526857z m237.860571 244.443429l36.278858 63.488L548.571429 533.211429V804.571429h-73.142858V533.138286L237.860571 397.458286l36.278858-63.488L512 469.796571l237.860571-135.826285z" fill="currentColor"/>
		</svg>
	</div>

	<div class="content-wrapper">
		<svg class="icon" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
			<path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z"/>
		</svg>

		<h1>Access Denied</h1>
        
		<p>
			面板已开启安全入口保护。<br>
			请使用正确的安全入口路径访问。
		</p>

		<div class="footer">
			Secured by AegisWAF
		</div>
	</div>
</body>
</html>`

// generateEntryToken 生成入口验证token
func generateEntryToken(securePath string) string {
	// 简单的token生成，结合安全路径和JWT密钥
	data := securePath + config.AppConfig.Security.JWTSecret
	// 简单hash
	var hash uint32 = 0
	for _, c := range data {
		hash = hash*31 + uint32(c)
	}
	return fmt.Sprintf("%x", hash)
}
