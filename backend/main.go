package main

import (
	"aegiswaf/config"
	"aegiswaf/database"
	"aegiswaf/geoip"
	"aegiswaf/handlers"
	"aegiswaf/proxy"
	"aegiswaf/routes"
	"aegiswaf/waf"
	"context"
	"log"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

func main() {
	// 加载配置
	config.LoadConfig()

	// 初始化数据库
	database.InitDB()
	database.InitRedis()

	// 自动迁移数据库
	database.AutoMigrate()

	// 初始化系统种子数据（默认管理员、默认AI配置）
	database.EnsureSeedData()

	// 日志保留清理任务（由系统设置控制，0=无限）
	go database.StartRetentionCleaner(context.Background())

	// GeoIP 数据库自动更新（由后台系统设置控制）
	geoip.StartAutoUpdater()

	// 启动WAF代理服务器(80/443端口)
	go proxy.StartWAFProxy()

	// ACME 证书自动续期（到期前 7 天，HTTP-01 可自动续）
	go proxy.StartCertificateAutoRenewer(context.Background())

	// AI 自动研判（由系统设置 + AI配置控制）
	go handlers.StartAIAutoReviewWorker(context.Background())

	// ML 检测日志自动 AI 审查（超过 AI 审判阈值的请求自动提交 AI 分析）
	go handlers.StartMLDetectionAutoReviewWorker(context.Background())

	// 动态 POW 阈值调整器（根据攻击情况自动调整挑战难度阈值）
	waf.StartDynamicThresholdAdjuster()

	// 创建管理API服务器
	gin.SetMode(gin.ReleaseMode)
	r := gin.Default()

	// CORS中间件
	r.Use(corsMiddleware())

	// 注册路由
	routes.SetupRoutes(r)

	// 启动管理API服务器(默认9879端口)
	port := ""
	if config.AppConfig != nil {
		port = config.AppConfig.Server.AdminPort
	}
	if port == "" {
		port = "9879"
	}

	log.Printf("AegisWAF 管理API启动在端口: %s", port)
	log.Printf("WAF代理服务已启动在端口: 80 (HTTP) 和 443 (HTTPS)")

	server := &http.Server{
		Addr:           ":" + port,
		Handler:        r,
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   10 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}

	if err := server.ListenAndServe(); err != nil {
		log.Fatal("启动管理API服务器失败:", err)
	}
}

func corsMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Writer.Header().Set("Access-Control-Allow-Origin", "*")
		c.Writer.Header().Set("Access-Control-Allow-Credentials", "true")
		c.Writer.Header().Set("Access-Control-Allow-Headers", "Content-Type, Content-Length, Accept-Encoding, X-CSRF-Token, Authorization, accept, origin, Cache-Control, X-Requested-With")
		c.Writer.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS, GET, PUT, DELETE")

		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(204)
			return
		}

		c.Next()
	}
}
