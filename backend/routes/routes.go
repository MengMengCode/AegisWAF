package routes

import (
	"aegiswaf/handlers"
	"aegiswaf/middleware"
	"strings"

	"github.com/gin-gonic/gin"
)

func SetupRoutes(r *gin.Engine) {
	// 健康检查（不受任何限制）
	r.GET("/health", func(c *gin.Context) {
		c.JSON(200, gin.H{"status": "ok"})
	})

	// 静态文件服务（不受安全入口限制）
	// 优先使用相对路径 ./dist（Docker 部署），否则使用绝对路径
	frontendDist := "./dist"
	r.Static("/assets", frontendDist+"/assets")
	r.StaticFile("/favicon.ico", frontendDist+"/favicon.ico")
	r.StaticFile("/favicon.svg", frontendDist+"/favicon.svg")

	// API 路由（不受安全入口限制，只受 PublicAPIGuard 保护）
	defaultAPI := r.Group("/api")
	defaultAPI.Use(middleware.PublicAPIGuard())
	registerAPIRoutes(defaultAPI)

	// 管理 API（固定使用 /admin/api，不受 ADMIN_PATH 影响）
	adminAPI := r.Group("/admin/api")
	registerAPIRoutes(adminAPI)

	// 安全入口守卫 - 保护前端页面访问
	r.Use(middleware.SecureEntryGuard())

	// SPA 路由处理（受安全入口保护）
	r.NoRoute(func(c *gin.Context) {
		path := c.Request.URL.Path

		// 如果是 API 请求路径但未匹配到路由，返回 404
		if strings.Contains(path, "/api/") || strings.HasSuffix(path, "/api") {
			c.JSON(404, gin.H{"error": "Not Found"})
			return
		}

		// 其他请求返回 index.html，由前端路由处理
		c.File(frontendDist + "/index.html")
	})
}

func registerAPIRoutes(api *gin.RouterGroup) {
	// 认证相关（无需登录）
	auth := api.Group("/auth")
	{
		auth.POST("/login", handlers.Login)
		auth.POST("/verify-2fa", handlers.Verify2FA)
	}

	// 需要认证的API
	protected := api.Group("")
	protected.Use(middleware.AuthMiddleware())
	{
		// 站点管理
		sites := protected.Group("/sites")
		{
			sites.GET("", handlers.GetSites)
			sites.POST("", handlers.CreateSite)
			sites.GET("/:id", handlers.GetSite)
			sites.GET("/:id/cert-info", handlers.GetSiteCertInfo)
			sites.GET("/:id/certificates", handlers.GetSiteCertificates)
			sites.POST("/:id/certificates/acme", handlers.CreateSiteCertificateACME)
			sites.POST("/:id/certificates/:cid/acme/dns/confirm", handlers.ConfirmSiteCertificateACMEDNS)
			sites.POST("/:id/certificates/:cid/renew", handlers.RenewSiteCertificate)
			sites.POST("/:id/certificates/manual", handlers.CreateSiteCertificateManual)
			sites.DELETE("/:id/certificates/:cid", handlers.DeleteSiteCertificate)
			sites.PUT("/:id", handlers.UpdateSite)
			sites.DELETE("/:id", handlers.DeleteSite)
			sites.POST("/:id/ssl", handlers.ApplySSL)
			sites.GET("/:id/whitelist", handlers.GetSiteWhitelist)
			sites.POST("/:id/whitelist", handlers.AddSiteWhitelist)
			sites.DELETE("/:id/whitelist/:wid", handlers.DeleteSiteWhitelist)
		}

		// SSL 证书管理（全局）
		certs := protected.Group("/certificates")
		{
			certs.GET("", handlers.GetAllCertificates)
			certs.GET("/:id", handlers.GetCertificateDetail)
			certs.POST("/inspect", handlers.InspectManualCertificate)
		}

		// 攻击日志
		logs := protected.Group("/logs")
		{
			logs.GET("", handlers.GetAttackLogs)
			logs.GET("/:id", handlers.GetAttackLog)
			logs.GET("/stats", handlers.GetAttackStats)
			logs.POST("/:id/add-pattern", handlers.AddPatternFromLog)
		}

		// 流量审查
		traffic := protected.Group("/traffic-logs")
		{
			traffic.GET("", handlers.GetTrafficLogs)
			traffic.GET("/:id", handlers.GetTrafficLog)
			traffic.POST("/ai-review", handlers.ReviewTrafficLogsWithAI)
		}

		// 攻击特征（简化版，无规则库概念）
		patterns := protected.Group("/patterns")
		{
			patterns.GET("", handlers.GetPatterns)
			patterns.GET("/stats", handlers.GetPatternStats)
			patterns.GET("/attack-type-stats", handlers.GetAttackTypeStats)
			patterns.POST("", handlers.CreatePattern)
			patterns.POST("/batch-delete", handlers.BatchDeletePatterns)
			patterns.POST("/batch-toggle", handlers.BatchTogglePatterns)
			patterns.POST("/import", handlers.ImportPatterns)
			patterns.POST("/import-url", handlers.ImportPatternsFromURL)
			patterns.GET("/export", handlers.ExportPatterns)
			patterns.POST("/migrate", handlers.MigrateOldPatterns)
			patterns.GET("/:id", handlers.GetPattern)
			patterns.PUT("/:id", handlers.UpdatePattern)
			patterns.DELETE("/:id", handlers.DeletePattern)
			patterns.PUT("/:id/toggle", handlers.TogglePattern)
		}

		// 规则白名单
		whitelist := protected.Group("/whitelist-rules")
		{
			whitelist.GET("", handlers.GetWhitelistRules)
			whitelist.POST("", handlers.CreateWhitelistRule)
			whitelist.GET("/:id", handlers.GetWhitelistRule)
			whitelist.PUT("/:id", handlers.UpdateWhitelistRule)
			whitelist.DELETE("/:id", handlers.DeleteWhitelistRule)
			whitelist.PUT("/:id/toggle", handlers.ToggleWhitelistRule)
		}

		// 规则库管理
		rulesets := protected.Group("/rulesets")
		{
			rulesets.GET("", handlers.GetRuleSets)
			rulesets.POST("", handlers.CreateRuleSet)
			rulesets.POST("/import/url", handlers.ImportRuleSetFromURL)
			rulesets.POST("/import/upload", handlers.ImportRuleSetUpload)
			rulesets.GET("/:id", handlers.GetRuleSet)
			rulesets.PUT("/:id", handlers.UpdateRuleSet)
			rulesets.DELETE("/:id", handlers.DeleteRuleSet)
			rulesets.PUT("/:id/toggle", handlers.ToggleRuleSet)
			rulesets.GET("/:id/patterns", handlers.GetPatternsByRuleSet)
		}

		// AI配置
		ai := protected.Group("/ai")
		{
			ai.GET("/config", handlers.GetAIConfig)
			ai.PUT("/config", handlers.UpdateAIConfig)
			ai.PATCH("/config", handlers.PatchAIConfig)
			ai.POST("/models", handlers.ListAIModels)
			ai.POST("/analyze", handlers.AnalyzeWithAI)

			auto := ai.Group("/auto-review")
			{
				auto.GET("/status", handlers.GetAIAutoReviewStatus)
				auto.GET("/queue", handlers.GetAIAutoReviewQueue)
				auto.GET("/queue/:id/hits", handlers.GetAIAutoReviewHits)
				auto.POST("/queue/:id/approve-block", handlers.ApproveAIAutoReviewBlock)
				auto.POST("/queue/:id/approve-whitelist", handlers.ApproveAIAutoReviewWhitelist)
				auto.POST("/queue/:id/ignore", handlers.IgnoreAIAutoReviewItem)
				auto.POST("/queue/:id/continue-observe", handlers.ContinueObserveAIAutoReviewItem)
				auto.POST("/queue/:id/cancel-whitelist", handlers.CancelAIAutoReviewWhitelist)
				auto.POST("/queue/:id/cancel-observing", handlers.CancelAIAutoReviewObserving)
				auto.POST("/queue/:id/allow", handlers.AllowAIAutoReviewItem)
				auto.POST("/queue/:id/push-to-blocklist", handlers.PushAIAutoReviewToBlocklist)
				auto.POST("/queue/:id/pull-from-blocklist", handlers.PullAIAutoReviewFromBlocklist)
				auto.POST("/queue/:id/human-risk", handlers.SetAIAutoReviewHumanRiskLevel)
			}

			// ML基线检测
			ml := ai.Group("/ml-baseline")
			{
				ml.GET("/config", handlers.GetMLBaselineConfig)
				ml.PUT("/config", handlers.UpdateMLBaselineConfig)
				ml.GET("/stats", handlers.GetMLBaselineStats)
				ml.GET("/baselines", handlers.GetEndpointBaselines)
				ml.GET("/baselines/:id", handlers.GetEndpointBaseline)
				ml.PUT("/baselines/:id", handlers.UpdateEndpointBaseline)
				ml.DELETE("/baselines/:id", handlers.DeleteEndpointBaseline)
				ml.POST("/baselines/:id/reset", handlers.ResetEndpointBaseline)
				ml.GET("/anomalies", handlers.GetMLAnomalyLogs)
				ml.PUT("/anomalies/:id/decision", handlers.UpdateMLAnomalyLogDecision)
				// Payload模式检测
				ml.GET("/patterns", handlers.GetPayloadPatterns)
				ml.GET("/pattern-stats", handlers.GetPayloadPatternStats)
				ml.PUT("/patterns/:id/status", handlers.UpdatePayloadPatternStatus)
				ml.DELETE("/patterns/:id", handlers.DeletePayloadPattern)
			}

			// ML-WAF 智能检测（LightGBM + Isolation Forest + LR）
			mlwaf := ai.Group("/ml-waf")
			{
				mlwaf.GET("/health", handlers.GetMLHealth)
				mlwaf.GET("/config", handlers.GetMLWAFConfig)
				mlwaf.PUT("/config", handlers.UpdateMLWAFConfig)
				mlwaf.GET("/status", handlers.GetMLWAFStatus)
				mlwaf.POST("/train", handlers.TriggerMLTraining)
				mlwaf.POST("/train/async", handlers.TriggerMLTrainingAsync)
				mlwaf.GET("/train/status", handlers.GetMLTrainingStatus)
				mlwaf.GET("/train/stats", handlers.GetMLTrainingStats)
				mlwaf.GET("/train/charts", handlers.GetMLTrainingCharts)
				mlwaf.GET("/train/charts/:name", handlers.GetMLTrainingChart)
				mlwaf.POST("/predict", handlers.TestMLPredict)
				// ML检测日志
				mlwaf.GET("/logs", handlers.GetMLDetectionLogs)
				mlwaf.GET("/logs/stats", handlers.GetMLDetectionStats)
				mlwaf.GET("/logs/ai-review-stats", handlers.GetMLDetectionAIReviewStats)
				mlwaf.GET("/logs/latency-trends", handlers.GetMLInferenceLatencyTrends)
				mlwaf.GET("/logs/:id", handlers.GetMLDetectionLog)
				mlwaf.POST("/logs/:id/ai-review", handlers.ReviewMLDetectionWithAI)
				mlwaf.PUT("/logs/:id/label", handlers.UpdateMLDetectionLabel)
				mlwaf.POST("/logs/:id/convert-rule", handlers.ConvertMLDetectionToRule)
				mlwaf.DELETE("/logs/:id", handlers.DeleteMLDetectionLog)
				mlwaf.POST("/logs/batch-delete", handlers.BatchDeleteMLDetectionLogs)
				mlwaf.POST("/logs/batch-ai-review", handlers.BatchAIReviewMLDetectionLogs)
				mlwaf.POST("/logs/batch-profile", handlers.BatchCreateAttackerProfile)
				// 数据库配置
				mlwaf.GET("/db-config", handlers.GetMLWAFConfigFromDB)
				mlwaf.PUT("/db-config", handlers.UpdateMLWAFConfigInDB)
				// 人类信任学习
				mlwaf.GET("/human-trust/stats", handlers.GetHumanTrustStats)
				mlwaf.GET("/human-trust/enhanced-stats", handlers.GetEnhancedHumanTrustStats)
				mlwaf.GET("/human-trust/list", handlers.GetHumanTrustList)
				mlwaf.GET("/human-trust/:id", handlers.GetHumanTrustDetail)
				mlwaf.GET("/human-trust/:id/ttl", handlers.GetHumanTrustTTL)
				mlwaf.DELETE("/human-trust/:id", handlers.DeleteHumanTrust)
				mlwaf.POST("/human-trust/:id/reset", handlers.ResetHumanTrustScore)
				mlwaf.POST("/human-trust/:id/revoke", handlers.RevokePOWTrust)
				mlwaf.POST("/human-trust/batch-delete", handlers.BatchDeleteHumanTrust)
				mlwaf.POST("/human-trust/batch-revoke", handlers.BatchRevokePOWTrust)
				mlwaf.GET("/pow-completions", handlers.GetPOWCompletionLogs)
				// 训练样本管理
				mlwaf.GET("/training-samples", handlers.GetMLTrainingSamples)
				mlwaf.GET("/training-samples/stats", handlers.GetMLTrainingSampleStats)
				mlwaf.GET("/training-samples/source-stats", handlers.GetTrainingSampleSourceStats)
				mlwaf.GET("/training-samples/export", handlers.ExportMLTrainingSamples)
				mlwaf.GET("/training-samples/:id", handlers.GetMLTrainingSample)
				mlwaf.DELETE("/training-samples/:id", handlers.DeleteMLTrainingSample)
				mlwaf.POST("/training-samples/batch-delete", handlers.BatchDeleteMLTrainingSamples)
				mlwaf.PUT("/training-samples/:id/label", handlers.UpdateMLTrainingSampleLabel)
				mlwaf.POST("/training-samples/clear", handlers.ClearMLTrainingSamples)
				mlwaf.POST("/training-samples/from-log", handlers.AddMLTrainingSampleFromLog)
				mlwaf.POST("/training-samples/batch-from-logs", handlers.BatchAddMLTrainingSamplesFromLogs)
				mlwaf.POST("/training-samples/sync", handlers.SyncTrainingSamplesFromSources)
				// 模型评分
				mlwaf.GET("/evaluate/samples", handlers.GetModelEvaluationSamples)
				mlwaf.POST("/evaluate/run", handlers.RunModelEvaluation)
				mlwaf.POST("/evaluate/calculate", handlers.CalculateModelEvaluationMetrics)
				// 训练历史
				mlwaf.GET("/training-history", handlers.GetMLTrainingHistory)
				mlwaf.GET("/training-history/:id", handlers.GetMLTrainingHistoryDetail)
				// 模型评分记录
				mlwaf.GET("/evaluations", handlers.GetMLModelEvaluations)
				mlwaf.GET("/evaluations/latest", handlers.GetLatestModelEvaluation)
				mlwaf.GET("/evaluations/:id", handlers.GetMLModelEvaluationDetail)
			}
		}

		// AI攻击者画像
		profiles := protected.Group("/attacker-profiles")
		{
			profiles.GET("/config", handlers.GetAttackerProfileConfig)
			profiles.PUT("/config", handlers.UpdateAttackerProfileConfig)
			profiles.POST("/from-logs", handlers.CreateProfileFromLogs)
			profiles.GET("", handlers.GetProfileList)
			profiles.GET("/:id", handlers.GetProfileDetail)
			profiles.DELETE("/:id", handlers.DeleteProfile)
			profiles.POST("/:id/retry", handlers.RetryProfile)
		}

		// 系统设置
		system := protected.Group("/system")
		{
			system.GET("/admin", handlers.GetAdminInfo)
			system.PUT("/admin/password", handlers.ChangePassword)
			system.PUT("/admin/username", handlers.ChangeUsername)
			system.POST("/admin/2fa/enable", handlers.Enable2FA)
			system.POST("/admin/2fa/disable", handlers.Disable2FA)
			system.GET("/settings", handlers.GetSystemSettings)
			system.PUT("/settings", handlers.UpdateSystemSettings)
			system.GET("/whitelist", handlers.GetGlobalWhitelist)
			system.POST("/whitelist", handlers.AddGlobalWhitelist)
			system.DELETE("/whitelist/:id", handlers.DeleteGlobalWhitelist)
			system.POST("/logs/clear", handlers.ClearLogs)
		}

		// SSL 证书申请任务
		sslTasks := protected.Group("/ssl-issue-tasks")
		{
			sslTasks.POST("", handlers.CreateSSLIssueTask)
			sslTasks.GET("/:id", handlers.GetSSLIssueTask)
		}

		// IP限制
		ipRestrictions := protected.Group("/ip-restrictions")
		{
			ipRestrictions.GET("/enabled", handlers.GetIPRestrictionEnabled)
			ipRestrictions.PUT("/enabled", handlers.SetIPRestrictionEnabled)
			ipRestrictions.GET("", handlers.ListIPRestrictionRules)
			ipRestrictions.POST("", handlers.CreateIPRestrictionRule)
			ipRestrictions.GET("/:id", handlers.GetIPRestrictionRule)
			ipRestrictions.PUT("/:id", handlers.UpdateIPRestrictionRule)
			ipRestrictions.DELETE("/:id", handlers.DeleteIPRestrictionRule)
			ipRestrictions.PUT("/:id/toggle", handlers.ToggleIPRestrictionRule)
			// 封禁记录管理
			ipRestrictions.GET("/blocked", handlers.ListIPBlockRecords)
			ipRestrictions.GET("/blocked/count", handlers.GetBlockedIPsCount)
			ipRestrictions.POST("/blocked", handlers.ManualBlockIP)
			ipRestrictions.PUT("/blocked/:id/unblock", handlers.UnblockIP)
			ipRestrictions.PUT("/blocked/:id", handlers.UpdateBlockRecord)
		}

		// 统计数据
		stats := protected.Group("/stats")
		{
			stats.GET("/dashboard", handlers.GetDashboardStats)
			stats.GET("/trends", handlers.GetTrends)
			stats.GET("/traffic-trends", handlers.GetTrafficTrends)
			stats.GET("/attack-types", handlers.GetAttackTypeDistribution)
			stats.GET("/country", handlers.GetTodayCountryStats)
			stats.GET("/pow", handlers.GetPOWStats)
		}
	}
}
