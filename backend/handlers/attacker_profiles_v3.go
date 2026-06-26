package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"aegiswaf/database"

	"github.com/gin-gonic/gin"
)

// ================= AI攻击者画像 V3（基于日志勾选） =================

// 默认画像提示词
func defaultAttackerProfilePrompts() string {
	return `你是WAF的AI攻击者画像引擎。基于给定的攻击证据包，分析攻击者行为并生成详细画像。

请严格仅输出JSON（不要输出多余文字），包含以下字段：
- summary: 攻击者画像摘要（100字以内）
- attack_purpose: 攻击目的分析
- attack_pattern: 攻击模式特征
- time_pattern: 攻击时间规律（是否集中在某时段、是否持续性攻击）
- evasion_techniques: 使用的规避检测技术（如代理池、硬件信息伪造、请求特征变换等）
- threat_level: 威胁等级（low/medium/high/critical）
- automation_score: 自动化程度评分（0-1，1表示完全自动化工具）
- sophistication: 攻击者技术水平（low/medium/high）
- likely_tools: 可能使用的攻击工具
- target_analysis: 攻击目标分析（针对什么功能/数据）
- recommended_actions: 安全加固建议（数组，每项包含 priority 和 action）
- confidence: 分析置信度（0-1）`
}

// GetAttackerProfileConfig 获取画像AI配置
func GetAttackerProfileConfig(c *gin.Context) {
	var cfg database.AttackerProfileConfig
	if err := database.DB.First(&cfg).Error; err != nil {
		// 不存在则返回默认配置（额外要求默认为空，系统已内置基础提示词）
		cfg = database.AttackerProfileConfig{
			Enabled:       false,
			PresetPrompts: "", // 额外要求默认为空
		}
	}
	// 不再自动填充默认提示词，允许用户清空（系统已内置基础提示词）
	// 返回脱敏后的 api_key
	c.JSON(http.StatusOK, gin.H{
		"enabled":        cfg.Enabled,
		"api_endpoint":   cfg.APIEndpoint,
		"api_key":        maskAPIKey(cfg.APIKey),
		"api_key_set":    cfg.APIKey != "",
		"model":          cfg.Model,
		"preset_prompts": cfg.PresetPrompts,
	})
}

// UpdateAttackerProfileConfig 更新画像AI配置
func UpdateAttackerProfileConfig(c *gin.Context) {
	var req database.AttackerProfileConfig
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数错误"})
		return
	}

	var cfg database.AttackerProfileConfig
	if err := database.DB.First(&cfg).Error; err != nil {
		// 不存在则创建
		cfg = database.AttackerProfileConfig{
			Enabled:       req.Enabled,
			APIKey:        req.APIKey,
			APIEndpoint:   req.APIEndpoint,
			Model:         req.Model,
			PresetPrompts: req.PresetPrompts,
		}
		if err := database.DB.Create(&cfg).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "保存失败"})
			return
		}
	} else {
		// 更新
		cfg.Enabled = req.Enabled
		// 如果传入的 api_key 包含 *** 或为空，保留原有密钥
		newKey := strings.TrimSpace(req.APIKey)
		if newKey != "" && !strings.Contains(newKey, "***") {
			cfg.APIKey = newKey
		}
		cfg.APIEndpoint = req.APIEndpoint
		cfg.Model = req.Model
		cfg.PresetPrompts = req.PresetPrompts
		if err := database.DB.Save(&cfg).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "保存失败"})
			return
		}
	}
	c.JSON(http.StatusOK, cfg)
}

// CreateProfileFromLogsReq 从攻击日志创建画像请求
type CreateProfileFromLogsReq struct {
	LogIDs []uint `json:"log_ids" binding:"required,min=1"`
}

// CreateProfileFromLogs 从攻击日志勾选创建画像任务
func CreateProfileFromLogs(c *gin.Context) {
	var req CreateProfileFromLogsReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数错误，需要 log_ids 数组"})
		return
	}

	if len(req.LogIDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请至少选择一条攻击日志"})
		return
	}

	if len(req.LogIDs) > 500 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "一次最多选择500条日志"})
		return
	}

	// 查询这些日志
	var logs []database.AttackLog
	if err := database.DB.Where("id IN ?", req.LogIDs).Find(&logs).Error; err != nil || len(logs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "未找到有效的攻击日志"})
		return
	}

	// 提取站点信息（取第一条日志的站点）
	siteID := logs[0].SiteID
	siteDomain := logs[0].SiteDomain

	// 计算时间窗口
	var windowStart, windowEnd time.Time
	for i, log := range logs {
		if i == 0 {
			windowStart = log.CreatedAt
			windowEnd = log.CreatedAt
		} else {
			if log.CreatedAt.Before(windowStart) {
				windowStart = log.CreatedAt
			}
			if log.CreatedAt.After(windowEnd) {
				windowEnd = log.CreatedAt
			}
		}
	}

	// 序列化 log_ids
	logIDsJSON, _ := json.Marshal(req.LogIDs)

	// 生成描述
	clusterKey := fmt.Sprintf("手动勾选 %d 条日志", len(logs))

	row := database.AttackerProfile{
		SiteID:      siteID,
		SiteDomain:  siteDomain,
		ClusterType: "logs",
		ClusterKey:  clusterKey,
		WindowStart: windowStart,
		WindowEnd:   windowEnd,
		LogIDs:      string(logIDsJSON),
		Status:      "pending",
		TotalHits:   int64(len(logs)),
	}
	if err := database.DB.Create(&row).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建任务失败"})
		return
	}

	// 异步执行
	go runProfileFromLogsTask(row.ID)

	c.JSON(http.StatusOK, gin.H{"data": row})
}

// GetProfileList 画像任务列表
func GetProfileList(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 200 {
		pageSize = 200
	}

	query := database.DB.Model(&database.AttackerProfile{})

	status := strings.TrimSpace(c.Query("status"))
	if status != "" {
		query = query.Where("status = ?", status)
	}

	siteDomain := strings.TrimSpace(c.Query("site_domain"))
	if siteDomain != "" {
		query = query.Where("site_domain LIKE ?", "%"+siteDomain+"%")
	}

	var total int64
	query.Count(&total)

	var rows []database.AttackerProfile
	query.Order("created_at DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&rows)

	c.JSON(http.StatusOK, gin.H{
		"data":      rows,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

// GetProfileDetail 单个任务详情
func GetProfileDetail(c *gin.Context) {
	id := c.Param("id")
	var row database.AttackerProfile
	if err := database.DB.First(&row, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "任务不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": row})
}

// DeleteProfile 删除画像任务
func DeleteProfile(c *gin.Context) {
	id := c.Param("id")
	var row database.AttackerProfile
	if err := database.DB.First(&row, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "任务不存在"})
		return
	}
	database.DB.Delete(&row)
	c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
}

// RetryProfile 重新生成失败的画像
func RetryProfile(c *gin.Context) {
	id := c.Param("id")
	var row database.AttackerProfile
	if err := database.DB.First(&row, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "任务不存在"})
		return
	}
	if row.Status != "failed" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "只有失败的任务可以重新生成"})
		return
	}
	// 重置状态
	row.Status = "pending"
	row.Error = ""
	row.AIProfile = ""
	database.DB.Save(&row)

	// 异步执行
	go runProfileFromLogsTask(row.ID)

	c.JSON(http.StatusOK, gin.H{"data": row, "message": "已开始重新生成"})
}

// ProfileStats 画像统计详情
type ProfileStats struct {
	TotalHits    int64 `json:"total_hits"`
	BlockedCount int64 `json:"blocked_count"`
	UniqueIPs    int   `json:"unique_ips"`
	UniqueRayIDs int   `json:"unique_rayids"`
	UniquePaths  int   `json:"unique_paths"`

	// 时间分布（按小时）
	HourlyDistribution []struct {
		Hour  string `json:"hour"`
		Count int64  `json:"count"`
	} `json:"hourly_distribution"`

	// 攻击类型分布
	AttackTypeDistribution []struct {
		Type  string `json:"type"`
		Count int64  `json:"count"`
	} `json:"attack_type_distribution"`

	// 风险等级分布
	RiskLevelDistribution []struct {
		Level string `json:"level"`
		Count int64  `json:"count"`
	} `json:"risk_level_distribution"`

	// IP 分布
	IPDistribution []struct {
		IP    string `json:"ip"`
		Count int64  `json:"count"`
	} `json:"ip_distribution"`

	// 路径分布
	PathDistribution []struct {
		Path  string `json:"path"`
		Count int64  `json:"count"`
	} `json:"path_distribution"`

	// 样本请求
	Samples []map[string]any `json:"samples"`
}

func runProfileFromLogsTask(id uint) {
	defer func() {
		if r := recover(); r != nil {
			_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
				Updates(map[string]any{"status": "failed", "error": fmt.Sprintf("panic: %v", r)}).Error
		}
	}()

	// 标记 running
	_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).Updates(map[string]any{"status": "running", "error": ""}).Error

	var task database.AttackerProfile
	if err := database.DB.First(&task, id).Error; err != nil {
		return
	}

	// 获取画像专用 AI 配置
	var cfg database.AttackerProfileConfig
	if err := database.DB.First(&cfg).Error; err != nil || !cfg.Enabled {
		_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
			Updates(map[string]any{"status": "failed", "error": "AI画像未启用，请先配置API"}).Error
		return
	}
	if strings.TrimSpace(cfg.APIEndpoint) == "" || strings.TrimSpace(cfg.APIKey) == "" {
		_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
			Updates(map[string]any{"status": "failed", "error": "AI配置不完整"}).Error
		return
	}

	// 解析 log_ids
	var logIDs []uint
	if err := json.Unmarshal([]byte(task.LogIDs), &logIDs); err != nil || len(logIDs) == 0 {
		_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
			Updates(map[string]any{"status": "failed", "error": "日志ID解析失败"}).Error
		return
	}

	// 查询日志
	var logs []database.AttackLog
	if err := database.DB.Where("id IN ?", logIDs).Find(&logs).Error; err != nil || len(logs) == 0 {
		_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
			Updates(map[string]any{"status": "failed", "error": "未找到日志数据"}).Error
		return
	}

	stats := ProfileStats{
		TotalHits: int64(len(logs)),
	}

	// 统计
	ipSet := make(map[string]int)
	rayidSet := make(map[string]int)
	pathSet := make(map[string]int)
	attackTypeCount := make(map[string]int)
	riskLevelCount := make(map[string]int)
	hourlyCount := make(map[string]int)
	var blockedCount int64

	for _, log := range logs {
		ipSet[log.SourceIP]++
		rayidSet[log.RayID]++
		pathSet[log.RequestPath]++
		attackTypeCount[log.AttackType]++
		riskLevelCount[log.RiskLevel]++
		hour := log.CreatedAt.Format("2006-01-02 15:00")
		hourlyCount[hour]++
		if log.Blocked {
			blockedCount++
		}
	}

	stats.BlockedCount = blockedCount
	stats.UniqueIPs = len(ipSet)
	stats.UniqueRayIDs = len(rayidSet)
	stats.UniquePaths = len(pathSet)

	// 时间分布
	for hour, cnt := range hourlyCount {
		stats.HourlyDistribution = append(stats.HourlyDistribution, struct {
			Hour  string `json:"hour"`
			Count int64  `json:"count"`
		}{Hour: hour, Count: int64(cnt)})
	}

	// 攻击类型分布
	for typ, cnt := range attackTypeCount {
		stats.AttackTypeDistribution = append(stats.AttackTypeDistribution, struct {
			Type  string `json:"type"`
			Count int64  `json:"count"`
		}{Type: attackTypeCNFromCode(typ), Count: int64(cnt)})
	}

	// 风险等级分布
	for level, cnt := range riskLevelCount {
		stats.RiskLevelDistribution = append(stats.RiskLevelDistribution, struct {
			Level string `json:"level"`
			Count int64  `json:"count"`
		}{Level: level, Count: int64(cnt)})
	}

	// IP 分布（Top 20）
	var ipList []profileKV
	for ip, cnt := range ipSet {
		ipList = append(ipList, profileKV{ip, cnt})
	}
	sortProfileKVDesc(ipList)
	for i := 0; i < len(ipList) && i < 20; i++ {
		stats.IPDistribution = append(stats.IPDistribution, struct {
			IP    string `json:"ip"`
			Count int64  `json:"count"`
		}{IP: ipList[i].k, Count: int64(ipList[i].v)})
	}

	// 路径分布（Top 20）
	var pathList []profileKV
	for path, cnt := range pathSet {
		pathList = append(pathList, profileKV{path, cnt})
	}
	sortProfileKVDesc(pathList)
	for i := 0; i < len(pathList) && i < 20; i++ {
		stats.PathDistribution = append(stats.PathDistribution, struct {
			Path  string `json:"path"`
			Count int64  `json:"count"`
		}{Path: pathList[i].k, Count: int64(pathList[i].v)})
	}

	// 样本请求（最多30条）
	sampleLimit := 30
	if len(logs) < sampleLimit {
		sampleLimit = len(logs)
	}
	for i := 0; i < sampleLimit; i++ {
		s := logs[i]
		body := s.RequestBody
		if len(body) > 512 {
			body = body[:512] + "...[truncated]"
		}
		stats.Samples = append(stats.Samples, map[string]any{
			"id":              s.ID,
			"created_at":      s.CreatedAt.Format(time.RFC3339),
			"ray_id":          s.RayID,
			"source_ip":       s.SourceIP,
			"source_country":  s.SourceCountry,
			"request_method":  s.RequestMethod,
			"request_path":    s.RequestPath,
			"request_query":   s.RequestQuery,
			"attack_type":     attackTypeCNFromCode(s.AttackType),
			"risk_level":      s.RiskLevel,
			"blocked":         s.Blocked,
			"matched_pattern": s.MatchedPattern,
			"user_agent":      s.UserAgent,
			"payload":         body,
		})
	}

	statsBytes, _ := json.Marshal(stats)

	// 更新任务的聚合统计字段
	topAttackType := ""
	topRiskLevel := ""
	if len(stats.AttackTypeDistribution) > 0 {
		topAttackType = stats.AttackTypeDistribution[0].Type
	}
	if len(stats.RiskLevelDistribution) > 0 {
		topRiskLevel = stats.RiskLevelDistribution[0].Level
	}

	_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).Updates(map[string]any{
		"total_hits":      stats.TotalHits,
		"unique_ips":      stats.UniqueIPs,
		"unique_ray_ids":  stats.UniqueRayIDs,
		"unique_paths":    stats.UniquePaths,
		"blocked_count":   stats.BlockedCount,
		"top_attack_type": topAttackType,
		"top_risk_level":  topRiskLevel,
	}).Error

	// 构建 AI prompt - 系统内置基础指令 + 用户额外要求
	basePrompt := defaultAttackerProfilePrompts()
	sysPrompt := basePrompt
	if strings.TrimSpace(cfg.PresetPrompts) != "" {
		sysPrompt = basePrompt + "\n\n用户补充要求：\n" + cfg.PresetPrompts
	}

	clusterDesc := fmt.Sprintf("管理员从攻击日志中勾选了 %d 条记录进行画像分析，这些请求来自 %d 个不同IP、%d 个不同硬件指纹，访问了 %d 个不同路径",
		stats.TotalHits, stats.UniqueIPs, stats.UniqueRayIDs, stats.UniquePaths)

	userPrompt := fmt.Sprintf(`聚类特征：%s

攻击证据包(JSON):
%s`, clusterDesc, string(statsBytes))

	// 转为 AIConfig 结构调用
	aiConfig := &database.AIConfig{
		APIEndpoint: cfg.APIEndpoint,
		APIKey:      cfg.APIKey,
		Model:       cfg.Model,
	}

	out, err := callAIForChat(sysPrompt, userPrompt, aiConfig)
	if err != nil {
		_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
			Updates(map[string]any{"status": "failed", "error": err.Error(), "stats_json": string(statsBytes)}).Error
		return
	}

	_ = database.DB.Model(&database.AttackerProfile{}).Where("id = ?", id).
		Updates(map[string]any{"status": "success", "stats_json": string(statsBytes), "a_iprofile": out, "error": ""}).Error
}

type profileKV struct {
	k string
	v int
}

func sortProfileKVDesc(items []profileKV) {
	for i := 0; i < len(items)-1; i++ {
		for j := i + 1; j < len(items); j++ {
			if items[j].v > items[i].v {
				items[i], items[j] = items[j], items[i]
			}
		}
	}
}
