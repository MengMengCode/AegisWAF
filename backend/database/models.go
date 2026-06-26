package database

import (
	"time"

	"gorm.io/gorm"
)

// Site 站点管理
type Site struct {
	ID                uint           `gorm:"primarykey" json:"id"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
	DeletedAt         gorm.DeletedAt `gorm:"index" json:"-"`
	Domain            string         `gorm:"type:varchar(255);uniqueIndex;not null" json:"domain"`
	ExtraDomains      string         `gorm:"type:text" json:"extra_domains"` // JSON数组：额外域名（每行一个）
	UpstreamURL       string         `gorm:"type:varchar(2048);not null" json:"upstream_url"`
	SSLEnabled        bool           `gorm:"default:false" json:"ssl_enabled"`
	SSLCertID         uint           `gorm:"default:0;index" json:"ssl_cert_id"`
	SSLCert           string         `gorm:"type:text" json:"ssl_cert"`
	SSLKey            string         `gorm:"type:text" json:"ssl_key"`
	ACMEEmail         string         `gorm:"type:varchar(255)" json:"acme_email"`
	ProtectionEnabled bool           `gorm:"default:true" json:"protection_enabled"`
	ExcludedPaths     string         `gorm:"type:text" json:"excluded_paths"`    // JSON数组
	AllowedCountries  string         `gorm:"type:text" json:"allowed_countries"` // JSON数组
	Status            string         `gorm:"default:'active'" json:"status"`     // active, inactive
	AIContext         string         `gorm:"type:text" json:"ai_context"`        // 站点预设词：AI审计时的上下文描述
}

// SiteCertificate 站点 SSL 证书（支持同域名多证书：ACME/手工导入）
// type: acme / manual
// status: pending / running / success / failed
type SiteCertificate struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`
	UpdatedAt time.Time `gorm:"index" json:"updated_at"`

	SiteID  uint   `gorm:"index" json:"site_id"`
	Domain  string `gorm:"type:varchar(255);index" json:"domain"`
	Domains string `gorm:"type:longtext" json:"domains"` // JSON数组：SAN域名列表（含主域名）

	Type string `gorm:"type:varchar(16);index" json:"type"`

	// ACME
	ACMEEmail string `gorm:"type:varchar(255);index" json:"acme_email"`
	// ACME Directory URL（用于区分 Let's Encrypt / ZeroSSL 等 CA；空值表示使用系统默认）
	ACMEDirectoryURL string `gorm:"type:text" json:"acme_directory_url"`
	// http-01 / dns-01
	ChallengeType string `gorm:"type:varchar(16);index" json:"challenge_type"`

	// ACME DNS-01 手动流程需要持久化订单/挑战状态
	ACMEOrderURL   string `gorm:"type:text" json:"acme_order_url"`
	ACMEChallenges string `gorm:"type:longtext" json:"acme_challenges"` // JSON：authz/challenge/token 等
	DNSRecords     string `gorm:"type:longtext" json:"dns_records"`     // JSON：需要配置的 TXT 记录列表

	// 手工导入 / ACME 签发后的证书内容
	CertPEM string `gorm:"type:longtext" json:"cert_pem"`
	KeyPEM  string `gorm:"type:longtext" json:"key_pem"`

	NotAfter string `gorm:"type:varchar(64)" json:"not_after"`
	Issuer   string `gorm:"type:varchar(255)" json:"issuer"`

	Status  string `gorm:"type:varchar(16);index" json:"status"`
	Message string `gorm:"type:text" json:"message"`
}

// ACMEAccountKey 持久化 ACME 账号私钥（用于 SAN 证书签发/续期）
type ACMEAccountKey struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`
	UpdatedAt time.Time `gorm:"index" json:"updated_at"`

	Email  string `gorm:"type:varchar(255);uniqueIndex;not null" json:"email"`
	KeyPEM string `gorm:"type:longtext" json:"key_pem"`
}

// WhitelistIP IP白名单
type WhitelistIP struct {
	ID        uint           `gorm:"primarykey" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`
	SiteID    uint           `gorm:"index" json:"site_id"` // 0表示全局白名单
	IP        string         `gorm:"not null" json:"ip"`
	CIDR      string         `json:"cidr"`
	Comment   string         `json:"comment"`
}

// AttackLog 攻击日志
type AttackLog struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`
	// RequestID 已废弃：对外仅保留 RayID（仍保留列以兼容历史数据）
	RequestID      string `gorm:"type:varchar(64);index" json:"-"`
	RayID          string `gorm:"type:varchar(64);index" json:"ray_id"`
	SiteID         uint   `gorm:"index" json:"site_id"`
	SiteDomain     string `json:"site_domain"`
	SourceIP       string `gorm:"type:varchar(64);index" json:"source_ip"`
	SourceCountry  string `json:"source_country"`
	RequestMethod  string `json:"request_method"`
	RequestPath    string `json:"request_path"`
	RequestQuery   string `gorm:"type:text" json:"request_query"`
	RequestBody    string `gorm:"type:text" json:"request_body"`
	RequestHeaders string `gorm:"type:text" json:"request_headers"` // JSON
	// 指纹码（由后端计算的稳定字符串，不再存 JSON）
	Fingerprint    string `gorm:"type:longtext" json:"fingerprint"`
	FingerprintKey string `gorm:"type:varchar(64);index" json:"fingerprint_key"`
	UserAgent      string `json:"user_agent"`
	AttackType     string `json:"attack_type"` // sql_injection, xss, path_traversal, etc
	RiskLevel      string `json:"risk_level"`  // low, medium, high
	Blocked        bool   `json:"blocked"`
	MatchedPattern string `json:"matched_pattern"`
	AIAnalysis     string `gorm:"type:text" json:"ai_analysis"`
	ResponseCode   int    `json:"response_code"`
}

// TrafficLog 全量流量审计日志（不区分风险/状态，仅记录请求/响应摘要用于审查）
type TrafficLog struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`

	// RequestID 已废弃：对外仅保留 RayID（仍保留列以兼容历史数据）
	RequestID string `gorm:"type:varchar(64);index" json:"-"`
	// 客户端标识（类似 Cloudflare Ray ID，优先使用持久化 Cookie）
	RayID string `gorm:"type:varchar(64);index" json:"ray_id"`

	SiteID        uint   `gorm:"index" json:"site_id"`
	SiteDomain    string `gorm:"type:varchar(255);index" json:"site_domain"`
	SourceIP      string `gorm:"type:varchar(64);index" json:"source_ip"`
	SourceCountry string `json:"source_country"`

	RequestMethod  string `gorm:"type:varchar(16);index" json:"request_method"`
	RequestPath    string `gorm:"type:text" json:"request_path"`
	RequestQuery   string `gorm:"type:text" json:"request_query"`
	RequestHeaders string `gorm:"type:longtext" json:"request_headers"` // JSON
	RequestBody    string `gorm:"type:longtext" json:"request_body"`

	// 指纹码（由后端计算的稳定字符串，不再存 JSON）
	Fingerprint string `gorm:"type:longtext" json:"fingerprint"`

	ResponseCode    int    `gorm:"index" json:"response_code"`
	ResponseHeaders string `gorm:"type:longtext" json:"response_headers"` // JSON
	ResponseBody    string `gorm:"type:longtext" json:"response_body"`

	DurationMs int64 `json:"duration_ms"`

	AIAnalysis string `gorm:"type:longtext" json:"ai_analysis"`
}

// SSLIssueTask SSL证书申请任务（用于展示进度/结果）
// status: pending / running / success / failed
type SSLIssueTask struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`
	UpdatedAt time.Time `gorm:"index" json:"updated_at"`

	SiteID    uint   `gorm:"index" json:"site_id"`
	Domain    string `gorm:"type:varchar(255);index" json:"domain"`
	ACMEEmail string `gorm:"type:varchar(255);index" json:"acme_email"`

	Status  string `gorm:"type:varchar(16);index" json:"status"`
	Message string `gorm:"type:text" json:"message"`
}

// AttackerProfile AI攻击者画像（异步任务 + 结果）
// ClusterType: logs（从攻击日志勾选创建）
type AttackerProfile struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	// 站点信息
	SiteID     uint   `gorm:"index" json:"site_id"`
	SiteDomain string `gorm:"type:varchar(255);index" json:"site_domain"`

	// 聚类类型：logs 表示从攻击日志勾选创建
	ClusterType string `gorm:"type:varchar(32);index" json:"cluster_type"` // logs
	ClusterKey  string `gorm:"type:varchar(255);index" json:"cluster_key"` // 描述信息

	WindowStart time.Time `gorm:"index" json:"window_start"`
	WindowEnd   time.Time `gorm:"index" json:"window_end"`

	// 关联的攻击日志 IDs（JSON数组）
	LogIDs string `gorm:"type:longtext" json:"log_ids"`

	// pending / running / success / failed
	Status string `gorm:"type:varchar(16);index" json:"status"`

	// 聚合统计
	TotalHits     int64  `gorm:"default:0" json:"total_hits"`                          // 特征数量（勾选的日志数）
	UniqueIPs     int    `gorm:"default:0" json:"unique_ips"`                          // 不同IP数
	UniqueRayIDs  int    `gorm:"column:unique_ray_ids;default:0" json:"unique_rayids"` // 不同RayID数
	UniquePaths   int    `gorm:"default:0" json:"unique_paths"`                        // 不同路径数
	BlockedCount  int64  `gorm:"default:0" json:"blocked_count"`                       // 已拦截数
	TopAttackType string `gorm:"type:varchar(64)" json:"top_attack_type"`
	TopRiskLevel  string `gorm:"type:varchar(16)" json:"top_risk_level"`

	// 详细统计与样本（JSON）
	StatsJSON string `gorm:"type:longtext" json:"stats_json"`
	// AI输出画像（JSON文本或结构化文本）
	AIProfile string `gorm:"column:a_iprofile;type:longtext" json:"ai_profile"`
	// 失败原因
	Error string `gorm:"type:longtext" json:"error"`

	// 兼容旧字段
	FingerprintKey string `gorm:"type:varchar(64);index" json:"fingerprint_key"`
}

// AttackerProfileConfig 攻击者画像AI配置（独立于AI研判配置）
type AttackerProfileConfig struct {
	ID            uint           `gorm:"primarykey" json:"id"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	DeletedAt     gorm.DeletedAt `gorm:"index" json:"-"`
	Enabled       bool           `gorm:"default:false" json:"enabled"`
	APIKey        string         `json:"api_key"`
	APIEndpoint   string         `json:"api_endpoint"`
	Model         string         `gorm:"default:'gpt-3.5-turbo'" json:"model"`
	PresetPrompts string         `gorm:"type:text" json:"preset_prompts"` // 预设提示词
}

// AttackPattern 攻击特征
type AttackPattern struct {
	ID          uint           `gorm:"primarykey" json:"id"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	DeletedAt   gorm.DeletedAt `gorm:"index" json:"-"`
	RuleSetID   uint           `gorm:"column:ruleset_id;index;default:1" json:"ruleset_id"` // 兼容旧字段，不再使用
	Name        string         `gorm:"not null" json:"name"`
	Pattern     string         `gorm:"type:text;not null" json:"pattern"`   // 正则表达式或字符串
	PatternType string         `gorm:"default:'regex'" json:"pattern_type"` // regex, string
	AttackType  string         `json:"attack_type"`                         // sql_injection, xss, etc
	RiskLevel   string         `json:"risk_level"`                          // low, medium, high
	Enabled     bool           `gorm:"default:true" json:"enabled"`
	Description string         `gorm:"type:text" json:"description"`
	AutoAdded   bool           `gorm:"default:false" json:"auto_added"` // 兼容旧字段
	MatchCount  int            `gorm:"default:0" json:"match_count"`    // 匹配次数统计
	// 新增：规则来源
	Source string `gorm:"type:varchar(32);index;default:'manual'" json:"source"` // manual, ai, import, attack_log
}

// RuleSet 规则库
type RuleSet struct {
	ID          uint           `gorm:"primarykey" json:"id"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	DeletedAt   gorm.DeletedAt `gorm:"index" json:"-"`
	Name        string         `gorm:"type:varchar(100);not null" json:"name"`
	Description string         `gorm:"type:text" json:"description"`
	Type        string         `gorm:"type:varchar(20);default:'custom'" json:"type"` // builtin, custom, imported
	Source      string         `gorm:"type:varchar(100)" json:"source"`               // e.g., "OWASP CRS", "AI", "User"
	Version     string         `gorm:"type:varchar(50)" json:"version"`
	Enabled     bool           `gorm:"default:true" json:"enabled"`
	Editable    bool           `gorm:"default:true" json:"editable"` // 是否可编辑
	RuleCount   int            `gorm:"default:0" json:"rule_count"`  // 规则数量（缓存）
}

// AIConfig AI研判配置
type AIConfig struct {
	ID                uint           `gorm:"primarykey" json:"id"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
	DeletedAt         gorm.DeletedAt `gorm:"index" json:"-"`
	Enabled           bool           `gorm:"default:false" json:"enabled"`
	APIKey            string         `json:"api_key"`
	APIEndpoint       string         `json:"api_endpoint"`
	Model             string         `gorm:"default:'gpt-3.5-turbo'" json:"model"`
	MaxContextTokens  int            `gorm:"default:128000" json:"max_context_tokens"` // AI 最大上下文 token 数
	SecurityThreshold float64        `gorm:"default:0.7" json:"security_threshold"`   // 0-1, 安全阈值
	PresetPrompts     string         `gorm:"type:text" json:"preset_prompts"`         // 预设词语
	AutoBlock         bool           `gorm:"default:true" json:"auto_block"`          // 自动阻止高危请求
	AutoAddPattern    bool           `gorm:"default:true" json:"auto_add_pattern"`    // 自动添加特征
}

// AIAutoReviewCursor AI自动研判游标（用于增量扫描 traffic_logs 和 ml_detection_logs）
type AIAutoReviewCursor struct {
	ID uint `gorm:"primarykey" json:"id"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	// 最近一次已扫描到的流量日志 ID（增量扫描）
	LastTrafficLogID uint `gorm:"default:0" json:"last_traffic_log_id"`
	// 最近一次已扫描到的 ML 检测日志 ID（增量扫描）
	LastMLDetectionLogID uint `gorm:"default:0" json:"last_ml_detection_log_id"`

	LastRunAt time.Time `json:"last_run_at"`
	LastError string    `gorm:"type:longtext" json:"last_error"`
}

// AIAutoReviewItem AI自动研判队列项（待处理/已自动落库）
// status: pending / running / success / failed
// decision: none / auto_block / need_review / ignored
// human_status: pending / approved_block / approved_whitelist / ignored
type AIAutoReviewItem struct {
	ID        uint           `gorm:"primarykey" json:"id"`
	CreatedAt time.Time      `gorm:"index" json:"created_at"`
	UpdatedAt time.Time      `gorm:"index" json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`

	SiteID     uint   `gorm:"index" json:"site_id"`
	SiteDomain string `gorm:"type:varchar(255);index" json:"site_domain"`

	// 分组键：优先用指纹（对同类请求更稳定），否则用特征 hash
	GroupKey string `gorm:"type:varchar(128);index" json:"group_key"`

	// 示例请求信息（用于人工复核）
	ExampleLogID uint   `gorm:"index" json:"example_log_id"`
	ExampleRayID string `gorm:"type:varchar(64);index" json:"example_ray_id"`
	Method       string `gorm:"type:varchar(16);index" json:"method"`
	Path         string `gorm:"type:text" json:"path"`
	Query        string `gorm:"type:text" json:"query"`
	SourceIP     string `gorm:"type:varchar(64);index" json:"source_ip"`
	UserAgent    string `gorm:"type:text" json:"user_agent"`
	ResponseCode int    `gorm:"index" json:"response_code"`

	HitCount int64 `gorm:"default:1" json:"hit_count"`

	Status string `gorm:"type:varchar(32);index;default:'pending'" json:"status"`

	// AI 输出 - 综合评分（兼容旧字段）
	RiskScore   float64 `gorm:"default:0" json:"risk_score"`
	AttackType  string  `gorm:"type:varchar(64);index" json:"attack_type"`
	ShouldBlock bool    `gorm:"default:false" json:"should_block"`
	Reason      string  `gorm:"type:longtext" json:"reason"`

	// 多维度风控评分（0-1）
	EnvRiskScore      float64 `gorm:"default:0" json:"env_risk_score"`      // 环境风控值（UA/指纹/地理等）
	RequestRiskScore  float64 `gorm:"default:0" json:"request_risk_score"`  // 请求风控值（路径/参数/注入检测）
	ResponseRiskScore float64 `gorm:"default:0" json:"response_risk_score"` // 响应风控值（数据泄露/异常返回）
	EnvReason         string  `gorm:"type:text" json:"env_reason"`          // 环境评价
	RequestReason     string  `gorm:"type:text" json:"request_reason"`      // 请求评价
	ResponseReason    string  `gorm:"type:text" json:"response_reason"`     // 响应评价

	// 历史基线对比
	BaselineDeviation float64 `gorm:"default:0" json:"baseline_deviation"` // 与历史正常请求的偏离度(0-1)
	BaselineNote      string  `gorm:"type:text" json:"baseline_note"`      // 基线对比说明

	// 精细化拦截条件（非全路径拦截）
	BlockCondition string `gorm:"type:text" json:"block_condition"` // 拦截条件描述（例如：缺少身份令牌、UA异常等）

	// AI建议的规则（可选）
	SuggestPatternName       string `gorm:"type:varchar(200)" json:"suggest_pattern_name"`
	SuggestPatternType       string `gorm:"type:varchar(16)" json:"suggest_pattern_type"`
	SuggestPattern           string `gorm:"type:longtext" json:"suggest_pattern"`
	SuggestPatternRiskLevel  string `gorm:"type:varchar(16);index" json:"suggest_pattern_risk_level"`
	SuggestPatternAttackType string `gorm:"type:varchar(64);index" json:"suggest_pattern_attack_type"`
	AIError                  string `gorm:"type:longtext" json:"ai_error"`

	// 若最终写入了拦截规则（AI规则库/RuleSetID=2），记录对应的 AttackPattern ID，便于后续“拉出/拉入拦截集”
	BlockPatternID *uint `gorm:"index" json:"block_pattern_id"`
	// 若人工标记为忽略，加入白名单规则，记录对应的 WhitelistRule ID
	WhitelistRuleID *uint `gorm:"index" json:"whitelist_rule_id"`
	// 人工风险标记：low/medium/high（仅用于展示与纠偏记录，不直接决定拦截）
	HumanRiskLevel string `gorm:"type:varchar(16);index" json:"human_risk_level"`

	// 返回用：该 BlockPattern 当前是否启用
	BlockPatternEnabled *bool `gorm:"-" json:"block_pattern_enabled,omitempty"`

	Decision    string `gorm:"type:varchar(16);index;default:'none'" json:"decision"`
	HumanStatus string `gorm:"type:varchar(32);index;default:'pending'" json:"human_status"`

	// 若进入冷却期，避免重复研判
	CooldownUntil *time.Time `gorm:"index" json:"cooldown_until"`
}

// AIAutoReviewMemory AI自动研判记忆（黑/白，用于跳过重复研判）
// kind: whitelist / blacklist
type AIAutoReviewMemory struct {
	ID        uint           `gorm:"primarykey" json:"id"`
	CreatedAt time.Time      `gorm:"index" json:"created_at"`
	UpdatedAt time.Time      `gorm:"index" json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`

	SiteID uint `gorm:"index" json:"site_id"`

	Kind     string `gorm:"type:varchar(16);index" json:"kind"`
	GroupKey string `gorm:"type:varchar(128);index" json:"group_key"`

	Note string `gorm:"type:text" json:"note"`

	// 过期时间：为空表示永久
	ExpiresAt *time.Time `gorm:"index" json:"expires_at"`
}

// Admin 管理员
type Admin struct {
	ID            uint           `gorm:"primarykey" json:"id"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	DeletedAt     gorm.DeletedAt `gorm:"index" json:"-"`
	Username      string         `gorm:"type:varchar(64);uniqueIndex;not null" json:"username"`
	Password      string         `gorm:"not null" json:"-"`
	TwoFAEnabled  bool           `gorm:"default:false" json:"two_fa_enabled"`
	TwoFASecret   string         `json:"-"`
	LastLoginIP   string         `json:"last_login_ip"`
	LastLoginTime *time.Time     `json:"last_login_time"`
}

// SystemSetting 系统设置（简单键值对）
// 用于保存“站点安全入口路径”等需要在系统设置中展示/调整的配置项
type SystemSetting struct {
	ID        uint           `gorm:"primarykey" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`
	Key       string         `gorm:"type:varchar(191);uniqueIndex;not null" json:"key"`
	Value     string         `gorm:"type:text" json:"value"`
}

// WhitelistRule 规则白名单（用于放行特定路径/请求，避免误报）
type WhitelistRule struct {
	ID          uint           `gorm:"primarykey" json:"id"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	DeletedAt   gorm.DeletedAt `gorm:"index" json:"-"`
	SiteID      uint           `gorm:"index" json:"site_id"`                 // 0表示全局
	Name        string         `gorm:"not null" json:"name"`                 // 规则名称
	Type        string         `gorm:"not null" json:"type"`                 // path, ua, content_type, method, param
	Pattern     string         `gorm:"type:text;not null" json:"pattern"`    // 匹配模式
	PatternType string         `gorm:"default:'prefix'" json:"pattern_type"` // prefix, suffix, contains, exact, regex
	Enabled     bool           `gorm:"default:true" json:"enabled"`
	Description string         `gorm:"type:text" json:"description"`
}

// ACMECertCache 用于存储 autocert(ACME) 的缓存数据（证书/账号密钥等），替代磁盘缓存
// key 由 autocert 生成（可能是域名证书，也可能是 acme_account+key 等内部键）
type ACMECertCache struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `gorm:"index" json:"updated_at"`

	CacheKey string `gorm:"type:varchar(255);uniqueIndex;not null" json:"cache_key"`
	Data     []byte `gorm:"type:longblob" json:"-"`
}

// IPRestriction IP限制规则（旧版，保留兼容）
// 支持IP/IP段/国家归属地限制，以及速率限制
// 多个条件之间是"与"的关系
type IPRestriction struct {
	ID        uint           `gorm:"primarykey" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`

	Name        string `gorm:"type:varchar(255);not null" json:"name"`        // 规则名称
	Description string `gorm:"type:text" json:"description"`                  // 规则描述
	SiteID      uint   `gorm:"index" json:"site_id"`                          // 0表示全局
	Enabled     bool   `gorm:"default:true" json:"enabled"`                   // 是否启用
	Priority    int    `gorm:"default:0" json:"priority"`                     // 优先级，数字越大越优先
	Action      string `gorm:"type:varchar(16);default:'deny'" json:"action"` // allow / deny

	// IP条件
	IPConditionEnabled bool   `gorm:"default:false" json:"ip_condition_enabled"` // 是否启用IP条件
	IPMatchType        string `gorm:"type:varchar(16)" json:"ip_match_type"`     // in / not_in
	IPList             string `gorm:"type:text" json:"ip_list"`                  // IP/CIDR列表，JSON数组

	// 国家条件
	CountryConditionEnabled bool   `gorm:"default:false" json:"country_condition_enabled"` // 是否启用国家条件
	CountryMatchType        string `gorm:"type:varchar(16)" json:"country_match_type"`     // in / not_in
	CountryList             string `gorm:"type:text" json:"country_list"`                  // 国家代码列表，JSON数组

	// 速率限制条件
	RateLimitEnabled bool `gorm:"default:false" json:"rate_limit_enabled"` // 是否启用速率限制
	RateWindow       int  `gorm:"default:60" json:"rate_window"`           // 时间窗口（秒）
	RateLimit        int  `gorm:"default:100" json:"rate_limit"`           // 最大请求数

	// 匹配统计
	MatchCount int64 `gorm:"default:0" json:"match_count"` // 匹配次数
}

// IPRestrictionRule IP限制规则（新版）
// 支持IP/IP段/国家归属地/路径限制，以及速率限制
type IPRestrictionRule struct {
	ID        uint           `gorm:"primarykey" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`

	Name        string `gorm:"type:varchar(255);not null" json:"name"`         // 规则名称
	Description string `gorm:"type:text" json:"description"`                   // 规则描述
	SiteID      uint   `gorm:"index" json:"site_id"`                           // 0表示全局
	Enabled     bool   `gorm:"default:true" json:"enabled"`                    // 是否启用
	Priority    int    `gorm:"default:0" json:"priority"`                      // 优先级，数字越大越优先
	Action      string `gorm:"type:varchar(16);default:'block'" json:"action"` // allow / block

	// IP条件: none / in / not_in
	IPCondition string `gorm:"type:varchar(16);default:'none'" json:"ip_condition"`
	IPList      string `gorm:"type:text" json:"ip_list"` // IP/CIDR列表，JSON数组

	// 国家条件: none / in / not_in
	CountryCondition string `gorm:"type:varchar(16);default:'none'" json:"country_condition"`
	CountryList      string `gorm:"type:text" json:"country_list"` // 国家代码列表，JSON数组

	// 速率限制条件
	RateLimitEnabled  bool `gorm:"default:false" json:"rate_limit_enabled"` // 是否启用速率限制
	RateLimitRequests int  `gorm:"default:100" json:"rate_limit_requests"`  // 最大请求数
	RateLimitWindow   int  `gorm:"default:60" json:"rate_limit_window"`     // 时间窗口（秒）

	// 路径条件: none / in / not_in
	PathCondition string `gorm:"type:varchar(16);default:'none'" json:"path_condition"`
	PathList      string `gorm:"type:text" json:"path_list"` // 路径列表，JSON数组

	// 封禁设置
	BlockDuration int `gorm:"default:0" json:"block_duration"` // 封禁时长（秒），0表示永久封禁

	// 规则有效期
	ExpiresAt *time.Time `gorm:"index" json:"expires_at"` // 规则过期时间，nil表示永久有效
}

// IPBlockRecord IP封禁记录
type IPBlockRecord struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	CreatedAt time.Time `json:"created_at"`
	RuleID    uint      `gorm:"index" json:"rule_id"`                 // 触发的规则ID
	RuleName  string    `gorm:"type:varchar(255)" json:"rule_name"`   // 规则名称
	IP        string    `gorm:"type:varchar(45);index" json:"ip"`     // 被封禁的IP
	Reason    string    `gorm:"type:text" json:"reason"`              // 封禁原因
	ExpiresAt time.Time `gorm:"index" json:"expires_at"`              // 解封时间，零值表示永久
	Permanent bool      `gorm:"default:false" json:"permanent"`       // 是否永久封禁
	SiteID    uint      `gorm:"index" json:"site_id"`                 // 站点ID，0表示全局
	Country   string    `gorm:"type:varchar(8)" json:"country"`       // IP所属国家
	Unblocked bool      `gorm:"default:false;index" json:"unblocked"` // 是否已解封
	Path      string    `gorm:"type:varchar(2048)" json:"path"`       // 触发封禁的请求路径
	RayID     string    `gorm:"type:varchar(64);index" json:"ray_id"` // 触发封禁的请求RayID
}

// ==================== ML行为基线检测模型 ====================

// EndpointBaseline API端点行为基线（ML学习的正常请求模式）
type EndpointBaseline struct {
	ID        uint           `gorm:"primarykey" json:"id"`
	CreatedAt time.Time      `gorm:"index" json:"created_at"`
	UpdatedAt time.Time      `gorm:"index" json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`

	SiteID      uint   `gorm:"index" json:"site_id"`                          // 站点ID
	Method      string `gorm:"type:varchar(16);index" json:"method"`          // HTTP方法
	PathPattern string `gorm:"type:varchar(512);index" json:"path_pattern"`   // 路径模式（支持参数化）
	PathHash    string `gorm:"type:varchar(64);uniqueIndex" json:"path_hash"` // 站点+方法+路径的哈希（确保唯一）

	// 学习状态
	SampleCount   int64      `gorm:"default:0" json:"sample_count"`                             // 样本数量
	LearningPhase string     `gorm:"type:varchar(16);default:'learning'" json:"learning_phase"` // learning / stable / outdated
	LastLearnedAt time.Time  `gorm:"index" json:"last_learned_at"`                              // 最后学习时间
	StableAt      *time.Time `json:"stable_at"`                                                 // 进入稳定期时间

	// 参数特征统计（JSON）
	ParamStats string `gorm:"type:longtext" json:"param_stats"`

	// 请求头特征统计（JSON）
	HeaderStats string `gorm:"type:longtext" json:"header_stats"`

	// 响应特征统计（JSON）
	ResponseStats string `gorm:"type:longtext" json:"response_stats"`

	// 时间分布统计（JSON）
	TimeStats string `gorm:"type:longtext" json:"time_stats"`

	// 请求体特征统计（JSON）
	BodyStats string `gorm:"type:longtext" json:"body_stats"`

	// 阈值配置（可针对端点微调）
	CustomThreshold *float64 `json:"custom_threshold"` // 自定义异常阈值（覆盖全局）

	// 是否启用（可手动禁用某些端点的ML检测）
	Enabled bool `gorm:"default:true" json:"enabled"`
}

// EndpointBaselineParamStats 参数特征统计结构
type EndpointBaselineParamStats struct {
	// 常见参数键及其出现频率
	ParamKeys map[string]float64 `json:"param_keys"`
	// 参数数量统计
	ParamCountMean   float64 `json:"param_count_mean"`
	ParamCountStdDev float64 `json:"param_count_stddev"`
	ParamCountMin    int     `json:"param_count_min"`
	ParamCountMax    int     `json:"param_count_max"`
	// 各参数值长度统计
	ParamValueLengths map[string]ValueLengthStats `json:"param_value_lengths"`
	// 参数值类型分布（数字/字符串/布尔/数组/对象）
	ParamValueTypes map[string]map[string]float64 `json:"param_value_types"`
}

// ValueLengthStats 值长度统计
type ValueLengthStats struct {
	Mean   float64 `json:"mean"`
	StdDev float64 `json:"stddev"`
	Min    int     `json:"min"`
	Max    int     `json:"max"`
	P95    int     `json:"p95"` // 95分位数
}

// EndpointBaselineHeaderStats 请求头特征统计
type EndpointBaselineHeaderStats struct {
	// 常见User-Agent哈希及频率
	UAHashes map[string]float64 `json:"ua_hashes"`
	// 常见Content-Type及频率
	ContentTypes map[string]float64 `json:"content_types"`
	// 常见Header键及频率
	HeaderKeys map[string]float64 `json:"header_keys"`
}

// EndpointBaselineResponseStats 响应特征统计
type EndpointBaselineResponseStats struct {
	// 响应码分布
	StatusCodes map[int]float64 `json:"status_codes"`
	// 响应体大小统计
	BodySizeMean   float64 `json:"body_size_mean"`
	BodySizeStdDev float64 `json:"body_size_stddev"`
	BodySizeMin    int64   `json:"body_size_min"`
	BodySizeMax    int64   `json:"body_size_max"`
}

// EndpointBaselineTimeStats 时间分布统计
type EndpointBaselineTimeStats struct {
	// 按小时的请求频率（0-23）
	HourlyDistribution [24]float64 `json:"hourly_distribution"`
	// 按星期的请求频率（0=周日, 1-6=周一至周六）
	WeekdayDistribution [7]float64 `json:"weekday_distribution"`
	// 请求间隔统计（秒）
	IntervalMean   float64 `json:"interval_mean"`
	IntervalStdDev float64 `json:"interval_stddev"`
}

// EndpointBaselineBodyStats 请求体特征统计
type EndpointBaselineBodyStats struct {
	// 请求体大小统计
	SizeMean   float64 `json:"size_mean"`
	SizeStdDev float64 `json:"size_stddev"`
	SizeMin    int64   `json:"size_min"`
	SizeMax    int64   `json:"size_max"`
	// JSON结构深度统计（如果是JSON）
	JSONDepthMean float64 `json:"json_depth_mean"`
	JSONDepthMax  int     `json:"json_depth_max"`
	// 常见JSON键（如果是JSON）
	JSONKeys map[string]float64 `json:"json_keys"`
}

// MLBaselineConfig ML基线检测配置
type MLBaselineConfig struct {
	ID        uint           `gorm:"primarykey" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"-"`

	Enabled bool `gorm:"default:false" json:"enabled"` // 是否启用ML基线检测

	// 学习配置
	MinSamples         int `gorm:"default:100" json:"min_samples"`            // 开始检测前需要的最小样本数
	LearningWindowDays int `gorm:"default:7" json:"learning_window_days"`     // 学习窗口期（天）
	UpdateIntervalMins int `gorm:"default:60" json:"update_interval_mins"`    // 基线更新间隔（分钟）
	MaxSamplesPerLearn int `gorm:"default:1000" json:"max_samples_per_learn"` // 每次学习最大样本数

	// 检测阈值
	AITriggerThreshold float64 `gorm:"default:80" json:"ai_trigger_threshold"` // 触发AI审计的偏离度阈值（0-100）
	LogThreshold       float64 `gorm:"default:30" json:"log_threshold"`        // 记录到待审查的阈值
	BlockThreshold     float64 `gorm:"default:95" json:"block_threshold"`      // 直接拦截的阈值（极端异常）

	// 各维度权重（总和应为1）
	WeightParam    float64 `gorm:"default:0.3" json:"weight_param"`    // 参数特征权重
	WeightHeader   float64 `gorm:"default:0.2" json:"weight_header"`   // 请求头权重
	WeightBody     float64 `gorm:"default:0.2" json:"weight_body"`     // 请求体权重
	WeightTime     float64 `gorm:"default:0.1" json:"weight_time"`     // 时间分布权重
	WeightResponse float64 `gorm:"default:0.2" json:"weight_response"` // 响应特征权重

	// 排除配置
	ExcludedPaths   string `gorm:"type:text" json:"excluded_paths"`   // 排除的路径模式（JSON数组）
	ExcludedMethods string `gorm:"type:text" json:"excluded_methods"` // 排除的HTTP方法（JSON数组）
}

// PayloadPattern Payload模式记录
// 用于记录已知的请求模式，检测新模式触发AI审查
type PayloadPattern struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`
	UpdatedAt time.Time `gorm:"index" json:"updated_at"`

	SiteID      uint   `gorm:"index" json:"site_id"`
	Method      string `gorm:"type:varchar(16);index" json:"method"`
	PathPattern string `gorm:"type:text" json:"path_pattern"` // 规范化后的路径模式

	// 模式签名（包含方法、路径、参数键、body结构等）
	Signature   string `gorm:"type:text" json:"signature"`
	PatternHash string `gorm:"type:varchar(64);uniqueIndex" json:"pattern_hash"`

	// 状态: pending(待审查) / reviewing(审查中) / safe(安全) / attack(攻击)
	Status string `gorm:"type:varchar(16);index;default:'pending'" json:"status"`

	// 攻击信息（如果被判定为攻击）
	AttackType  string `gorm:"type:varchar(64)" json:"attack_type"`
	BlockRuleID *uint  `gorm:"index" json:"block_rule_id"` // 关联的拦截规则ID

	// AI审查信息
	AIReviewedAt *time.Time `gorm:"index" json:"ai_reviewed_at"`
	AIReason     string     `gorm:"type:longtext" json:"ai_reason"`

	// 统计信息
	FirstSeenAt  time.Time `gorm:"index" json:"first_seen_at"`
	LastSeenAt   time.Time `gorm:"index" json:"last_seen_at"`
	HitCount     int64     `gorm:"default:1" json:"hit_count"`
	FirstSeenIP  string    `gorm:"type:varchar(64)" json:"first_seen_ip"`
	FirstSeenRay string    `gorm:"type:varchar(64)" json:"first_seen_ray"`
}

// MLAnomalyLog ML异常检测日志
type MLAnomalyLog struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`

	SiteID     uint   `gorm:"index" json:"site_id"`
	SiteDomain string `gorm:"type:varchar(255)" json:"site_domain"`
	BaselineID uint   `gorm:"index" json:"baseline_id"` // 关联的基线ID

	// 请求信息
	RayID        string `gorm:"type:varchar(64);index" json:"ray_id"`
	SourceIP     string `gorm:"type:varchar(64);index" json:"source_ip"`
	Method       string `gorm:"type:varchar(16)" json:"method"`
	Path         string `gorm:"type:text" json:"path"`
	TrafficLogID uint   `gorm:"index" json:"traffic_log_id"` // 关联的流量日志ID

	// 异常评分
	AnomalyScore float64 `gorm:"index" json:"anomaly_score"` // 总异常分数（0-100）

	// 各维度评分
	ParamScore    float64 `json:"param_score"`
	HeaderScore   float64 `json:"header_score"`
	BodyScore     float64 `json:"body_score"`
	TimeScore     float64 `json:"time_score"`
	ResponseScore float64 `json:"response_score"`

	// 异常详情
	AnomalyDetails string `gorm:"type:longtext" json:"anomaly_details"` // JSON格式的详细异常说明

	// 处理状态
	TriggeredAI bool   `gorm:"default:false" json:"triggered_ai"`                  // 是否触发了AI审计
	AIReviewID  *uint  `gorm:"index" json:"ai_review_id"`                          // 关联的AI审计项ID
	Decision    string `gorm:"type:varchar(16);default:'pending'" json:"decision"` // pending / normal / attack / ignored
}

// MLDetectionLog ML检测日志（记录ML模型拦截/检测的请求）
type MLDetectionLog struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	// 站点信息
	SiteID     uint   `gorm:"index" json:"site_id"`
	SiteDomain string `gorm:"type:varchar(255)" json:"site_domain"`

	// 请求标识
	RayID         string `gorm:"type:varchar(64);index" json:"ray_id"`
	SourceIP      string `gorm:"type:varchar(64);index" json:"source_ip"`
	SourceCountry string `gorm:"type:varchar(8)" json:"source_country"` // ISO国家代码

	// 请求信息
	Method         string `gorm:"type:varchar(16)" json:"method"`
	Path           string `gorm:"type:text" json:"path"`
	QueryString    string `gorm:"type:text" json:"query_string"`
	RequestHeaders string `gorm:"type:longtext" json:"request_headers"` // JSON
	RequestBody    string `gorm:"type:longtext" json:"request_body"`

	// ML评分
	RiskScore float64 `gorm:"index" json:"risk_score"` // 最终风险分(0-100)
	LGBScore  float64 `json:"lgb_score"`               // LightGBM分数
	IFScore   float64 `json:"if_score"`                // Isolation Forest分数
	LRScore   float64 `json:"lr_score"`                // Logistic Regression分数

	// 决策信息
	Decision        string  `gorm:"type:varchar(16);index" json:"decision"` // allow / review / challenge / block
	InferenceTimeMs float64 `json:"inference_time_ms"`                      // ML推理耗时(毫秒)

	// POW 挑战信息
	ChallengeLevel      string `gorm:"type:varchar(16)" json:"challenge_level"`       // easy / medium / hard / extreme
	ChallengeStatus     string `gorm:"type:varchar(16)" json:"challenge_status"`      // pending / passed / failed / none
	ChallengeTimeMs     int64  `gorm:"default:0" json:"challenge_time_ms"`            // POW 完成耗时(毫秒)
	ChallengeDifficulty int    `gorm:"default:0" json:"challenge_difficulty"`         // POW 难度(前导零数量)

	// 特征快照（JSON）
	Features string `gorm:"type:longtext" json:"features"`

	// AI审计状态
	AIReviewStatus string     `gorm:"type:varchar(32);default:''" json:"ai_review_status"` // 空=不需要审查, pending=待审查, reviewing=审查中, reviewed=已审查, failed=审查失败
	AIReviewedAt   *time.Time `json:"ai_reviewed_at"`
	AIAnalysis     string     `gorm:"type:longtext" json:"ai_analysis"` // AI审计结论

	// 规则转化
	ConvertedToRule bool  `gorm:"default:false" json:"converted_to_rule"` // 是否已转为规则
	PatternID       *uint `gorm:"index" json:"pattern_id"`                // 转化后的规则ID

	// 人工标注
	HumanLabel   string     `gorm:"type:varchar(16)" json:"human_label"` // attack / normal / unknown
	HumanLabelAt *time.Time `json:"human_label_at"`
}

// MLWAFConfig ML-WAF配置
type MLWAFConfig struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	Enabled            bool    `gorm:"default:false" json:"enabled"`
	AutoTrainEnabled   bool    `gorm:"default:false" json:"auto_train_enabled"`
	TrainIntervalHours int     `gorm:"default:24" json:"train_interval_hours"`
	MinSamplesForTrain int     `gorm:"default:1000" json:"min_samples_for_train"`
	LGBWeight          float64 `gorm:"default:0.5" json:"lgb_weight"`
	IFWeight           float64 `gorm:"default:0.3" json:"if_weight"`
	LRWeight           float64 `gorm:"default:0.2" json:"lr_weight"`

	// AI审判阈值 (超过此分数推送给AI分析，但不拦截)
	AIReviewThreshold float64 `gorm:"default:60" json:"ai_review_threshold"`

	// 动态阈值调整开关 (true=智能调整, false=手动设置)
	DynamicThresholdEnabled bool `gorm:"default:false" json:"dynamic_threshold_enabled"`

	// POW 挑战难度阈值 (在一条进度条上，0表示不启用该级别)
	// 分数 >= 阈值 时触发对应难度的 POW 挑战
	POWEasyThreshold    float64 `gorm:"default:40" json:"pow_easy_threshold"`    // 简单难度阈值 (无感2-4秒)
	POWMediumThreshold  float64 `gorm:"default:50" json:"pow_medium_threshold"`  // 中等难度阈值 (手动5-10秒)
	POWHardThreshold    float64 `gorm:"default:60" json:"pow_hard_threshold"`    // 困难难度阈值 (手动10-20秒)
	POWExtremeThreshold float64 `gorm:"default:95" json:"pow_extreme_threshold"` // 终极难度阈值 (手动20-40秒)

	// 动态阈值调整参数
	DynamicEasyMin    float64 `gorm:"default:30" json:"dynamic_easy_min"`    // 简单阈值最小值
	DynamicEasyMax    float64 `gorm:"default:50" json:"dynamic_easy_max"`    // 简单阈值最大值
	DynamicMediumMin  float64 `gorm:"default:45" json:"dynamic_medium_min"`  // 中等阈值最小值
	DynamicMediumMax  float64 `gorm:"default:65" json:"dynamic_medium_max"`  // 中等阈值最大值
	DynamicHardMin    float64 `gorm:"default:55" json:"dynamic_hard_min"`    // 困难阈值最小值
	DynamicHardMax    float64 `gorm:"default:80" json:"dynamic_hard_max"`    // 困难阈值最大值
	DynamicExtremeMin float64 `gorm:"default:85" json:"dynamic_extreme_min"` // 极限阈值最小值
	DynamicExtremeMax float64 `gorm:"default:99" json:"dynamic_extreme_max"` // 极限阈值最大值

	// 当前动态调整后的阈值 (仅在 DynamicThresholdEnabled=true 时使用)
	CurrentEasyThreshold    float64 `gorm:"default:40" json:"current_easy_threshold"`
	CurrentMediumThreshold  float64 `gorm:"default:50" json:"current_medium_threshold"`
	CurrentHardThreshold    float64 `gorm:"default:60" json:"current_hard_threshold"`
	CurrentExtremeThreshold float64 `gorm:"default:95" json:"current_extreme_threshold"`

	// 动态调整统计
	LastThresholdAdjustAt *time.Time `json:"last_threshold_adjust_at"` // 上次调整时间
	AttackRateLast1h      float64    `json:"attack_rate_last_1h"`      // 最近1小时攻击率
	ChallengePassRate     float64    `json:"challenge_pass_rate"`      // 挑战通过率

	// POW 耗时统计 (毫秒)
	AvgPOWTimeEasy    int64   `gorm:"default:0" json:"avg_pow_time_easy"`    // Easy 平均耗时
	AvgPOWTimeMedium  int64   `gorm:"default:0" json:"avg_pow_time_medium"`  // Medium 平均耗时
	AvgPOWTimeHard    int64   `gorm:"default:0" json:"avg_pow_time_hard"`    // Hard 平均耗时
	AvgPOWTimeExtreme int64   `gorm:"default:0" json:"avg_pow_time_extreme"` // Extreme 平均耗时
	POWTimeAnomalyRate float64 `gorm:"default:0" json:"pow_time_anomaly_rate"` // POW 耗时异常率 (过快完成的比例)

	// POW 白名单有效期 (分钟)，挑战通过后 RayID+IP 组合在此时间内无需再次挑战
	POWWhitelistMinutes int `gorm:"default:30" json:"pow_whitelist_minutes"`

	// 人类信任记录保留天数 (不活跃超过此天数的记录将被自动清理，0表示永久保留)
	TrustRetentionDays int `gorm:"default:30" json:"trust_retention_days"`

	// 检测日志保留天数 (超过此天数的日志将被自动清理，0表示永久保留)
	LogRetentionDays int `gorm:"default:7" json:"log_retention_days"`

	// 检测日志最大条数 (超过此数量时清理最旧的记录，0表示不限制)
	MaxLogCount int `gorm:"default:100000" json:"max_log_count"`

	// 模型状态
	ModelVersion  string     `gorm:"type:varchar(32)" json:"model_version"`
	LastTrainedAt *time.Time `json:"last_trained_at"`
	TrainSamples  int        `gorm:"default:0" json:"train_samples"`
}

// POWCompletionLog POW完成记录 - 用于深度学习人类行为特征
type POWCompletionLog struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`

	// 基本信息
	SiteID     uint   `gorm:"index" json:"site_id"`
	SiteDomain string `gorm:"type:varchar(255)" json:"site_domain"`
	RayID      string `gorm:"type:varchar(64);index" json:"ray_id"`
	ClientIP   string `gorm:"type:varchar(64);index" json:"client_ip"`

	// POW 挑战信息
	ChallengeLevel    string  `gorm:"type:varchar(16)" json:"challenge_level"` // easy/medium/hard/extreme
	CompletionTime    int64   `json:"completion_time"`                         // 完成耗时(毫秒)
	OriginalRiskScore float64 `json:"original_risk_score"`                     // 原始风险分数

	// 请求特征 - 用于学习人类行为模式
	UserAgent       string `gorm:"type:varchar(512)" json:"user_agent"`
	AcceptLanguage  string `gorm:"type:varchar(255)" json:"accept_language"`
	AcceptEncoding  string `gorm:"type:varchar(255)" json:"accept_encoding"`
	SecChUa         string `gorm:"type:varchar(512)" json:"sec_ch_ua"`
	SecChUaPlatform string `gorm:"type:varchar(64)" json:"sec_ch_ua_platform"`
	SecChUaMobile   string `gorm:"type:varchar(16)" json:"sec_ch_ua_mobile"`
	Referer         string `gorm:"type:varchar(512)" json:"referer"`

	// 特征哈希 - 用于快速匹配相似特征
	FingerprintHash string `gorm:"type:varchar(64);index" json:"fingerprint_hash"`

	// 后续行为统计（异步更新）
	SubsequentRequests int  `gorm:"default:0" json:"subsequent_requests"`  // 通过后的正常请求数
	TriggeredAttack    bool `gorm:"default:false" json:"triggered_attack"` // 是否触发了攻击检测
}

// HumanTrustScore 人类信任分数 - 基于历史POW完成情况
type HumanTrustScore struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `gorm:"index" json:"updated_at"`

	// 标识 - 使用 RayID 作为用户唯一标识
	RayID    string `gorm:"type:varchar(64);uniqueIndex" json:"ray_id"`    // RayID（浏览器会话标识）
	ClientIP string `gorm:"type:varchar(64);index" json:"client_ip"`       // 最后使用的IP

	// 信任分数 (0-100, 越高越可信是人类)
	TrustScore float64 `gorm:"default:50" json:"trust_score"`

	// 增强信任分数 - 多维度评估
	EnhancedTrustScore    float64 `gorm:"default:50" json:"enhanced_trust_score"`    // 增强信任分数
	BehaviorScore         float64 `gorm:"default:50" json:"behavior_score"`          // 行为信任分数
	DeviceScore           float64 `gorm:"default:70" json:"device_score"`            // 设备信任分数
	LocationScore         float64 `gorm:"default:60" json:"location_score"`           // 地理位置信任分数
	TemporalScore         float64 `gorm:"default:50" json:"temporal_score"`           // 时间模式信任分数
	ConsistencyScore      float64 `gorm:"default:60" json:"consistency_score"`        // 一致性信任分数

	// 统计数据
	TotalPOWCompleted   int   `gorm:"default:0" json:"total_pow_completed"`    // 总完成POW次数
	EasyCompleted       int   `gorm:"default:0" json:"easy_completed"`         // 简单难度完成次数
	MediumCompleted     int   `gorm:"default:0" json:"medium_completed"`       // 中等难度完成次数
	HardCompleted       int   `gorm:"default:0" json:"hard_completed"`         // 困难难度完成次数
	ExtremeCompleted    int   `gorm:"default:0" json:"extreme_completed"`      // 终极难度完成次数
	AvgCompletionTimeMs int64 `gorm:"default:0" json:"avg_completion_time_ms"` // 平均完成时间

	// 行为统计
	TotalNormalRequests int        `gorm:"default:0" json:"total_normal_requests"` // 通过后的正常请求总数
	AttackAttempts      int        `gorm:"default:0" json:"attack_attempts"`       // 攻击尝试次数
	LastSeenAt          *time.Time `json:"last_seen_at"`                           // 最后活动时间

	// 增强特征快照
	LastUserAgent       string `gorm:"type:varchar(512)" json:"last_user_agent"`
	LastAcceptLanguage  string `gorm:"type:varchar(255)" json:"last_accept_language"`
	LastBrowserFamily   string `gorm:"type:varchar(32)" json:"last_browser_family"`   // 浏览器家族
	LastOSFamily        string `gorm:"type:varchar(32)" json:"last_os_family"`          // 操作系统家族
	LastDeviceType      string `gorm:"type:varchar(16)" json:"last_device_type"`        // 设备类型
	LastIPSubnet        string `gorm:"type:varchar(64)" json:"last_ip_subnet"`          // IP子网段
}

// MLTrainingSample ML训练样本 - 独立存储的训练数据集
type MLTrainingSample struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	// 来源信息
	SourceType string `gorm:"type:varchar(32);index" json:"source_type"` // attack_log, traffic_log, ml_detection, ai_review, human_label
	SourceID   uint   `gorm:"index" json:"source_id"`                    // 来源记录ID

	// 站点信息
	SiteID     uint   `gorm:"index" json:"site_id"`
	SiteDomain string `gorm:"type:varchar(255)" json:"site_domain"`

	// 请求信息
	RayID          string `gorm:"type:varchar(64);index" json:"ray_id"`
	SourceIP       string `gorm:"type:varchar(64);index" json:"source_ip"`
	SourceCountry  string `gorm:"type:varchar(8)" json:"source_country"`
	Method         string `gorm:"type:varchar(16)" json:"method"`
	Path           string `gorm:"type:text" json:"path"`
	QueryString    string `gorm:"type:text" json:"query_string"`
	RequestHeaders string `gorm:"type:longtext" json:"request_headers"`
	RequestBody    string `gorm:"type:longtext" json:"request_body"`
	UserAgent      string `gorm:"type:varchar(512)" json:"user_agent"`

	// 标签
	Label string `gorm:"type:varchar(16);index" json:"label"` // attack, normal

	// 质量标记
	IsHighQuality bool   `gorm:"default:false;index" json:"is_high_quality"` // 是否高质量样本（AI确认或人工标注）
	LabelSource   string `gorm:"type:varchar(32)" json:"label_source"`       // rule, ai, human

	// 攻击信息（如果是攻击样本）
	AttackType     string `gorm:"type:varchar(64)" json:"attack_type"`
	MatchedPattern string `gorm:"type:text" json:"matched_pattern"`

	// 特征快照（JSON）- 用于训练
	Features string `gorm:"type:longtext" json:"features"`

	// 是否已用于训练
	UsedInTraining   bool       `gorm:"default:false;index" json:"used_in_training"`
	LastTrainedAt    *time.Time `json:"last_trained_at"`
	TrainingVersion  string     `gorm:"type:varchar(32)" json:"training_version"` // 使用此样本的模型版本
}


// MLTrainingHistory ML训练历史记录
type MLTrainingHistory struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`

	// 训练信息
	ModelVersion   string `gorm:"type:varchar(32);index" json:"model_version"`
	TotalSamples   int    `json:"total_samples"`
	AttackSamples  int    `json:"attack_samples"`
	NormalSamples  int    `json:"normal_samples"`
	HighQualitySamples int `json:"high_quality_samples"`

	// 训练指标
	LGBAUC    float64 `json:"lgb_auc"`
	IFAUC     float64 `json:"if_auc"`
	LRAUC     float64 `json:"lr_auc"`
	FinalAUC  float64 `json:"final_auc"`

	// 训练来源统计 (JSON)
	SourceStats string `gorm:"type:text" json:"source_stats"`

	// 训练状态
	Status   string `gorm:"type:varchar(16);default:'success'" json:"status"` // success / failed
	Message  string `gorm:"type:text" json:"message"`
	Duration int64  `json:"duration"` // 训练耗时(毫秒)

	// 自动评分结果
	EvaluationDone bool    `gorm:"default:false" json:"evaluation_done"`
	EvaluationAt   *time.Time `json:"evaluation_at"`
}

// MLModelEvaluation 模型评分记录
type MLModelEvaluation struct {
	ID        uint      `gorm:"primarykey" json:"id"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`

	// 关联训练
	TrainingHistoryID uint   `gorm:"index" json:"training_history_id"`
	ModelVersion      string `gorm:"type:varchar(32);index" json:"model_version"`

	// 评分配置
	LowCount   int     `json:"low_count"`
	HighCount  int     `json:"high_count"`
	Threshold  float64 `json:"threshold"`

	// 评分指标
	TotalSamples    int     `json:"total_samples"`
	AgreementRate   float64 `json:"agreement_rate"`   // ML与AI一致率
	MLAttackAIAttack int    `json:"ml_attack_ai_attack"` // TP
	MLAttackAINormal int    `json:"ml_attack_ai_normal"` // FP
	MLNormalAIAttack int    `json:"ml_normal_ai_attack"` // FN
	MLNormalAINormal int    `json:"ml_normal_ai_normal"` // TN
	Precision       float64 `json:"precision"`
	Recall          float64 `json:"recall"`
	F1Score         float64 `json:"f1_score"`

	// 详细结果 (JSON)
	Results string `gorm:"type:longtext" json:"results"`

	// 状态
	Status  string `gorm:"type:varchar(16);default:'success'" json:"status"`
	Message string `gorm:"type:text" json:"message"`
}
