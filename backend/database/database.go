package database

import (
	"aegiswaf/config"
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/go-redis/redis/v8"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var DB *gorm.DB
var RedisClient *redis.Client
var ctx = context.Background()

func InitDB() {
	cfg := config.AppConfig.Database
	dsn := fmt.Sprintf("%s:%s@tcp(%s:%s)/%s?charset=utf8mb4&parseTime=True&loc=Local",
		cfg.User, cfg.Password, cfg.Host, cfg.Port, cfg.DBName)

	var err error
	DB, err = gorm.Open(mysql.Open(dsn), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Error), // 只显示 ERROR 级别日志
	})
	if err != nil {
		log.Fatal("数据库连接失败:", err)
	}

	sqlDB, err := DB.DB()
	if err != nil {
		log.Fatal("获取数据库实例失败:", err)
	}

	sqlDB.SetMaxIdleConns(10)
	sqlDB.SetMaxOpenConns(100)
	sqlDB.SetConnMaxLifetime(time.Hour)

	log.Println("数据库连接成功")
}

func InitRedis() {
	cfg := config.AppConfig.Redis
	RedisClient = redis.NewClient(&redis.Options{
		Addr:     fmt.Sprintf("%s:%s", cfg.Host, cfg.Port),
		Password: cfg.Password,
		DB:       cfg.DB,
	})

	_, err := RedisClient.Ping(ctx).Result()
	if err != nil {
		log.Fatal("Redis连接失败:", err)
	}

	log.Println("Redis连接成功")
}

func AutoMigrate() {
	// 兼容旧表：若 sites.domain 之前是 TEXT/BLOB，会导致 uniqueIndex 创建失败
	// 这里在迁移前做一次保守修复，避免服务启动直接失败。
	if DB != nil {
		if DB.Migrator().HasTable(&Site{}) {
			if err := DB.Exec("ALTER TABLE sites MODIFY COLUMN domain VARCHAR(255) NOT NULL").Error; err != nil {
				log.Printf("修复 sites.domain 类型失败(可能需要ALTER权限): %v", err)
			}
		}
	}

	err := DB.AutoMigrate(
		&Site{},
		&SiteCertificate{},
		&ACMEAccountKey{},
		&ACMECertCache{},
		&SSLIssueTask{},
		&AttackLog{},
		&TrafficLog{},
		&AIAutoReviewCursor{},
		&AIAutoReviewItem{},
		&AIAutoReviewMemory{},
		&AttackerProfile{},
		&AttackerProfileConfig{},
		&AttackPattern{},
		&AIConfig{},
		&Admin{},
		&WhitelistIP{},
		&SystemSetting{},
		&RuleSet{},
		&WhitelistRule{},
		&IPRestriction{},
		&IPRestrictionRule{},
		&IPBlockRecord{},
		// ML基线检测模型
		&EndpointBaseline{},
		&MLBaselineConfig{},
		&MLAnomalyLog{},
		// Payload模式检测
		&PayloadPattern{},
		// ML-WAF检测日志
		&MLDetectionLog{},
		&MLWAFConfig{},
		// POW 人类学习
		&POWCompletionLog{},
		&HumanTrustScore{},
		// ML训练样本
		&MLTrainingSample{},
		// ML训练历史和评分
		&MLTrainingHistory{},
		&MLModelEvaluation{},
	)
	if err != nil {
		// 兜底：如果是 domain 索引/类型导致的 1170，再尝试修复后重跑一次
		if strings.Contains(err.Error(), "1170") && strings.Contains(strings.ToLower(err.Error()), "domain") {
			if fixErr := DB.Exec("ALTER TABLE sites MODIFY COLUMN domain VARCHAR(255) NOT NULL").Error; fixErr == nil {
				retryErr := DB.AutoMigrate(
					&Site{},
					&SiteCertificate{},
					&ACMEAccountKey{},
					&ACMECertCache{},
					&SSLIssueTask{},
					&AttackLog{},
					&TrafficLog{},
					&AIAutoReviewCursor{},
					&AIAutoReviewItem{},
					&AIAutoReviewMemory{},
					&AttackerProfile{},
					&AttackerProfileConfig{},
					&AttackPattern{},
					&AIConfig{},
					&Admin{},
					&WhitelistIP{},
					&SystemSetting{},
					&RuleSet{},
					&WhitelistRule{},
					&IPRestriction{},
					&IPRestrictionRule{},
					&IPBlockRecord{},
					// ML基线检测模型
					&EndpointBaseline{},
					&MLBaselineConfig{},
					&MLAnomalyLog{},
					// Payload模式检测
					&PayloadPattern{},
					// ML-WAF检测日志
					&MLDetectionLog{},
					&MLWAFConfig{},
				)
				if retryErr == nil {
					log.Println("数据库迁移完成")
					return
				}
				err = retryErr
			}
		}
		log.Fatal("数据库迁移失败:", err)
	}
	ensureAttackPatternsIndexes()
	resetStuckTasks()
	log.Println("数据库迁移完成")
}

func ensureAttackPatternsIndexes() {
	if DB == nil {
		return
	}
	// 关键性能索引：GetPatternsByRuleSet 使用 ruleset_id + soft delete + created_at 排序
	// 若缺失会导致全表扫描 + filesort，接口表现为“查看规则卡死”。
	indexName := "idx_attack_patterns_ruleset_deleted_created"
	if DB.Migrator().HasIndex(&AttackPattern{}, indexName) {
		return
	}

	err := DB.Exec("CREATE INDEX " + indexName + " ON attack_patterns (ruleset_id, deleted_at, created_at)").Error
	if err != nil {
		// 权限不足或并发重复创建都不应让服务启动失败；仅记录日志。
		log.Printf("创建索引 %s 失败: %v", indexName, err)
		return
	}
	log.Printf("已创建索引 %s", indexName)
}

// resetStuckTasks 重置服务重启前卡住的任务（running/pending 状态）
func resetStuckTasks() {
	if DB == nil {
		return
	}
	// 重置 AttackerProfile 中 running/pending 状态的任务为 failed
	result := DB.Model(&AttackerProfile{}).
		Where("status IN ?", []string{"running", "pending"}).
		Updates(map[string]any{"status": "failed", "error": "服务重启，任务中断"})
	if result.RowsAffected > 0 {
		log.Printf("重置 %d 个卡住的画像任务", result.RowsAffected)
	}
}

// EnsureSeedData 确保系统可用的基础数据存在（默认管理员、默认AI配置）
func EnsureSeedData() {
	ensureDefaultAdmin()
	ensureDefaultAIConfig()
	ensureDefaultSystemSettings()
	ensureDefaultRuleSets()
}

func ensureDefaultAdmin() {
	username := config.AppConfig.Security.AdminUsername
	password := config.AppConfig.Security.AdminPassword
	if username == "" || password == "" {
		return
	}

	hashedPassword, hashErr := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if hashErr != nil {
		log.Printf("管理员密码加密失败: %v", hashErr)
		return
	}

	var admin Admin
	err := DB.Where("username = ?", username).First(&admin).Error
	if err == nil {
		// 用户存在，强制更新密码以匹配配置文件
		if updateErr := DB.Model(&admin).Update("password", string(hashedPassword)).Error; updateErr != nil {
			log.Printf("更新管理员密码失败: %v", updateErr)
		} else {
			log.Printf("已同步管理员密码(%s)至数据库", username)
		}
		return
	}

	if !errors.Is(err, gorm.ErrRecordNotFound) {
		log.Printf("查询管理员失败: %v", err)
		return
	}

	// 用户不存在，创建新用户
	admin = Admin{
		Username: username,
		Password: string(hashedPassword),
	}
	if createErr := DB.Create(&admin).Error; createErr != nil {
		log.Printf("创建默认管理员失败: %v", createErr)
		return
	}
	log.Printf("已创建默认管理员账号: %s", username)
}

func ensureDefaultAIConfig() {
	var ai AIConfig
	err := DB.First(&ai).Error
	if err == nil {
		return
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		log.Printf("查询AI配置失败: %v", err)
		return
	}

	ai = AIConfig{
		Enabled:           false,
		SecurityThreshold: 0.7,
		AutoBlock:         true,
		AutoAddPattern:    true,
		PresetPrompts:     DefaultAIPresetPrompts(),
	}
	if createErr := DB.Create(&ai).Error; createErr != nil {
		log.Printf("创建默认AI配置失败: %v", createErr)
		return
	}
	log.Println("已创建默认AI配置")
}

func ensureDefaultSystemSettings() {
	// public_api_enabled: 是否启用默认 /api 入口（用于“安全入口路径”场景）
	ensureSettingDefault("public_api_enabled", "true")
	// admin_path: 管理入口路径（用于展示/引导；路由前缀仍以 config 为准）
	if config.AppConfig != nil {
		ensureSettingDefault("admin_path", config.AppConfig.Server.AdminPath)
	}

	// GeoIP 自动更新（可选）：由后台配置下载源与更新周期
	ensureSettingDefault("geoip_auto_update_enabled", "false")
	ensureSettingDefault("geoip_update_interval_hours", "24")
	ensureSettingDefault("geoip_update_url", "")
	ensureSettingDefault("geoip_last_update_unix", "0")
	ensureSettingDefault("geoip_last_error", "")
	ensureSettingDefault("geoip_update_etag", "")
	ensureSettingDefault("geoip_update_last_modified", "")

	// 日志保留（0=无限）
	ensureSettingDefault("traffic_log_retention_days", "0")
	ensureSettingDefault("attack_log_retention_days", "0")

	// ACME 账号列表（JSON 数组，例如 ["a@b.com","c@d.com"]）
	ensureSettingDefault("acme_accounts", "[]")

	// AI 自动研判（默认关闭，避免意外消耗/误封）
	ensureSettingDefault("ai_auto_review_enabled", "false")
	ensureSettingDefault("ai_auto_review_interval_seconds", "300")
	ensureSettingDefault("ai_auto_review_window_minutes", "60")
	ensureSettingDefault("ai_auto_review_max_ai_calls", "10")
	ensureSettingDefault("ai_auto_review_min_hits", "3")
	ensureSettingDefault("ai_auto_review_cooldown_hours", "24")
}

func ensureSettingDefault(key string, value string) {
	if key == "" {
		return
	}
	if value == "" {
		value = ""
	}

	var setting SystemSetting
	err := DB.Where("`key` = ?", key).First(&setting).Error
	if err == nil {
		return
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		log.Printf("查询系统设置失败(%s): %v", key, err)
		return
	}

	setting = SystemSetting{Key: key, Value: value}
	if createErr := DB.Create(&setting).Error; createErr != nil {
		log.Printf("创建系统设置失败(%s): %v", key, createErr)
		return
	}
}

func GetSetting(key string) (string, bool) {
	if key == "" {
		return "", false
	}
	var setting SystemSetting
	err := DB.Where("`key` = ?", key).First(&setting).Error
	if err != nil {
		return "", false
	}
	return setting.Value, true
}

func SetSetting(key string, value string) error {
	if key == "" {
		return errors.New("empty key")
	}
	var setting SystemSetting
	err := DB.Where("`key` = ?", key).First(&setting).Error
	if err == nil {
		setting.Value = value
		return DB.Save(&setting).Error
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		setting = SystemSetting{Key: key, Value: value}
		return DB.Create(&setting).Error
	}
	return err
}

// ensureDefaultRuleSets 初始化默认规则库
func ensureDefaultRuleSets() {
	// AI研判规则库 (ID=1) - AI自动添加的规则
	ensureRuleSet(1, "AI研判规则库", "由AI自动识别并添加的攻击特征", "builtin", "AI", "", true)
	// 自定义规则库 (ID=2) - 用户手动添加的规则
	ensureRuleSet(2, "自定义规则库", "手动添加的自定义攻击特征规则", "custom", "user", "", true)

	// 更新各规则库的规则数量
	updateRuleSetCounts()
}

func ensureRuleSet(id uint, name, description, rsType, source, version string, editable bool) {
	var rs RuleSet
	// 使用 Unscoped 查询，包括被软删除的记录
	err := DB.Unscoped().Where("id = ?", id).First(&rs).Error
	if err == nil {
		// 如果存在（包括被软删除的），恢复并更新
		DB.Unscoped().Model(&RuleSet{}).Where("id = ?", id).Updates(map[string]interface{}{
			"deleted_at":  nil,
			"name":        name,
			"description": description,
			"type":        rsType,
			"source":      source,
			"enabled":     true,
			"editable":    editable,
		})
		return
	}
	rs = RuleSet{
		Name:        name,
		Description: description,
		Type:        rsType,
		Source:      source,
		Version:     version,
		Enabled:     true,
		Editable:    editable,
	}
	rs.ID = id
	DB.Create(&rs)
}

func updateRuleSetCounts() {
	var ruleSets []RuleSet
	DB.Find(&ruleSets)
	for _, rs := range ruleSets {
		var count int64
		DB.Model(&AttackPattern{}).Where("ruleset_id = ? AND deleted_at IS NULL", rs.ID).Count(&count)
		DB.Model(&RuleSet{}).Where("id = ?", rs.ID).Update("rule_count", count)
	}
}
