package handlers

import (
	"aegiswaf/config"
	"aegiswaf/database"
	"aegiswaf/waf"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// ==================== 系统设置 ====================

// GetSystemSettings 获取系统设置
func GetSystemSettings(c *gin.Context) {
	adminPath := config.AppConfig.Server.AdminPath
	if v, ok := database.GetSetting("admin_path"); ok && strings.TrimSpace(v) != "" {
		adminPath = v
	}
	publicAPIEnabled := true
	if v, ok := database.GetSetting("public_api_enabled"); ok {
		publicAPIEnabled = strings.EqualFold(strings.TrimSpace(v), "true")
	}

	geoipEnabled := false
	if v, ok := database.GetSetting("geoip_auto_update_enabled"); ok {
		geoipEnabled = strings.EqualFold(strings.TrimSpace(v), "true")
	}
	geoipIntervalHours := 24
	if v, ok := database.GetSetting("geoip_update_interval_hours"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			geoipIntervalHours = n
		}
	}
	geoipURL := ""
	if v, ok := database.GetSetting("geoip_update_url"); ok {
		geoipURL = strings.TrimSpace(v)
	}
	geoipLastUpdate := ""
	if v, ok := database.GetSetting("geoip_last_update_unix"); ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n > 0 {
			geoipLastUpdate = time.Unix(n, 0).Format(time.RFC3339)
		}
	}
	geoipLastError := ""
	if v, ok := database.GetSetting("geoip_last_error"); ok {
		geoipLastError = strings.TrimSpace(v)
	}
	geoipEffectivePath := waf.ResolveGeoIPDBPath()

	secureEntryEnabled := false
	if v, ok := database.GetSetting("secure_entry_enabled"); ok {
		secureEntryEnabled = strings.EqualFold(strings.TrimSpace(v), "true")
	}
	secureEntryPath := ""
	if v, ok := database.GetSetting("secure_entry_path"); ok {
		secureEntryPath = strings.TrimSpace(v)
	}

	geoipIntervalDays := 0
	if v, ok := database.GetSetting("geoip_update_interval_days"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
			geoipIntervalDays = n
		}
	}
	geoipIntervalMinutes := 0
	if v, ok := database.GetSetting("geoip_update_interval_minutes"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
			geoipIntervalMinutes = n
		}
	}
	geoipIntervalSeconds := 0
	if v, ok := database.GetSetting("geoip_update_interval_seconds"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
			geoipIntervalSeconds = n
		}
	}

	trafficLogRetentionDays := 0
	if v, ok := database.GetSetting("traffic_log_retention_days"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
			trafficLogRetentionDays = n
		}
	}
	attackLogRetentionDays := 0
	if v, ok := database.GetSetting("attack_log_retention_days"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
			attackLogRetentionDays = n
		}
	}
	aiReviewLogRetentionDays := 0
	if v, ok := database.GetSetting("ai_review_log_retention_days"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
			aiReviewLogRetentionDays = n
		}
	}
	aiProfileLogRetentionDays := 0
	if v, ok := database.GetSetting("ai_profile_log_retention_days"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
			aiProfileLogRetentionDays = n
		}
	}

	var acmeAccounts []string
	if v, ok := database.GetSetting("acme_accounts"); ok && strings.TrimSpace(v) != "" {
		_ = json.Unmarshal([]byte(v), &acmeAccounts)
	}
	if acmeAccounts == nil {
		acmeAccounts = []string{}
	}

	zeroSSLEABKID := ""
	if v, ok := database.GetSetting("zerossl_eab_kid"); ok {
		zeroSSLEABKID = strings.TrimSpace(v)
	}
	zeroSSLEABHMACKeySet := false
	if v, ok := database.GetSetting("zerossl_eab_hmac_key"); ok {
		zeroSSLEABHMACKeySet = strings.TrimSpace(v) != ""
	}

	aiAutoReviewEnabled := false
	if v, ok := database.GetSetting("ai_auto_review_enabled"); ok {
		aiAutoReviewEnabled = strings.EqualFold(strings.TrimSpace(v), "true")
	}

	c.JSON(http.StatusOK, gin.H{"data": gin.H{
		"admin_path": adminPath, "public_api_enabled": publicAPIEnabled,
		"admin_api_entry_hint": strings.TrimRight(adminPath, "/") + "/api",
		"secure_entry_enabled": secureEntryEnabled, "secure_entry_path": secureEntryPath,
		"geoip_auto_update_enabled": geoipEnabled, "geoip_update_interval_hours": geoipIntervalHours,
		"geoip_update_interval_days": geoipIntervalDays, "geoip_update_interval_minutes": geoipIntervalMinutes,
		"geoip_update_interval_seconds": geoipIntervalSeconds, "geoip_update_url": geoipURL,
		"geoip_effective_db_path": geoipEffectivePath, "geoip_last_update": geoipLastUpdate,
		"geoip_last_error": geoipLastError, "traffic_log_retention_days": trafficLogRetentionDays,
		"attack_log_retention_days": attackLogRetentionDays, "ai_review_log_retention_days": aiReviewLogRetentionDays,
		"ai_profile_log_retention_days": aiProfileLogRetentionDays, "acme_accounts": acmeAccounts,
		"zerossl_eab_kid": zeroSSLEABKID, "zerossl_eab_hmac_key_set": zeroSSLEABHMACKeySet,
		"ai_auto_review_enabled": aiAutoReviewEnabled,
	}})
}

// UpdateSystemSettings 更新系统设置
func UpdateSystemSettings(c *gin.Context) {
	var req struct {
		AdminPath                 *string   `json:"admin_path"`
		PublicAPIEnabled          *bool     `json:"public_api_enabled"`
		SecureEntryEnabled        *bool     `json:"secure_entry_enabled"`
		SecureEntryPath           *string   `json:"secure_entry_path"`
		GeoIPEnabled              *bool     `json:"geoip_auto_update_enabled"`
		GeoIPIntervalH            *int      `json:"geoip_update_interval_hours"`
		GeoIPIntervalDays         *int      `json:"geoip_update_interval_days"`
		GeoIPIntervalMinutes      *int      `json:"geoip_update_interval_minutes"`
		GeoIPIntervalSeconds      *int      `json:"geoip_update_interval_seconds"`
		GeoIPUpdateURL            *string   `json:"geoip_update_url"`
		TrafficLogRetentionDays   *int      `json:"traffic_log_retention_days"`
		AttackLogRetentionDays    *int      `json:"attack_log_retention_days"`
		AIReviewLogRetentionDays  *int      `json:"ai_review_log_retention_days"`
		AIProfileLogRetentionDays *int      `json:"ai_profile_log_retention_days"`
		ACMEAccounts              *[]string `json:"acme_accounts"`
		ZeroSSLEABKID             *string   `json:"zerossl_eab_kid"`
		ZeroSSLEABHMACKey         *string   `json:"zerossl_eab_hmac_key"`
		AIAutoReviewEnabled       *bool     `json:"ai_auto_review_enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if req.AdminPath != nil {
		value := strings.TrimSpace(*req.AdminPath)
		if value == "" {
			value = config.AppConfig.Server.AdminPath
		}
		if !strings.HasPrefix(value, "/") {
			value = "/" + value
		}
		_ = database.SetSetting("admin_path", value)
	}
	if req.PublicAPIEnabled != nil {
		value := "false"
		if *req.PublicAPIEnabled {
			value = "true"
		}
		_ = database.SetSetting("public_api_enabled", value)
	}
	if req.AIAutoReviewEnabled != nil {
		value := "false"
		if *req.AIAutoReviewEnabled {
			value = "true"
		}
		_ = database.SetSetting("ai_auto_review_enabled", value)
	}
	if req.SecureEntryEnabled != nil {
		value := "false"
		if *req.SecureEntryEnabled {
			value = "true"
		}
		_ = database.SetSetting("secure_entry_enabled", value)
	}
	if req.SecureEntryPath != nil {
		value := strings.TrimSpace(*req.SecureEntryPath)
		if value != "" && !strings.HasPrefix(value, "/") {
			value = "/" + value
		}
		_ = database.SetSetting("secure_entry_path", value)
	}
	if req.GeoIPEnabled != nil {
		value := "false"
		if *req.GeoIPEnabled {
			value = "true"
		}
		_ = database.SetSetting("geoip_auto_update_enabled", value)
	}
	if req.GeoIPIntervalH != nil {
		v := *req.GeoIPIntervalH
		if v < 1 {
			v = 1
		}
		if v > 720 {
			v = 720
		}
		_ = database.SetSetting("geoip_update_interval_hours", strconv.Itoa(v))
	}
	if req.GeoIPUpdateURL != nil {
		_ = database.SetSetting("geoip_update_url", strings.TrimSpace(*req.GeoIPUpdateURL))
	}
	if req.GeoIPIntervalDays != nil {
		v := *req.GeoIPIntervalDays
		if v < 0 {
			v = 0
		}
		_ = database.SetSetting("geoip_update_interval_days", strconv.Itoa(v))
	}
	if req.GeoIPIntervalMinutes != nil {
		v := *req.GeoIPIntervalMinutes
		if v < 0 {
			v = 0
		}
		if v > 59 {
			v = 59
		}
		_ = database.SetSetting("geoip_update_interval_minutes", strconv.Itoa(v))
	}
	if req.GeoIPIntervalSeconds != nil {
		v := *req.GeoIPIntervalSeconds
		if v < 0 {
			v = 0
		}
		if v > 59 {
			v = 59
		}
		_ = database.SetSetting("geoip_update_interval_seconds", strconv.Itoa(v))
	}
	if req.TrafficLogRetentionDays != nil {
		v := *req.TrafficLogRetentionDays
		if v < 0 {
			v = 0
		}
		_ = database.SetSetting("traffic_log_retention_days", strconv.Itoa(v))
	}
	if req.AttackLogRetentionDays != nil {
		v := *req.AttackLogRetentionDays
		if v < 0 {
			v = 0
		}
		_ = database.SetSetting("attack_log_retention_days", strconv.Itoa(v))
	}
	if req.AIReviewLogRetentionDays != nil {
		v := *req.AIReviewLogRetentionDays
		if v < 0 {
			v = 0
		}
		_ = database.SetSetting("ai_review_log_retention_days", strconv.Itoa(v))
	}
	if req.AIProfileLogRetentionDays != nil {
		v := *req.AIProfileLogRetentionDays
		if v < 0 {
			v = 0
		}
		_ = database.SetSetting("ai_profile_log_retention_days", strconv.Itoa(v))
	}
	if req.ACMEAccounts != nil {
		raw, _ := json.Marshal(*req.ACMEAccounts)
		_ = database.SetSetting("acme_accounts", string(raw))
	}
	if req.ZeroSSLEABKID != nil {
		_ = database.SetSetting("zerossl_eab_kid", strings.TrimSpace(*req.ZeroSSLEABKID))
	}
	if req.ZeroSSLEABHMACKey != nil {
		_ = database.SetSetting("zerossl_eab_hmac_key", strings.TrimSpace(*req.ZeroSSLEABHMACKey))
	}

	GetSystemSettings(c)
}
