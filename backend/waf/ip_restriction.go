package waf

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"aegiswaf/database"
)

// IPRestrictionResult IP限制检查结果
type IPRestrictionResult struct {
	Blocked   bool   // 是否被阻止
	RuleName  string // 匹配的规则名称
	RuleID    uint   // 匹配的规则ID
	Reason    string // 阻止原因
	Action    string // allow/block
	RateLimit bool   // 是否因速率限制被阻止
}

// IPRestrictionRuleCache 缓存规则，避免频繁查询数据库
type IPRestrictionRuleCache struct {
	mu           sync.RWMutex
	rules        []database.IPRestrictionRule
	enabled      bool
	lastUpdate   time.Time
	cacheTimeout time.Duration
}

var ipRestrictionRuleCache = &IPRestrictionRuleCache{
	cacheTimeout: 10 * time.Second,
}

// refreshCache 刷新缓存
func (c *IPRestrictionRuleCache) refreshCache() {
	c.mu.Lock()
	defer c.mu.Unlock()

	// 检查功能是否启用
	var setting database.SystemSetting
	if err := database.DB.Where("`key` = ?", "ip_restriction_enabled").First(&setting).Error; err != nil {
		c.enabled = false
	} else {
		c.enabled = setting.Value == "true"
	}

	if !c.enabled {
		c.rules = nil
		c.lastUpdate = time.Now()
		return
	}

	// 获取所有启用的规则
	var rules []database.IPRestrictionRule
	database.DB.Where("enabled = ?", true).Order("priority DESC, id ASC").Find(&rules)
	c.rules = rules
	c.lastUpdate = time.Now()
}

// getRules 获取规则（带缓存）
func (c *IPRestrictionRuleCache) getRules() (bool, []database.IPRestrictionRule) {
	c.mu.RLock()
	if time.Since(c.lastUpdate) < c.cacheTimeout {
		enabled := c.enabled
		rules := c.rules
		c.mu.RUnlock()
		return enabled, rules
	}
	c.mu.RUnlock()

	c.refreshCache()

	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.enabled, c.rules
}

// CheckIPRestriction 检查IP限制
func CheckIPRestriction(r *http.Request, siteID uint) IPRestrictionResult {
	clientIP := clientIPFromRequest(r)

	// 首先检查该IP是否已被封禁（从Redis快速检查）
	if isIPBlocked(clientIP) {
		return IPRestrictionResult{
			Blocked:  true,
			Reason:   "该IP已被封禁",
			RuleName: "已封禁IP",
		}
	}

	enabled, rules := ipRestrictionRuleCache.getRules()
	if !enabled || len(rules) == 0 {
		return IPRestrictionResult{Blocked: false}
	}

	country := strings.ToUpper(strings.TrimSpace(GetCountry(clientIP)))
	path := r.URL.Path
	rayID := r.Header.Get("X-Ray-ID")

	for _, rule := range rules {
		// 检查站点匹配：0表示全局，或者站点ID匹配
		if rule.SiteID != 0 && rule.SiteID != siteID {
			continue
		}

		// 检查所有条件（与关系）
		allConditionsMet := true

		// IP条件
		if rule.IPCondition != "" && rule.IPCondition != "none" {
			ipMatch := checkIPMatchRule(clientIP, rule.IPList, rule.IPCondition)
			if !ipMatch {
				allConditionsMet = false
			}
		}

		// 国家条件
		if allConditionsMet && rule.CountryCondition != "" && rule.CountryCondition != "none" {
			countryMatch := checkCountryMatchRule(country, rule.CountryList, rule.CountryCondition)
			if !countryMatch {
				allConditionsMet = false
			}
		}

		// 路径条件
		if allConditionsMet && rule.PathCondition != "" && rule.PathCondition != "none" {
			pathMatch := checkPathMatchRule(path, rule.PathList, rule.PathCondition)
			if !pathMatch {
				allConditionsMet = false
			}
		}

		// 速率限制条件
		if allConditionsMet && rule.RateLimitEnabled {
			rateLimitExceeded := checkRateLimitRule(clientIP, rule.ID, rule.RateLimitWindow, rule.RateLimitRequests)
			if !rateLimitExceeded {
				allConditionsMet = false
			}
		}

		// 所有条件都满足
		if allConditionsMet {
			if rule.Action == "block" {
				reason := buildBlockReasonRule(&rule, clientIP, country, path)

				// 记录封禁并写入Redis
				blockIP(clientIP, &rule, reason, country, siteID, path, rayID)

				return IPRestrictionResult{
					Blocked:   true,
					RuleName:  rule.Name,
					RuleID:    rule.ID,
					Reason:    reason,
					Action:    rule.Action,
					RateLimit: rule.RateLimitEnabled,
				}
			} else if rule.Action == "allow" {
				// 明确允许，跳过后续检查
				return IPRestrictionResult{
					Blocked:  false,
					RuleName: rule.Name,
					RuleID:   rule.ID,
					Action:   rule.Action,
				}
			}
		}
	}

	return IPRestrictionResult{Blocked: false}
}

// isIPBlocked 检查IP是否在封禁列表中
func isIPBlocked(ip string) bool {
	if database.RedisClient == nil {
		return false
	}

	key := "waf:ip_blocked:" + ip
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	exists, err := database.RedisClient.Exists(ctx, key).Result()
	if err != nil {
		return false
	}
	return exists > 0
}

// blockIP 封禁IP
func blockIP(ip string, rule *database.IPRestrictionRule, reason, country string, siteID uint, path, rayID string) {
	// 创建封禁记录
	record := database.IPBlockRecord{
		RuleID:    rule.ID,
		RuleName:  rule.Name,
		IP:        ip,
		Reason:    reason,
		Country:   country,
		SiteID:    siteID,
		Permanent: rule.BlockDuration == 0,
		Path:      path,
		RayID:     rayID,
	}

	if rule.BlockDuration > 0 {
		record.ExpiresAt = time.Now().Add(time.Duration(rule.BlockDuration) * time.Second)
	}

	// 异步写入数据库
	go func() {
		if err := database.DB.Create(&record).Error; err != nil {
			log.Printf("创建封禁记录失败: %v", err)
		}
	}()

	// 写入Redis
	if database.RedisClient != nil {
		key := "waf:ip_blocked:" + ip
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()

		if rule.BlockDuration > 0 {
			database.RedisClient.Set(ctx, key, "1", time.Duration(rule.BlockDuration)*time.Second)
		} else {
			// 永久封禁，设置一个很长的过期时间（10年）
			database.RedisClient.Set(ctx, key, "1", 10*365*24*time.Hour)
		}
	}
}

// checkIPMatchRule 检查IP是否匹配
func checkIPMatchRule(clientIP string, ipListJSON string, condition string) bool {
	var ipList []string
	if err := json.Unmarshal([]byte(ipListJSON), &ipList); err != nil || len(ipList) == 0 {
		return condition == "not_in" // 空列表：not_in返回true，in返回false
	}

	clientIPParsed := net.ParseIP(clientIP)
	if clientIPParsed == nil {
		return condition == "not_in"
	}

	found := false
	for _, item := range ipList {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}

		// 检查是否是CIDR
		if strings.Contains(item, "/") {
			_, network, err := net.ParseCIDR(item)
			if err == nil && network.Contains(clientIPParsed) {
				found = true
				break
			}
		} else {
			// 单个IP
			if item == clientIP {
				found = true
				break
			}
		}
	}

	if condition == "in" {
		return found
	}
	return !found // not_in
}

// checkCountryMatchRule 检查国家是否匹配
func checkCountryMatchRule(country string, countryListJSON string, condition string) bool {
	var countryList []string
	if err := json.Unmarshal([]byte(countryListJSON), &countryList); err != nil || len(countryList) == 0 {
		return condition == "not_in"
	}

	found := false
	countryUpper := strings.ToUpper(country)
	for _, c := range countryList {
		if strings.ToUpper(strings.TrimSpace(c)) == countryUpper {
			found = true
			break
		}
	}

	if condition == "in" {
		return found
	}
	return !found // not_in
}

// checkPathMatchRule 检查路径是否匹配
func checkPathMatchRule(path string, pathListJSON string, condition string) bool {
	var pathList []string
	if err := json.Unmarshal([]byte(pathListJSON), &pathList); err != nil || len(pathList) == 0 {
		return condition == "not_in"
	}

	found := false
	pathLower := strings.ToLower(path)
	for _, p := range pathList {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		// 支持前缀匹配
		if strings.HasPrefix(pathLower, strings.ToLower(p)) {
			found = true
			break
		}
	}

	if condition == "in" {
		return found
	}
	return !found // not_in
}

// checkRateLimitRule 检查速率限制
func checkRateLimitRule(clientIP string, ruleID uint, windowSec int, maxRequests int) bool {
	if database.RedisClient == nil {
		return false // Redis不可用时不启用速率限制
	}

	if windowSec <= 0 {
		windowSec = 60
	}
	if maxRequests <= 0 {
		maxRequests = 100
	}

	key := fmt.Sprintf("waf:ip_restriction_rule:rate:%d:%s", ruleID, clientIP)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	// 增加计数
	count, err := database.RedisClient.Incr(ctx, key).Result()
	if err != nil {
		log.Printf("IP限制速率检查失败: %v", err)
		return false
	}

	// 首次设置过期时间
	if count == 1 {
		database.RedisClient.Expire(ctx, key, time.Duration(windowSec)*time.Second)
	}

	return count > int64(maxRequests)
}

// buildBlockReasonRule 构建阻止原因
func buildBlockReasonRule(rule *database.IPRestrictionRule, clientIP, country, path string) string {
	var parts []string

	if rule.IPCondition == "in" {
		parts = append(parts, fmt.Sprintf("IP %s 在黑名单中", clientIP))
	} else if rule.IPCondition == "not_in" {
		parts = append(parts, fmt.Sprintf("IP %s 不在白名单中", clientIP))
	}

	if rule.CountryCondition == "in" {
		parts = append(parts, fmt.Sprintf("来源国家 %s 在限制列表中", country))
	} else if rule.CountryCondition == "not_in" {
		parts = append(parts, fmt.Sprintf("来源国家 %s 不在允许列表中", country))
	}

	if rule.PathCondition == "in" {
		parts = append(parts, fmt.Sprintf("路径 %s 在限制列表中", path))
	} else if rule.PathCondition == "not_in" {
		parts = append(parts, fmt.Sprintf("路径 %s 不在允许列表中", path))
	}

	if rule.RateLimitEnabled {
		parts = append(parts, fmt.Sprintf("请求速率超过限制 (%d次/%d秒)", rule.RateLimitRequests, rule.RateLimitWindow))
	}

	if len(parts) == 0 {
		return "IP限制规则匹配"
	}
	return strings.Join(parts, "，")
}

// clientIPFromRequest 从请求中获取客户端IP
func clientIPFromRequest(r *http.Request) string {
	// 优先使用代理头
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if len(parts) > 0 {
			return strings.TrimSpace(parts[0])
		}
	}
	if xrip := r.Header.Get("X-Real-IP"); xrip != "" {
		return strings.TrimSpace(xrip)
	}
	// 从 RemoteAddr 提取
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// RefreshIPRestrictionCache 手动刷新缓存（可由管理API调用）
func RefreshIPRestrictionCache() {
	ipRestrictionRuleCache.refreshCache()
}
