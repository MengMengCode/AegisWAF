package waf

import (
	"aegiswaf/config"
	"aegiswaf/database"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/geoip2-golang"
	"gorm.io/gorm"
)

type CheckResult struct {
	Blocked        bool
	AttackType     string
	RiskLevel      string
	MatchedPattern string
	AIAnalysis     string
	// ML-WAF 相关
	MLWAFDecision  string  // allow / challenge / block
	MLWAFRiskScore float64 // ML风险评分 0-100
}

var (
	geoipOnce   sync.Once
	geoipReader *geoip2.Reader
	geoipErr    error
)

// builtInPatterns 已移除 - 所有规则现在通过数据库管理
// 使用 OWASP CRS 规则库提供标准化的攻击检测

func CheckRequest(r *http.Request, site *database.Site) CheckResult {
	result := CheckResult{
		Blocked:   false,
		RiskLevel: "low",
	}

	clientIP := getClientIP(r)

	// 检查IP白名单（全局/站点）
	if isWhitelistedIP(clientIP, site.ID) {
		return result
	}

	// 检查规则白名单（路径/UA等）
	if isWhitelistedRequest(r, site.ID) {
		return result
	}

	// 熔断：临时封禁IP（仅对非白名单生效）
	if config.AppConfig.Security.CircuitBreakerEnabled {
		if isTemporarilyBlocked(clientIP) {
			return CheckResult{
				Blocked:        true,
				AttackType:     "circuit_breaker",
				RiskLevel:      "high",
				MatchedPattern: "熔断封禁",
				AIAnalysis:     "短时间内高危请求过多，触发熔断临时封禁",
			}
		}
	}

	// ========== AI研判黑名单（最高优先级）==========
	// AI研判确认的攻击比规则库检测更准确，优先拦截
	if blockResult := checkAIReviewBlacklist(r, site.ID); blockResult.Blocked {
		return blockResult
	}

	// 国家限制（可选）
	if !isAllowedCountry(clientIP, site.AllowedCountries) {
		return CheckResult{
			Blocked:        true,
			AttackType:     "geo_block",
			RiskLevel:      "medium",
			MatchedPattern: "国家限制",
			AIAnalysis:     "来源国家不在允许列表",
		}
	}

	// 检查排除路径
	if isExcludedPath(r.URL.Path, site.ExcludedPaths) {
		return result
	}

	// 读取请求体
	body := ""
	if r.Body != nil {
		bodyBytes, _ := io.ReadAll(r.Body)
		body = string(bodyBytes)
		// 重新设置body以便后续使用
		r.Body = io.NopCloser(strings.NewReader(body))
	}

	// 检查数据库中的规则（包括 OWASP CRS 等规则库）
	customResult := checkCustomPatterns(r, body)
	if customResult.Blocked {
		recordCircuitBreaker(clientIP, customResult)
		return customResult
	}

	// 启发式智能检测（不依赖预设规则）
	heuristicResult := heuristicAnalysis(r, body, clientIP)
	if heuristicResult.Blocked {
		recordCircuitBreaker(clientIP, heuristicResult)
		return heuristicResult
	}

	// ========== ML-WAF 智能检测（LightGBM + Isolation Forest + Logistic Regression）==========
	// 所有流量都经过ML模型进行风险评估，根据配置的阈值决定动作
	mlWAFResult := CheckWithML(r, body, site.ID, 0, 0)
	if mlWAFResult.Enabled && mlWAFResult.Checked {
		// 获取站点域名用于日志
		siteDomain := ""
		if site != nil {
			siteDomain = site.Domain
		}

		switch mlWAFResult.Decision {
		case "block":
			// 高风险（超过AI审判阈值），先拦截，异步推送给AI审判
			SaveMLDetectionLog(r, body, site.ID, siteDomain, mlWAFResult, true)
			recordCircuitBreaker(clientIP, CheckResult{AttackType: "ml_waf_block", RiskLevel: "critical"})
			return CheckResult{
				Blocked:        true,
				AttackType:     "ml_waf",
				RiskLevel:      "critical",
				MatchedPattern: "ML-WAF智能检测(AI审判)",
				AIAnalysis:     fmt.Sprintf("ML-WAF高风险(%.1f分):先拦截后AI分析 [梯度提升树:%.2f 孤立森林:%.2f 逻辑回归:%.2f]", mlWAFResult.RiskScore, mlWAFResult.LGBScore, mlWAFResult.IFScore, mlWAFResult.LRScore),
				MLWAFDecision:  "block",
				MLWAFRiskScore: mlWAFResult.RiskScore,
			}
		case "challenge":
			// 中等风险，需要POW挑战验证
			SaveMLDetectionLog(r, body, site.ID, siteDomain, mlWAFResult, false)
			// 返回特殊标记，由proxy层处理POW挑战
			return CheckResult{
				Blocked:        false,
				AttackType:     "ml_waf_challenge",
				RiskLevel:      "medium",
				MatchedPattern: "ML-WAF智能检测(POW挑战)",
				AIAnalysis:     fmt.Sprintf("ML-WAF中风险(%.1f分):需要POW验证 [梯度提升树:%.2f 孤立森林:%.2f 逻辑回归:%.2f]", mlWAFResult.RiskScore, mlWAFResult.LGBScore, mlWAFResult.IFScore, mlWAFResult.LRScore),
				MLWAFDecision:  "challenge",
				MLWAFRiskScore: mlWAFResult.RiskScore,
			}
		default:
			// allow - 低风险，正常放行，也记录日志用于学习
			SaveMLDetectionLog(r, body, site.ID, siteDomain, mlWAFResult, false)
		}
	}

	// ML基线检测（简单统计基线，作为ML-WAF的补充）
	mlResult := GetMLEngine().CheckRequest(r, body, site.ID, 0, 0)
	if mlResult.Enabled && mlResult.HasBaseline {
		if mlResult.ShouldBlock {
			// 极端异常，直接拦截
			return CheckResult{
				Blocked:        true,
				AttackType:     "ml_anomaly",
				RiskLevel:      "critical",
				MatchedPattern: "ML基线检测",
				AIAnalysis:     fmt.Sprintf("ML基线检测发现极端异常(评分:%.1f): %s", mlResult.AnomalyScore, mlResult.Details),
			}
		}
		if mlResult.TriggerAI {
			// 高度疑似攻击，触发AI审计
			aiResult := checkWithAI(r, body, site)
			if aiResult.Blocked {
				recordCircuitBreaker(clientIP, aiResult)
				return aiResult
			}
			// AI判定为正常，返回低风险
			return result
		}
		if mlResult.NeedLog {
			// 中度异常，记录但不拦截
			return CheckResult{
				Blocked:    false,
				AttackType: "ml_suspicious",
				RiskLevel:  "low", // 低风险，不记录攻击日志
				AIAnalysis: fmt.Sprintf("ML基线检测发现可疑请求(评分:%.1f): %s", mlResult.AnomalyScore, mlResult.Details),
			}
		}
		// ML检测通过，跳过AI审计
		return result
	}

	// ML未启用或无基线，走传统AI研判（如果启用）
	aiResult := checkWithAI(r, body, site)
	if aiResult.Blocked {
		recordCircuitBreaker(clientIP, aiResult)
		return aiResult
	}

	return result
}

func checkCustomPatterns(r *http.Request, body string) CheckResult {
	result := CheckResult{Blocked: false}

	// 获取所有启用的规则库ID
	var enabledRuleSets []database.RuleSet
	database.DB.Where("enabled = ?", true).Find(&enabledRuleSets)
	if len(enabledRuleSets) == 0 {
		return result
	}

	var ruleSetIDs []uint
	for _, rs := range enabledRuleSets {
		ruleSetIDs = append(ruleSetIDs, rs.ID)
	}

	var patterns []database.AttackPattern
	database.DB.Where("enabled = ? AND ruleset_id IN ?", true, ruleSetIDs).Find(&patterns)

	decodedQuery, _ := url.QueryUnescape(r.URL.RawQuery)
	decodedPath, _ := url.PathUnescape(r.URL.Path)

	// 规则库匹配遵循原则：
	// - 默认基于“负载信息”（query/body）进行综合研判。
	// - AI规则库(ID=1)：允许同时对路径进行匹配（payload 未命中时再尝试 path），确保"加入拦截"的兜底路径规则生效。
	// - AI规则库(ID=2)为确保“加入拦截”的兜底路径规则生效，允许同时对路径进行匹配（payload 未命中时再尝试 path）。
	var payloadParts []string
	if strings.TrimSpace(decodedQuery) != "" {
		payloadParts = append(payloadParts, decodedQuery)
	}
	if strings.TrimSpace(body) != "" {
		payloadParts = append(payloadParts, body)
	}
	payloadContent := strings.Join(payloadParts, " ")

	for _, pattern := range patterns {
		matched := false
		// 路径匹配放行条件：
		// - AI规则库(ID=1)：为保证"加入拦截"的路径兜底规则有效，允许对路径进行匹配
		// - 规则库为AI(ID=2)：为保证“加入拦截”的路径兜底规则有效，允许对路径进行匹配
		allowPathMatch := pattern.RuleSetID == 1 || pattern.AttackType == "info_disclosure"

		// 先匹配 payload（query/body），若未命中且允许则尝试匹配 path
		if pattern.PatternType == "regex" {
			matched, _ = regexp.MatchString(pattern.Pattern, payloadContent)
			if !matched && allowPathMatch {
				matched, _ = regexp.MatchString(pattern.Pattern, decodedPath)
			}
		} else if pattern.PatternType == "string" {
			matched = strings.Contains(payloadContent, pattern.Pattern)
			if !matched && allowPathMatch {
				matched = strings.Contains(decodedPath, pattern.Pattern)
			}
		}

		if matched {
			// 更新匹配计数
			go database.DB.Model(&pattern).UpdateColumn("match_count", pattern.MatchCount+1)

			result.Blocked = true
			result.AttackType = pattern.AttackType
			result.RiskLevel = pattern.RiskLevel
			result.MatchedPattern = pattern.Name
			return result
		}
	}

	return result
}

// ==================== 启发式智能检测引擎 ====================
// 不依赖预设规则，基于请求特征进行智能分析

func heuristicAnalysis(r *http.Request, body string, clientIP string) CheckResult {
	result := CheckResult{Blocked: false, RiskLevel: "low"}

	// 跳过常见的安全API路径
	safePaths := []string{"/api/login", "/api/logout", "/api/register", "/api/auth", "/api/token", "/api/me", "/api/user", "/api/admin"}
	for _, sp := range safePaths {
		if strings.HasPrefix(r.URL.Path, sp) {
			// 对于认证相关API，只检测最明显的攻击
			return checkObviousAttackOnly(r, body)
		}
	}

	// URL解码后的内容
	decodedPath, _ := url.QueryUnescape(r.URL.Path)
	decodedQuery, _ := url.QueryUnescape(r.URL.RawQuery)

	// 对于JSON请求体，不将其计入特殊字符分析
	contentType := r.Header.Get("Content-Type")
	isJSON := strings.Contains(contentType, "application/json")

	var fullContent string
	if isJSON {
		// JSON请求只分析路径和查询参数
		fullContent = decodedPath + " " + decodedQuery
	} else {
		fullContent = decodedPath + " " + decodedQuery + " " + body
	}

	var riskScore float64 = 0
	var reasons []string

	// 1. 特殊字符密度分析（JSON请求体豁免）
	if !isJSON || len(body) == 0 {
		specialScore, specialReason := analyzeSpecialCharDensity(fullContent)
		if specialScore > 0 {
			riskScore += specialScore
			reasons = append(reasons, specialReason)
		}
	}

	// 2. 编码异常检测
	encodingScore, encodingReason := analyzeEncodingAnomaly(r.URL.RawQuery, body)
	if encodingScore > 0 {
		riskScore += encodingScore
		reasons = append(reasons, encodingReason)
	}

	// 3. 路径异常检测
	pathScore, pathReason := analyzePathAnomaly(r.URL.Path)
	if pathScore > 0 {
		riskScore += pathScore
		reasons = append(reasons, pathReason)
	}

	// 4. 参数异常检测
	paramScore, paramReason := analyzeParamAnomaly(r)
	if paramScore > 0 {
		riskScore += paramScore
		reasons = append(reasons, paramReason)
	}

	// 5. 请求头异常检测
	headerScore, headerReason := analyzeHeaderAnomaly(r)
	if headerScore > 0 {
		riskScore += headerScore
		reasons = append(reasons, headerReason)
	}

	// 6. 可执行代码模式检测（通用模式，不针对特定语言）
	codeScore, codeReason := analyzeCodePatterns(fullContent)
	if codeScore > 0 {
		riskScore += codeScore
		reasons = append(reasons, codeReason)
	}

	// 7. 熵值分析（高熵值可能是混淆攻击）
	entropyScore, entropyReason := analyzeEntropy(fullContent)
	if entropyScore > 0 {
		riskScore += entropyScore
		reasons = append(reasons, entropyReason)
	}

	// 8. 请求频率异常检测
	freqScore, freqReason := analyzeRequestFrequency(clientIP, r.URL.Path)
	if freqScore > 0 {
		riskScore += freqScore
		reasons = append(reasons, freqReason)
	}

	// 根据总分判定风险等级 - 提高阈值减少误报
	if riskScore >= 10 {
		result.Blocked = true
		result.RiskLevel = "critical"
		result.AttackType = "heuristic_detection"
		result.MatchedPattern = "启发式检测"
		result.AIAnalysis = fmt.Sprintf("智能分析检测到高危请求(评分:%.1f): %s", riskScore, strings.Join(reasons, "; "))
	} else if riskScore >= 7 {
		result.Blocked = true
		result.RiskLevel = "high"
		result.AttackType = "heuristic_detection"
		result.MatchedPattern = "启发式检测"
		result.AIAnalysis = fmt.Sprintf("智能分析检测到危险请求(评分:%.1f): %s", riskScore, strings.Join(reasons, "; "))
	} else if riskScore >= 5 {
		// 不阻断，仅标记为可疑并记录
		result.RiskLevel = "low" // 改为low，不会记录到攻击日志
		result.AttackType = ""
		// 可疑请求不记录，避免大量误报日志
	}

	return result
}

// checkObviousAttackOnly 仅检测最明显的攻击（用于认证等敏感API）
func checkObviousAttackOnly(r *http.Request, body string) CheckResult {
	result := CheckResult{Blocked: false, RiskLevel: "low"}

	content := r.URL.Path + " " + r.URL.RawQuery + " " + body

	// 只检测最明显的攻击模式
	obviousPatterns := []struct {
		pattern    string
		attackType string
		riskLevel  string
	}{
		{`(?i)<script[^>]*>`, "xss", "high"},
		{`(?i)javascript\s*:`, "xss", "high"},
		{`(?i)\bunion\b.+\bselect\b`, "sql_injection", "critical"},
		{`(?i);\s*(drop|delete|truncate|alter)\b`, "sql_injection", "critical"},
		{`(?i)\$\{jndi:`, "log4j", "critical"},
		{`(?i)(\.\.\/|\.\.\\){3,}`, "path_traversal", "high"},
		{`(?i)\/etc\/(passwd|shadow)`, "path_traversal", "critical"},
		{`(?i)\|.*(cat|ls|id|whoami|wget|curl)\b`, "command_injection", "critical"},
	}

	for _, p := range obviousPatterns {
		if matched, _ := regexp.MatchString(p.pattern, content); matched {
			result.Blocked = true
			result.RiskLevel = p.riskLevel
			result.AttackType = p.attackType
			result.MatchedPattern = "明显攻击特征"
			result.AIAnalysis = "检测到明显的攻击特征"
			return result
		}
	}

	return result
}

// analyzeSpecialCharDensity 分析特殊字符密度
func analyzeSpecialCharDensity(content string) (float64, string) {
	if len(content) == 0 {
		return 0, ""
	}

	// 危险字符及其权重
	dangerChars := map[rune]float64{
		'\'': 0.5, '"': 0.5, '`': 0.8,
		';': 0.6, '|': 0.7, '&': 0.5,
		'<': 0.6, '>': 0.6,
		'(': 0.3, ')': 0.3,
		'{': 0.4, '}': 0.4,
		'[': 0.2, ']': 0.2,
		'$': 0.5, '\\': 0.4,
	}

	var totalWeight float64
	charCounts := make(map[rune]int)

	for _, c := range content {
		if weight, ok := dangerChars[c]; ok {
			totalWeight += weight
			charCounts[c]++
		}
	}

	// 密度计算
	density := totalWeight / float64(len(content)) * 100

	if density > 15 {
		return 3, fmt.Sprintf("特殊字符密度极高(%.1f%%)", density)
	} else if density > 8 {
		return 2, fmt.Sprintf("特殊字符密度较高(%.1f%%)", density)
	} else if density > 4 {
		return 1, fmt.Sprintf("特殊字符密度偏高(%.1f%%)", density)
	}

	// 检查连续特殊字符
	consecutiveCount := 0
	maxConsecutive := 0
	for _, c := range content {
		if _, ok := dangerChars[c]; ok {
			consecutiveCount++
			if consecutiveCount > maxConsecutive {
				maxConsecutive = consecutiveCount
			}
		} else {
			consecutiveCount = 0
		}
	}

	if maxConsecutive >= 5 {
		return 2, fmt.Sprintf("检测到连续特殊字符(%d个)", maxConsecutive)
	}

	return 0, ""
}

// analyzeEncodingAnomaly 分析编码异常
func analyzeEncodingAnomaly(query string, body string) (float64, string) {
	content := query + body
	var score float64

	// 检测多重URL编码
	doubleEncoded := regexp.MustCompile(`%25[0-9a-fA-F]{2}`)
	if matches := doubleEncoded.FindAllString(content, -1); len(matches) > 0 {
		score += float64(len(matches)) * 1.5
		if score > 0 {
			return min(score, 4), fmt.Sprintf("检测到双重URL编码(%d处)", len(matches))
		}
	}

	// 检测Unicode编码绕过
	unicodeEncoded := regexp.MustCompile(`\\u[0-9a-fA-F]{4}|%u[0-9a-fA-F]{4}`)
	if matches := unicodeEncoded.FindAllString(content, -1); len(matches) > 2 {
		return 2, fmt.Sprintf("检测到Unicode编码(%d处)", len(matches))
	}

	// 检测十六进制编码
	hexEncoded := regexp.MustCompile(`0x[0-9a-fA-F]+`)
	if matches := hexEncoded.FindAllString(content, -1); len(matches) > 3 {
		return 1.5, fmt.Sprintf("检测到多处十六进制编码(%d处)", len(matches))
	}

	// 检测HTML实体编码
	htmlEntity := regexp.MustCompile(`&#x?[0-9a-fA-F]+;?`)
	if matches := htmlEntity.FindAllString(content, -1); len(matches) > 3 {
		return 1.5, fmt.Sprintf("检测到HTML实体编码(%d处)", len(matches))
	}

	return 0, ""
}

// analyzePathAnomaly 分析路径异常
func analyzePathAnomaly(path string) (float64, string) {
	var score float64
	var reasons []string

	// 检测路径深度异常
	depth := strings.Count(path, "/")
	if depth > 10 {
		score += 2
		reasons = append(reasons, fmt.Sprintf("路径深度异常(%d层)", depth))
	}

	// 检测隐藏文件/目录访问
	if strings.Contains(path, "/.") {
		score += 2
		reasons = append(reasons, "访问隐藏文件/目录")
	}

	// 检测双扩展名
	doubleExt := regexp.MustCompile(`\.\w+\.\w+$`)
	if doubleExt.MatchString(path) {
		score += 1.5
		reasons = append(reasons, "双扩展名文件")
	}

	// 检测空字节
	if strings.Contains(path, "%00") || strings.Contains(path, "\x00") {
		score += 3
		reasons = append(reasons, "检测到空字节注入")
	}

	// 检测非常规字符
	nonPrintable := regexp.MustCompile(`[\x00-\x1f\x7f]`)
	if nonPrintable.MatchString(path) {
		score += 2
		reasons = append(reasons, "路径含非打印字符")
	}

	if score > 0 {
		return min(score, 5), strings.Join(reasons, "; ")
	}
	return 0, ""
}

// analyzeParamAnomaly 分析参数异常
func analyzeParamAnomaly(r *http.Request) (float64, string) {
	var score float64
	var reasons []string

	// 解析查询参数
	params := r.URL.Query()

	// 参数数量异常
	if len(params) > 50 {
		score += 2
		reasons = append(reasons, fmt.Sprintf("参数数量异常(%d个)", len(params)))
	}

	for key, values := range params {
		for _, value := range values {
			// 参数名异常
			if len(key) > 100 {
				score += 1
				reasons = append(reasons, "超长参数名")
			}

			// 参数值异常长度
			if len(value) > 10000 {
				score += 2
				reasons = append(reasons, fmt.Sprintf("超长参数值(%d字符)", len(value)))
			}

			// 参数值含可疑关键字组合
			lowerValue := strings.ToLower(value)
			suspiciousKeywords := []string{"select", "union", "script", "eval", "exec", "system", "cmd", "bash", "powershell"}
			keywordCount := 0
			for _, kw := range suspiciousKeywords {
				if strings.Contains(lowerValue, kw) {
					keywordCount++
				}
			}
			if keywordCount >= 2 {
				score += float64(keywordCount)
				reasons = append(reasons, fmt.Sprintf("参数含%d个可疑关键字", keywordCount))
			}
		}
	}

	if score > 0 {
		return min(score, 5), strings.Join(reasons, "; ")
	}
	return 0, ""
}

// analyzeHeaderAnomaly 分析请求头异常
func analyzeHeaderAnomaly(r *http.Request) (float64, string) {
	var score float64
	var reasons []string

	ua := r.Header.Get("User-Agent")

	// 无User-Agent
	if ua == "" {
		score += 1.5
		reasons = append(reasons, "无User-Agent")
	} else {
		// 超短UA
		if len(ua) < 10 {
			score += 1
			reasons = append(reasons, "User-Agent过短")
		}

		// UA含可疑字符
		if strings.ContainsAny(ua, "<>(){}[]") {
			score += 2
			reasons = append(reasons, "User-Agent含可疑字符")
		}
	}

	// Content-Type与请求体不匹配
	contentType := r.Header.Get("Content-Type")
	if r.Method == "POST" && r.ContentLength > 0 {
		if contentType == "" {
			score += 1
			reasons = append(reasons, "POST请求无Content-Type")
		}
	}

	// 检测异常的X-Forwarded-For
	xff := r.Header.Get("X-Forwarded-For")
	if xff != "" {
		ips := strings.Split(xff, ",")
		if len(ips) > 10 {
			score += 1.5
			reasons = append(reasons, fmt.Sprintf("X-Forwarded-For链过长(%d)", len(ips)))
		}
	}

	// 异常Host头
	host := r.Host
	if strings.ContainsAny(host, "<>\"'") {
		score += 2
		reasons = append(reasons, "Host头含异常字符")
	}

	if score > 0 {
		return min(score, 4), strings.Join(reasons, "; ")
	}
	return 0, ""
}

// analyzeCodePatterns 分析可执行代码模式
func analyzeCodePatterns(content string) (float64, string) {
	var score float64
	var reasons []string

	lowerContent := strings.ToLower(content)

	// 函数调用模式 - 通用检测
	funcCallPattern := regexp.MustCompile(`\w+\s*\([^)]*\)`)
	funcCalls := funcCallPattern.FindAllString(content, -1)

	// 危险函数名称
	dangerFuncs := []string{
		"eval", "exec", "system", "shell", "popen", "proc_open",
		"passthru", "assert", "create_function", "call_user_func",
		"base64_decode", "gzinflate", "gzuncompress", "str_rot13",
		"preg_replace", "include", "require", "file_get_contents",
		"fopen", "fwrite", "curl_exec", "readfile",
	}

	for _, call := range funcCalls {
		callLower := strings.ToLower(call)
		for _, df := range dangerFuncs {
			if strings.Contains(callLower, df) {
				score += 2
				reasons = append(reasons, fmt.Sprintf("检测到危险函数调用: %s", df))
				break
			}
		}
	}

	// 变量声明/赋值模式
	varPatterns := []string{
		`\$\w+\s*=`,       // PHP变量
		`var\s+\w+\s*=`,   // JS变量
		`let\s+\w+\s*=`,   // JS let
		`const\s+\w+\s*=`, // JS const
	}
	for _, vp := range varPatterns {
		if matched, _ := regexp.MatchString(vp, content); matched {
			score += 1
			reasons = append(reasons, "检测到变量声明模式")
			break
		}
	}

	// 检测Base64编码的可执行内容
	base64Pattern := regexp.MustCompile(`[A-Za-z0-9+/]{50,}={0,2}`)
	if matches := base64Pattern.FindAllString(content, -1); len(matches) > 0 {
		for _, match := range matches {
			// 尝试解码检查是否包含可疑内容
			if len(match) > 100 {
				score += 1.5
				reasons = append(reasons, "检测到长Base64编码")
				break
			}
		}
	}

	// 检测命令链接符
	cmdChainPatterns := []string{`\|\s*\w+`, `;\s*\w+`, `&&\s*\w+`, `\|\|\s*\w+`}
	cmdChainCount := 0
	for _, cp := range cmdChainPatterns {
		if matches, _ := regexp.MatchString(cp, content); matches {
			cmdChainCount++
		}
	}
	if cmdChainCount >= 2 {
		score += 2
		reasons = append(reasons, "检测到命令链接模式")
	}

	// 检测模板注入模式
	templatePatterns := []string{`\{\{.*\}\}`, `\$\{.*\}`, `<%.*%>`}
	for _, tp := range templatePatterns {
		if matched, _ := regexp.MatchString(tp, content); matched {
			if strings.Contains(lowerContent, "constructor") || strings.Contains(lowerContent, "prototype") {
				score += 2.5
				reasons = append(reasons, "检测到模板注入模式")
				break
			}
		}
	}

	if score > 0 {
		return min(score, 6), strings.Join(reasons, "; ")
	}
	return 0, ""
}

// analyzeEntropy 分析内容熵值
func analyzeEntropy(content string) (float64, string) {
	if len(content) < 50 {
		return 0, ""
	}

	// 计算字符频率
	freq := make(map[rune]float64)
	for _, c := range content {
		freq[c]++
	}

	// 计算熵值
	var entropy float64
	contentLen := float64(len(content))
	for _, count := range freq {
		if count > 0 {
			p := count / contentLen
			entropy -= p * (log2(p))
		}
	}

	// 高熵值可能表示混淆/加密内容
	if entropy > 5.5 && len(content) > 200 {
		return 2, fmt.Sprintf("内容熵值异常高(%.2f)", entropy)
	} else if entropy > 5.0 && len(content) > 500 {
		return 1, fmt.Sprintf("内容熵值偏高(%.2f)", entropy)
	}

	return 0, ""
}

// log2 计算以2为底的对数
func log2(x float64) float64 {
	return math.Log(x) / math.Log(2)
}

// min 返回两个float64中较小的值
func min(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

// analyzeRequestFrequency 分析请求频率
func analyzeRequestFrequency(clientIP string, path string) (float64, string) {
	if database.RedisClient == nil {
		return 0, ""
	}

	ctx := context.Background()
	now := time.Now().Unix()
	windowKey := fmt.Sprintf("waf:freq:%s:%d", clientIP, now/10) // 10秒窗口

	// 增加计数
	count, err := database.RedisClient.Incr(ctx, windowKey).Result()
	if err != nil {
		return 0, ""
	}
	database.RedisClient.Expire(ctx, windowKey, 20*time.Second)

	// 高频访问检测
	if count > 100 {
		return 3, fmt.Sprintf("请求频率异常高(%d次/10秒)", count)
	} else if count > 50 {
		return 2, fmt.Sprintf("请求频率较高(%d次/10秒)", count)
	} else if count > 30 {
		return 1, fmt.Sprintf("请求频率偏高(%d次/10秒)", count)
	}

	// 同一路径高频访问
	pathKey := fmt.Sprintf("waf:freq:path:%s:%s:%d", clientIP, path, now/60) // 60秒窗口
	pathCount, err := database.RedisClient.Incr(ctx, pathKey).Result()
	if err != nil {
		return 0, ""
	}
	database.RedisClient.Expire(ctx, pathKey, 120*time.Second)

	if pathCount > 30 {
		return 2, fmt.Sprintf("同路径高频访问(%d次/分钟)", pathCount)
	}

	return 0, ""
}

func checkWithAI(r *http.Request, body string, site *database.Site) CheckResult {
	result := CheckResult{Blocked: false}

	var aiConfig database.AIConfig
	if err := database.DB.First(&aiConfig).Error; err != nil || !aiConfig.Enabled {
		return result
	}
	if aiConfig.APIEndpoint == "" || aiConfig.APIKey == "" {
		return result
	}

	analysis, err := analyzeWithAI(r, body, site, &aiConfig)
	if err != nil {
		return result
	}

	result.AIAnalysis = analysis.Reason
	result.AttackType = analysis.AttackType
	result.RiskLevel = riskLevelFromScore(analysis.RiskScore)
	result.MatchedPattern = "AI研判"

	shouldBlock := aiConfig.AutoBlock && analysis.ShouldBlock && analysis.RiskScore >= aiConfig.SecurityThreshold
	if shouldBlock {
		result.Blocked = true
	}

	if aiConfig.AutoAddPattern && analysis.SuggestPattern != nil {
		upsertSuggestedPattern(analysis, &aiConfig)
	}

	return result
}

func isWhitelistedIP(clientIP string, siteID uint) bool {
	ip := net.ParseIP(clientIP)
	if ip == nil {
		return false
	}

	var entries []database.WhitelistIP
	database.DB.Where("site_id = 0 OR site_id = ?", siteID).Find(&entries)

	for _, e := range entries {
		if e.IP != "" && e.IP == clientIP {
			return true
		}
		cidrValue := strings.TrimSpace(e.CIDR)
		if cidrValue == "" && strings.Contains(e.IP, "/") {
			cidrValue = strings.TrimSpace(e.IP)
		}
		if cidrValue != "" {
			_, cidrNet, err := net.ParseCIDR(cidrValue)
			if err == nil && cidrNet.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// isWhitelistedRequest 检查请求是否匹配白名单规则
func isWhitelistedRequest(r *http.Request, siteID uint) bool {
	var rules []database.WhitelistRule
	database.DB.Where("enabled = ? AND (site_id = 0 OR site_id = ?)", true, siteID).Find(&rules)

	for _, rule := range rules {
		matched := false

		switch rule.Type {
		case "path":
			// 路径匹配
			matched = matchPattern(r.URL.Path, rule.Pattern, rule.PatternType)
		case "ua":
			// User-Agent 匹配
			ua := r.Header.Get("User-Agent")
			matched = matchPattern(ua, rule.Pattern, rule.PatternType)
		case "content_type":
			// Content-Type 匹配
			ct := r.Header.Get("Content-Type")
			matched = matchPattern(ct, rule.Pattern, rule.PatternType)
		case "method":
			// HTTP Method 匹配
			matched = matchPattern(r.Method, rule.Pattern, rule.PatternType)
		case "param":
			// 参数名匹配
			for paramName := range r.URL.Query() {
				if matchPattern(paramName, rule.Pattern, rule.PatternType) {
					matched = true
					break
				}
			}
		}

		if matched {
			return true
		}
	}

	return false
}

// matchPattern 根据匹配类型检查是否匹配
func matchPattern(content string, pattern string, patternType string) bool {
	switch patternType {
	case "exact":
		return content == pattern
	case "prefix":
		return strings.HasPrefix(content, pattern)
	case "suffix":
		return strings.HasSuffix(content, pattern)
	case "contains":
		return strings.Contains(content, pattern)
	case "regex":
		matched, _ := regexp.MatchString(pattern, content)
		return matched
	default:
		return strings.HasPrefix(content, pattern)
	}
}

func isExcludedPath(path string, excludedPathsJSON string) bool {
	if excludedPathsJSON == "" {
		return false
	}

	var excludedPaths []string
	json.Unmarshal([]byte(excludedPathsJSON), &excludedPaths)

	for _, excluded := range excludedPaths {
		if strings.HasPrefix(path, excluded) {
			return true
		}
	}

	return false
}

func getClientIP(r *http.Request) string {
	// 尝试从各种header获取真实IP
	ip := r.Header.Get("X-Forwarded-For")
	if ip != "" {
		ips := strings.Split(ip, ",")
		return strings.TrimSpace(ips[0])
	}

	ip = r.Header.Get("X-Real-IP")
	if ip != "" {
		return ip
	}

	ip, _, _ = net.SplitHostPort(r.RemoteAddr)
	return ip
}

type attackFingerprintInfo struct {
	UserAgent       string `json:"user_agent"`
	AcceptLanguage  string `json:"accept_language"`
	AcceptEncoding  string `json:"accept_encoding"`
	Accept          string `json:"accept"`
	SecCHUA         string `json:"sec_ch_ua"`
	SecCHUAPlatform string `json:"sec_ch_ua_platform"`
	SecCHUAMobile   string `json:"sec_ch_ua_mobile"`
	SecFetchSite    string `json:"sec_fetch_site"`
	SecFetchMode    string `json:"sec_fetch_mode"`
	SecFetchDest    string `json:"sec_fetch_dest"`
	SecFetchUser    string `json:"sec_fetch_user"`
	UpgradeInsecure string `json:"upgrade_insecure"`
	DNT             string `json:"dnt"`
	Referer         string `json:"referer"`
	Origin          string `json:"origin"`
}

func fingerprintFromAttackRequest(r *http.Request) attackFingerprintInfo {
	get := func(k string) string { return strings.TrimSpace(r.Header.Get(k)) }
	return attackFingerprintInfo{
		UserAgent:       get("User-Agent"),
		AcceptLanguage:  get("Accept-Language"),
		AcceptEncoding:  get("Accept-Encoding"),
		Accept:          get("Accept"),
		SecCHUA:         get("Sec-CH-UA"),
		SecCHUAPlatform: get("Sec-CH-UA-Platform"),
		SecCHUAMobile:   get("Sec-CH-UA-Mobile"),
		SecFetchSite:    get("Sec-Fetch-Site"),
		SecFetchMode:    get("Sec-Fetch-Mode"),
		SecFetchDest:    get("Sec-Fetch-Dest"),
		SecFetchUser:    get("Sec-Fetch-User"),
		UpgradeInsecure: get("Upgrade-Insecure-Requests"),
		DNT:             get("DNT"),
		Referer:         get("Referer"),
		Origin:          get("Origin"),
	}
}

func fingerprintKeyFromAttackFingerprint(fp attackFingerprintInfo) string {
	b, _ := json.Marshal(fp)
	h := sha256.Sum256(b)
	return fmt.Sprintf("%x", h[:])
}

func LogAttack(r *http.Request, site *database.Site, result CheckResult) {
	headers, _ := json.Marshal(r.Header)
	rayID := strings.TrimSpace(r.Header.Get("X-Ray-ID"))
	if rayID == "" {
		rayID = strings.TrimSpace(r.Header.Get("X-WAF-Ray-ID"))
	}
	sourceIP := getClientIP(r)

	body := ""
	if r.Body != nil {
		bodyBytes, _ := io.ReadAll(r.Body)
		body = string(bodyBytes)
	}

	log := database.AttackLog{
		RequestID:      "",
		RayID:          rayID,
		SiteID:         site.ID,
		SiteDomain:     site.Domain,
		SourceIP:       sourceIP,
		SourceCountry:  getCountry(sourceIP),
		RequestMethod:  r.Method,
		RequestPath:    r.URL.Path,
		RequestQuery:   r.URL.RawQuery,
		RequestBody:    body,
		RequestHeaders: string(headers),
		Fingerprint:    "",
		FingerprintKey: "",
		UserAgent:      r.Header.Get("User-Agent"),
		AttackType:     result.AttackType,
		RiskLevel:      result.RiskLevel,
		Blocked:        result.Blocked,
		MatchedPattern: result.MatchedPattern,
		AIAnalysis:     result.AIAnalysis,
		ResponseCode:   getResponseCode(result.Blocked),
	}

	database.DB.Create(&log)

	// 自动复制到训练样本表（攻击样本）
	go func(attackLog database.AttackLog) {
		sample := database.MLTrainingSample{
			SourceType:     "attack_log",
			SourceID:       attackLog.ID,
			SiteID:         attackLog.SiteID,
			SiteDomain:     attackLog.SiteDomain,
			RayID:          attackLog.RayID,
			SourceIP:       attackLog.SourceIP,
			SourceCountry:  attackLog.SourceCountry,
			Method:         attackLog.RequestMethod,
			Path:           attackLog.RequestPath,
			QueryString:    attackLog.RequestQuery,
			RequestHeaders: attackLog.RequestHeaders,
			RequestBody:    attackLog.RequestBody,
			UserAgent:      attackLog.UserAgent,
			Label:          "attack",
			IsHighQuality:  false,
			LabelSource:    "rule",
			AttackType:     attackLog.AttackType,
		}
		database.DB.Create(&sample)
	}(log)
}

// ResolveGeoIPDBPath 返回可用的 GeoLite2-Country.mmdb 路径：优先配置，其次探测常见位置。
func ResolveGeoIPDBPath() string {
	if config.AppConfig != nil {
		if p := strings.TrimSpace(config.AppConfig.Security.GeoIPDBPath); p != "" {
			return p
		}
	}

	var exeDir string
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}

	candidates := []string{}
	if exeDir != "" {
		candidates = append(candidates,
			filepath.Join(exeDir, "data", "GeoLite2-Country.mmdb"),
			filepath.Join(exeDir, "data", "geoip", "GeoLite2-Country.mmdb"),
		)
	}
	// 兼容：相对路径（以当前工作目录为准）
	candidates = append(candidates,
		"./data/GeoLite2-Country.mmdb",
		"./data/geoip/GeoLite2-Country.mmdb",
		"./GeoLite2-Country.mmdb",
		"/usr/share/GeoIP/GeoLite2-Country.mmdb",
		"/usr/local/share/GeoIP/GeoLite2-Country.mmdb",
	)

	for _, p := range candidates {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// ReloadGeoIP 在更新 mmdb 文件后调用，使后续请求使用新数据库。
func ReloadGeoIP() {
	if geoipReader != nil {
		_ = geoipReader.Close()
	}
	geoipReader = nil
	geoipErr = nil
	geoipOnce = sync.Once{}
}

func getCountry(ip string) string {
	path := ResolveGeoIPDBPath()
	if path == "" {
		return "Unknown"
	}

	geoipOnce.Do(func() {
		if _, err := os.Stat(path); err != nil {
			geoipErr = err
			return
		}
		geoipReader, geoipErr = geoip2.Open(path)
	})
	if geoipErr != nil || geoipReader == nil {
		return "Unknown"
	}

	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "Unknown"
	}

	res, err := geoipReader.Country(parsed)
	if err != nil {
		return "Unknown"
	}
	if res != nil && res.Country.IsoCode != "" {
		return res.Country.IsoCode
	}
	return "Unknown"
}

// GetCountry 返回给定 IP 的国家 ISO A2（如 CN/US），无法识别则返回 Unknown。
// 该方法用于代理层对“全量请求”按国家做统计，复用与日志相同的 GeoIP 数据库。
func GetCountry(ip string) string {
	return getCountry(ip)
}

func getResponseCode(blocked bool) int {
	if blocked {
		return 403
	}
	return 200
}

func isAllowedCountry(clientIP string, allowedCountriesJSON string) bool {
	if allowedCountriesJSON == "" {
		return true
	}
	var allowed []string
	if err := json.Unmarshal([]byte(allowedCountriesJSON), &allowed); err != nil {
		return true
	}
	if len(allowed) == 0 {
		return true
	}

	country := getCountry(clientIP)
	if country == "Unknown" {
		return true
	}
	for _, c := range allowed {
		if strings.EqualFold(strings.TrimSpace(c), country) {
			return true
		}
	}
	return false
}

func isTemporarilyBlocked(clientIP string) bool {
	if database.RedisClient == nil {
		return false
	}
	key := "waf:block:ip:" + clientIP
	val, err := database.RedisClient.Get(context.Background(), key).Result()
	return err == nil && val == "1"
}

func recordCircuitBreaker(clientIP string, result CheckResult) {
	if !config.AppConfig.Security.CircuitBreakerEnabled {
		return
	}
	if database.RedisClient == nil {
		return
	}
	if !result.Blocked {
		return
	}
	if result.RiskLevel != "high" && result.RiskLevel != "critical" {
		return
	}

	window := time.Duration(config.AppConfig.Security.CircuitBreakerWindowSeconds) * time.Second
	threshold := config.AppConfig.Security.CircuitBreakerThreshold
	blockTTL := time.Duration(config.AppConfig.Security.CircuitBreakerBlockSeconds) * time.Second
	if window <= 0 {
		window = 60 * time.Second
	}
	if threshold <= 0 {
		threshold = 20
	}
	if blockTTL <= 0 {
		blockTTL = 10 * time.Minute
	}

	ctx := context.Background()
	countKey := "waf:cb:count:" + clientIP
	newCount, err := database.RedisClient.Incr(ctx, countKey).Result()
	if err != nil {
		return
	}
	_ = database.RedisClient.Expire(ctx, countKey, window).Err()

	if int(newCount) >= threshold {
		blockKey := "waf:block:ip:" + clientIP
		_ = database.RedisClient.Set(ctx, blockKey, "1", blockTTL).Err()
	}
}

type aiSuggestion struct {
	RiskScore      float64 `json:"risk_score"`
	AttackType     string  `json:"attack_type"`
	ShouldBlock    bool    `json:"should_block"`
	Reason         string  `json:"reason"`
	SuggestPattern *struct {
		Name        string `json:"name"`
		PatternType string `json:"pattern_type"`
		Pattern     string `json:"pattern"`
		RiskLevel   string `json:"risk_level"`
		AttackType  string `json:"attack_type"`
	} `json:"suggest_pattern"`
}

func analyzeWithAI(r *http.Request, body string, site *database.Site, aiConfig *database.AIConfig) (*aiSuggestion, error) {
	// 请求内容（做截断，避免超大body）
	trimBody := body
	if len(trimBody) > 4096 {
		trimBody = trimBody[:4096]
	}

	// 系统内置基础指令（定义JSON输出格式和研判规则）
	baseSystemPrompt := `你是WAF安全研判引擎。请严格仅输出JSON（不要输出多余文字）。

必须输出的JSON字段：
- risk_score(0-1): 风险评分，0为安全，1为高危
- attack_type: 攻击类型（必须输出英文code，只能从以下选择：unknown, sql_injection, xss, path_traversal, rce, resource_probing, info_disclosure, file_upload, ssrf, sensitive_file, generic）
- should_block(true/false): 是否建议拦截
- reason: 研判理由，详细说明判断依据
- suggest_pattern: 建议的拦截规则（可选，仅在能给出可执行且低误报的规则时提供，包含 name/pattern_type/pattern/risk_level/attack_type）

研判规则：
1. 明显攻击（SQLi/XSS/路径穿越/命令注入/探测扫描等）：risk_score 0.8~1，should_block=true
2. 可疑但不确定：risk_score 0.4~0.7，should_block=false，说明需人工复核
3. 正常请求：risk_score 0~0.3，should_block=false
4. 优先基于 payload 特征而不是纯路径做拦截，避免误封正常业务`

	// 合并用户额外要求
	systemPrompt := baseSystemPrompt
	if strings.TrimSpace(aiConfig.PresetPrompts) != "" {
		systemPrompt = baseSystemPrompt + "\n\n用户补充要求：\n" + aiConfig.PresetPrompts
	}

	payload := map[string]any{
		"model": aiConfig.Model,
		"messages": []map[string]any{
			{
				"role":    "system",
				"content": systemPrompt,
			},
			{
				"role":    "user",
				"content": fmt.Sprintf("site=%s\nmethod=%s\npath=%s\nquery=%s\nua=%s\nbody=%s", site.Domain, r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("User-Agent"), trimBody),
			},
		},
		"temperature": 0,
	}

	bodyBytes, _ := json.Marshal(payload)

	endpoint := strings.TrimRight(aiConfig.APIEndpoint, "/")
	// 兼容直接给到 /v1 或根域
	if !strings.Contains(endpoint, "/chat/") {
		endpoint = endpoint + "/chat/completions"
	}

	req, err := http.NewRequest("POST", endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+aiConfig.APIKey)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ai http %d: %s", resp.StatusCode, string(respBytes))
	}

	// 解析OpenAI风格响应
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return nil, err
	}
	if len(parsed.Choices) == 0 {
		return nil, errors.New("ai empty choices")
	}
	content := strings.TrimSpace(parsed.Choices[0].Message.Content)
	if content == "" {
		return nil, errors.New("ai empty content")
	}

	// 尝试直接JSON解析，失败则提取第一个JSON对象
	var suggestion aiSuggestion
	if err := json.Unmarshal([]byte(content), &suggestion); err != nil {
		jsonObj := extractFirstJSONObject(content)
		if jsonObj == "" {
			return nil, err
		}
		if err2 := json.Unmarshal([]byte(jsonObj), &suggestion); err2 != nil {
			return nil, err2
		}
	}

	if suggestion.AttackType == "" {
		suggestion.AttackType = "ai_suspect"
	}
	if suggestion.Reason == "" {
		suggestion.Reason = "AI研判完成"
	}
	return &suggestion, nil
}

func extractFirstJSONObject(s string) string {
	start := strings.Index(s, "{")
	if start == -1 {
		return ""
	}
	depth := 0
	for i := start; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return ""
}

func riskLevelFromScore(score float64) string {
	if score >= 0.9 {
		return "critical"
	}
	if score >= 0.7 {
		return "high"
	}
	if score >= 0.4 {
		return "medium"
	}
	return "low"
}

func upsertSuggestedPattern(analysis *aiSuggestion, _ *database.AIConfig) {
	sp := analysis.SuggestPattern
	if sp == nil {
		return
	}
	name := strings.TrimSpace(sp.Name)
	pattern := strings.TrimSpace(sp.Pattern)
	patternType := strings.TrimSpace(sp.PatternType)
	if pattern == "" {
		return
	}
	if name == "" {
		name = "AI自动特征"
	}
	if patternType == "" {
		patternType = "string"
	}

	var existing database.AttackPattern
	err := database.DB.Where("pattern = ? AND pattern_type = ?", pattern, patternType).First(&existing).Error
	if err == nil {
		return
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		log.Printf("查询AI特征失败: %v", err)
		return
	}

	risk := strings.TrimSpace(sp.RiskLevel)
	if risk == "" {
		risk = riskLevelFromScore(analysis.RiskScore)
	}
	attackType := strings.TrimSpace(sp.AttackType)
	if attackType == "" {
		attackType = analysis.AttackType
	}

	newPattern := database.AttackPattern{
		Name:        name,
		Pattern:     pattern,
		PatternType: patternType,
		AttackType:  attackType,
		RiskLevel:   risk,
		Enabled:     true,
		Description: "AI研判自动添加",
		AutoAdded:   true,
		MatchCount:  0,
	}
	if createErr := database.DB.Create(&newPattern).Error; createErr != nil {
		log.Printf("创建AI特征失败: %v", createErr)
		return
	}
}

// 可选：把 /logs/stats trends 的 days 参数稳健化（避免SQL注入风险）
func parseDaysSafe(days string) int {
	val, err := strconv.Atoi(days)
	if err != nil || val <= 0 || val > 365 {
		return 7
	}
	return val
}

// ========== AI研判黑名单检查 ==========
// AI研判确认的攻击模式，优先级高于规则库
var (
	aiBlacklistCache    []database.AIAutoReviewMemory
	aiBlacklistCacheMux sync.RWMutex
	aiBlacklistCacheAt  time.Time
)

// checkAIReviewBlacklist 检查请求是否命中AI研判黑名单
func checkAIReviewBlacklist(r *http.Request, siteID uint) CheckResult {
	result := CheckResult{Blocked: false}

	// 计算请求的 GroupKey（与AI研判时相同的算法）
	groupKey := computeGroupKey(r)

	// 获取黑名单缓存
	blacklist := getAIBlacklistCache(siteID)
	for _, mem := range blacklist {
		if mem.Kind != "blacklist" {
			continue
		}
		// 检查是否匹配
		if mem.GroupKey == groupKey {
			// 检查是否过期
			if mem.ExpiresAt != nil && time.Now().After(*mem.ExpiresAt) {
				continue
			}
			return CheckResult{
				Blocked:        true,
				AttackType:     "ai_review_block",
				RiskLevel:      "critical",
				MatchedPattern: "AI研判黑名单",
				AIAnalysis:     fmt.Sprintf("该请求模式已被AI研判确认为攻击: %s", mem.Note),
			}
		}
	}

	return result
}

// getAIBlacklistCache 获取AI研判黑名单缓存
func getAIBlacklistCache(siteID uint) []database.AIAutoReviewMemory {
	aiBlacklistCacheMux.RLock()
	if time.Since(aiBlacklistCacheAt) < 30*time.Second && aiBlacklistCache != nil {
		cache := aiBlacklistCache
		aiBlacklistCacheMux.RUnlock()
		return cache
	}
	aiBlacklistCacheMux.RUnlock()

	aiBlacklistCacheMux.Lock()
	defer aiBlacklistCacheMux.Unlock()

	// 双重检查
	if time.Since(aiBlacklistCacheAt) < 30*time.Second && aiBlacklistCache != nil {
		return aiBlacklistCache
	}

	var memories []database.AIAutoReviewMemory
	database.DB.Where("kind = ? AND (site_id = 0 OR site_id = ?) AND deleted_at IS NULL", "blacklist", siteID).
		Find(&memories)

	aiBlacklistCache = memories
	aiBlacklistCacheAt = time.Now()
	return memories
}

// computeGroupKey 计算请求的分组键（与AI研判时一致）
func computeGroupKey(r *http.Request) string {
	// 使用路径 + 方法 + 参数名作为分组键
	path := r.URL.Path
	method := r.Method
	queryKeys := make([]string, 0)
	for k := range r.URL.Query() {
		queryKeys = append(queryKeys, k)
	}
	// 对参数名排序以确保一致性
	sort.Strings(queryKeys)
	keyData := fmt.Sprintf("%s:%s:%s", method, path, strings.Join(queryKeys, ","))
	hash := sha256.Sum256([]byte(keyData))
	return hex.EncodeToString(hash[:16]) // 32字符的hex
}
