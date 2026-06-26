package waf

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

// ==================== 敏感数据脱敏工具 ====================
// 用于TrafficLog记录时脱敏处理，避免记录用户密码等敏感信息

// 敏感字段名称（不区分大小写）
var sensitiveFieldNames = []string{
	"password", "passwd", "pwd", "secret", "token",
	"api_key", "apikey", "api-key", "access_token", "accesstoken",
	"refresh_token", "refreshtoken", "auth_token", "authtoken",
	"private_key", "privatekey", "private-key",
	"credit_card", "creditcard", "card_number", "cardnumber",
	"cvv", "cvc", "security_code", "securitycode",
	"ssn", "social_security", "socialsecurity",
	"pin", "otp", "verification_code", "verificationcode",
	"session_id", "sessionid", "session-id",
	"cookie", "set-cookie",
	"x-auth-token", "x-api-key", "x-access-token",
	"bearer", "basic",
}

// 敏感Header名称（不区分大小写）
var sensitiveHeaders = []string{
	"authorization", "cookie", "set-cookie",
	"x-auth-token", "x-api-key", "x-access-token",
	"x-session-id", "x-csrf-token", "x-xsrf-token",
	"proxy-authorization", "www-authenticate",
}

// 正则：匹配密码等敏感值模式
var sensitivePatterns = []*regexp.Regexp{
	// JWT Token
	regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`),
	// API Key 格式
	regexp.MustCompile(`(?i)(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|secret[_-]?key)\s*[=:]\s*['"]?([A-Za-z0-9_-]{16,})['"]?`),
	// Basic Auth
	regexp.MustCompile(`(?i)basic\s+[A-Za-z0-9+/=]+`),
	// Bearer Token
	regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._-]+`),
}

const sanitizedPlaceholder = "[REDACTED]"

// SanitizeRequestBody 脱敏请求体
func SanitizeRequestBody(body string, contentType string) string {
	if body == "" {
		return body
	}

	ct := strings.ToLower(contentType)

	// JSON 格式
	if strings.Contains(ct, "application/json") {
		return sanitizeJSON(body)
	}

	// Form 格式
	if strings.Contains(ct, "application/x-www-form-urlencoded") {
		return sanitizeFormData(body)
	}

	// 其他格式：只做正则脱敏
	return sanitizeByPatterns(body)
}

// SanitizeRequestHeaders 脱敏请求头
func SanitizeRequestHeaders(headersJSON string) string {
	if headersJSON == "" {
		return headersJSON
	}

	var headers map[string][]string
	if err := json.Unmarshal([]byte(headersJSON), &headers); err != nil {
		// 如果不是JSON格式，直接返回
		return headersJSON
	}

	for key, values := range headers {
		keyLower := strings.ToLower(key)
		if isSensitiveHeader(keyLower) {
			for i := range values {
				headers[key][i] = sanitizedPlaceholder
			}
		}
	}

	result, _ := json.Marshal(headers)
	return string(result)
}

// SanitizeQueryString 脱敏查询字符串
func SanitizeQueryString(query string) string {
	if query == "" {
		return query
	}

	values, err := url.ParseQuery(query)
	if err != nil {
		return query
	}

	for key := range values {
		keyLower := strings.ToLower(key)
		if isSensitiveFieldName(keyLower) {
			values.Set(key, sanitizedPlaceholder)
		}
	}

	return values.Encode()
}

// sanitizeJSON 脱敏JSON数据
func sanitizeJSON(body string) string {
	var data interface{}
	if err := json.Unmarshal([]byte(body), &data); err != nil {
		// 如果不是有效JSON，只做正则脱敏
		return sanitizeByPatterns(body)
	}

	sanitized := sanitizeJSONValue(data)
	result, _ := json.Marshal(sanitized)
	return string(result)
}

// sanitizeJSONValue 递归脱敏JSON值
func sanitizeJSONValue(v interface{}) interface{} {
	switch val := v.(type) {
	case map[string]interface{}:
		result := make(map[string]interface{})
		for key, value := range val {
			keyLower := strings.ToLower(key)
			if isSensitiveFieldName(keyLower) {
				result[key] = sanitizedPlaceholder
			} else {
				result[key] = sanitizeJSONValue(value)
			}
		}
		return result
	case []interface{}:
		result := make([]interface{}, len(val))
		for i, item := range val {
			result[i] = sanitizeJSONValue(item)
		}
		return result
	case string:
		// 对字符串值做正则脱敏
		return sanitizeByPatterns(val)
	default:
		return val
	}
}

// sanitizeFormData 脱敏表单数据
func sanitizeFormData(body string) string {
	values, err := url.ParseQuery(body)
	if err != nil {
		return sanitizeByPatterns(body)
	}

	for key := range values {
		keyLower := strings.ToLower(key)
		if isSensitiveFieldName(keyLower) {
			values.Set(key, sanitizedPlaceholder)
		}
	}

	return values.Encode()
}

// sanitizeByPatterns 使用正则模式脱敏
func sanitizeByPatterns(s string) string {
	result := s
	for _, pattern := range sensitivePatterns {
		result = pattern.ReplaceAllString(result, sanitizedPlaceholder)
	}
	return result
}

// isSensitiveFieldName 检查是否为敏感字段名
func isSensitiveFieldName(name string) bool {
	nameLower := strings.ToLower(name)
	for _, sensitive := range sensitiveFieldNames {
		if nameLower == sensitive || strings.Contains(nameLower, sensitive) {
			return true
		}
	}
	return false
}

// isSensitiveHeader 检查是否为敏感Header
func isSensitiveHeader(name string) bool {
	nameLower := strings.ToLower(name)
	for _, sensitive := range sensitiveHeaders {
		if nameLower == sensitive {
			return true
		}
	}
	return false
}

// ExtractPayloadSignature 提取请求的payload特征签名
// 用于ML检测payload变化（不含敏感数据值，只关注结构）
func ExtractPayloadSignature(method, path, query, body, contentType string) string {
	var parts []string

	// 方法和路径模式
	parts = append(parts, method)
	parts = append(parts, normalizePathPattern(path))

	// 查询参数键（排序后）
	if query != "" {
		if values, err := url.ParseQuery(query); err == nil {
			var keys []string
			for k := range values {
				keys = append(keys, k)
			}
			sortStrings(keys)
			parts = append(parts, "q:"+strings.Join(keys, ","))
		}
	}

	// 请求体结构
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "application/json") && body != "" {
		keys := extractJSONKeys(body)
		parts = append(parts, "j:"+strings.Join(keys, ","))
	} else if strings.Contains(ct, "application/x-www-form-urlencoded") && body != "" {
		if values, err := url.ParseQuery(body); err == nil {
			var keys []string
			for k := range values {
				keys = append(keys, k)
			}
			sortStrings(keys)
			parts = append(parts, "f:"+strings.Join(keys, ","))
		}
	}

	return strings.Join(parts, "|")
}

// extractJSONKeys 提取JSON的键结构（递归）
func extractJSONKeys(body string) []string {
	var data interface{}
	if err := json.Unmarshal([]byte(body), &data); err != nil {
		return nil
	}

	keys := make(map[string]bool)
	extractJSONKeysRecursive(data, "", keys)

	var result []string
	for k := range keys {
		result = append(result, k)
	}
	sortStrings(result)
	return result
}

func extractJSONKeysRecursive(v interface{}, prefix string, keys map[string]bool) {
	switch val := v.(type) {
	case map[string]interface{}:
		for key, value := range val {
			fullKey := key
			if prefix != "" {
				fullKey = prefix + "." + key
			}
			keys[fullKey] = true
			extractJSONKeysRecursive(value, fullKey, keys)
		}
	case []interface{}:
		if len(val) > 0 {
			// 只检查数组第一个元素的结构
			extractJSONKeysRecursive(val[0], prefix+"[]", keys)
		}
	}
}

func sortStrings(s []string) {
	for i := 0; i < len(s); i++ {
		for j := i + 1; j < len(s); j++ {
			if s[i] > s[j] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
}
