package handlers

import (
	"strings"

	"aegiswaf/database"
)

func attackTypeCodeFromAny(v string) string {
	s := strings.TrimSpace(v)
	if s == "" {
		return "unknown"
	}

	// For AI output, we intentionally reduce attack_type into a few big categories.
	// We still accept many inputs (codes/Chinese labels/aliases), but always normalize
	// into one of:
	// unknown, info_disclosure, file_upload, rce, xss, resource_probing,
	// path_traversal, sensitive_file, ssrf, generic.

	// Chinese labels (and common variants) -> canonical codes.
	switch s {
	case "未知":
		return "unknown"
	case "信息泄露":
		return "info_disclosure"
	case "恶意文件上传":
		return "file_upload"
	case "远程代码执行":
		return "rce"
	case "跨站脚本", "XSS":
		return "xss"
	case "服务端请求伪造", "SSRF":
		return "ssrf"
	case "目录遍历", "路径遍历":
		return "path_traversal"
	case "路径穿越/敏感文件", "路径穿越/敏感文", "敏感文件访问":
		return "sensitive_file"
	case "resource probing", "资源探测", "漏洞扫描", "暴力破解", "恶意爬虫/机器人", "恶意爬虫":
		return "resource_probing"
	case "通用攻击":
		return "generic"
	}

	key := strings.ToLower(strings.TrimSpace(s))
	if key == "" {
		return "unknown"
	}

	// Canonical codes & aliases -> big categories
	switch key {
	case "unknown", "ai_suspect":
		return "unknown"
	case "info_disclosure", "information_disclosure", "data_exfiltration", "sensitive_data":
		return "info_disclosure"
	case "file_upload", "malicious_file_upload", "upload":
		return "file_upload"
	case "rce", "remote_code_execution", "command_execution", "webshell", "command_injection", "code_injection", "ssti", "deserialization":
		return "rce"
	case "xss":
		return "xss"
	case "ssrf":
		return "ssrf"
	case "path_traversal", "directory_traversal", "dir_traversal":
		return "path_traversal"
	case "sensitive_file", "sensitive_path", "sensitive_file_access", "lfi", "rfi", "file_inclusion":
		return "sensitive_file"
	case "resource_probing", "resource probing", "scanner", "vuln_scan", "probe", "brute_force", "bad_bot", "malicious_crawler":
		return "resource_probing"
	case "generic", "general":
		return "generic"
	default:
		// Any other fine-grained type is grouped into generic for AI.
		return "generic"
	}
}

func attackTypeCNFromCode(v string) string {
	key := strings.ToLower(strings.TrimSpace(v))
	if key == "" {
		return "未知"
	}

	switch key {
	case "xss":
		return "跨站脚本"
	case "rce":
		return "远程代码执行"
	case "file_upload":
		return "恶意文件上传"
	case "ssrf":
		return "服务端请求伪造"
	case "path_traversal":
		return "目录遍历"
	case "sensitive_file":
		return "路径穿越/敏感文件"
	case "resource_probing":
		return "资源探测"
	case "info_disclosure", "information_disclosure":
		return "信息泄露"
	case "generic":
		return "通用攻击"
	case "unknown":
		return "未知"
	default:
		// For AI, anything unexpected is grouped into 通用攻击.
		return "通用攻击"
	}
}

func localizeAIAutoReviewItemForResponse(item *database.AIAutoReviewItem) {
	if item == nil {
		return
	}
	item.AttackType = attackTypeCNFromCode(item.AttackType)
	if item.SuggestPatternAttackType != "" {
		item.SuggestPatternAttackType = attackTypeCNFromCode(item.SuggestPatternAttackType)
	}
}
