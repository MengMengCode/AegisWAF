// Package handlers 提供WAF管理API的HTTP处理函数
// 本文件作为handlers包的入口，导入必要的依赖
// 具体功能已拆分到各个子文件中：
// - sites.go: 站点管理
// - certificates*.go: SSL证书管理
// - attack_logs.go: 攻击日志
// - traffic_logs.go: 流量日志
// - patterns.go: 攻击特征
// - whitelist.go: 白名单规则
// - rulesets.go: 规则库管理
// - ai_config.go: AI配置
// - ai_utils.go: AI工具函数
// - admin.go: 管理员设置
// - dashboard.go: 仪表盘统计
// - system.go: 系统设置
// - attacker_profiles.go: 攻击者画像
// - traffic_review.go: 流量AI审查
// - auth.go: 认证
// - dns_check.go: DNS检查
// - attack_type_i18n.go: 攻击类型国际化
// - ai_auto_review.go: AI自动研判
// - ml_waf.go: ML WAF
// - ml_baseline.go: ML基线
// - ip_restrictions.go: IP限制
// - ruleset_import.go: 规则库导入
// - attacker_profiles_v3.go: 攻击者画像V3
package handlers

// 本文件不再包含具体函数实现，所有功能已拆分到对应的子文件中
