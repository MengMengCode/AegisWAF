package database

// DefaultAIPresetPrompts returns the built-in preset prompts for AI analysis.
// Users can edit/override this value via the AI config UI.
func DefaultAIPresetPrompts() string {
	return "规则：\n" +
		"1) 仅输出JSON（系统会解析JSON）；\n" +
		"1.1) attack_type 必须输出英文 code（小写+下划线），且只能从以下中选择：unknown, info_disclosure, file_upload, rce, xss, resource_probing, path_traversal, ssrf, sensitive_file, generic；\n" +
		"2) 若是明显攻击（SQLi/XSS/路径穿越/命令注入/探测扫描等），risk_score 给到 0.8~1，should_block=true；\n" +
		"3) 若是可疑但不确定，risk_score 0.4~0.7，should_block=false，并说明需要人工复核；\n" +
		"4) suggest_pattern 仅在能给出可执行且低误报的规则时提供（pattern_type=regex/string；如包含 attack_type 字段，也必须使用上述英文 code）；\n" +
		"5) 优先基于 payload 特征而不是纯路径做拦截，避免误封正常业务。\n" +
		"输出JSON字段说明：risk_score(0-1), attack_type, should_block, reason, suggest_pattern(可选)。"
}
