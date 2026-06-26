package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"aegiswaf/database"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type importRuleSetPayload struct {
	SchemaVersion int `json:"schema_version"`
	RuleSet       struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Type        string `json:"type"`
		Source      string `json:"source"`
		Version     string `json:"version"`
		Enabled     *bool  `json:"enabled"`
		Editable    *bool  `json:"editable"`
	} `json:"ruleset"`
	Patterns []struct {
		Name        string `json:"name"`
		Pattern     string `json:"pattern"`
		PatternType string `json:"pattern_type"`
		AttackType  string `json:"attack_type"`
		RiskLevel   string `json:"risk_level"`
		Enabled     *bool  `json:"enabled"`
		Description string `json:"description"`
		AutoAdded   *bool  `json:"auto_added"`
	} `json:"patterns"`
}

type importURLRequest struct {
	URL       string `json:"url"`
	RuleSetID uint   `json:"ruleset_id"`
}

// ImportRuleSetFromURL 通过 URL 下载 JSON 并导入规则集
func ImportRuleSetFromURL(c *gin.Context) {
	var req importURLRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if strings.TrimSpace(req.URL) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "url 不能为空"})
		return
	}

	b, err := fetchJSONFromURL(req.URL)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	payload, err := parseImportPayload(b)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	summary, err := importRuleSetPayloadToDB(payload, req.RuleSetID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": summary})
}

// ImportRuleSetUpload 上传 JSON 文件并导入规则集
func ImportRuleSetUpload(c *gin.Context) {
	var targetRuleSetID uint
	if v := strings.TrimSpace(c.PostForm("ruleset_id")); v != "" {
		// ignore parse error silently to keep UX simple
		_, _ = fmt.Sscanf(v, "%d", &targetRuleSetID)
	}

	file, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "缺少上传文件 file"})
		return
	}

	f, err := file.Open()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "打开上传文件失败"})
		return
	}
	defer f.Close()

	b, err := io.ReadAll(io.LimitReader(f, 10<<20)) // 10MB
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "读取上传文件失败"})
		return
	}

	payload, err := parseImportPayload(b)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	summary, err := importRuleSetPayloadToDB(payload, targetRuleSetID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": summary})
}

type importSummary struct {
	RuleSetID       uint   `json:"ruleset_id"`
	RuleSetCreated  bool   `json:"ruleset_created"`
	Inserted        int    `json:"inserted"`
	SkippedExisting int    `json:"skipped_existing"`
	SkippedInvalid  int    `json:"skipped_invalid"`
	Message         string `json:"message"`
}

func parseImportPayload(b []byte) (*importRuleSetPayload, error) {
	var payload importRuleSetPayload
	if err := json.Unmarshal(b, &payload); err != nil {
		return nil, fmt.Errorf("JSON 解析失败: %w", err)
	}
	payload.RuleSet.Name = strings.TrimSpace(payload.RuleSet.Name)
	if payload.RuleSet.Name == "" {
		return nil, errors.New("ruleset.name 不能为空")
	}
	if len(payload.Patterns) == 0 {
		return nil, errors.New("patterns 不能为空")
	}
	return &payload, nil
}

func importRuleSetPayloadToDB(payload *importRuleSetPayload, targetRuleSetID uint) (*importSummary, error) {
	summary := &importSummary{}

	err := database.DB.Transaction(func(tx *gorm.DB) error {
		var rs database.RuleSet
		created := false

		if targetRuleSetID != 0 {
			if err := tx.First(&rs, targetRuleSetID).Error; err != nil {
				return fmt.Errorf("目标规则库不存在: %w", err)
			}
		} else {
			// 优先按 name 查找复用（最常用的场景：导入 OWASP CRS 到已存在的 OWASP CRS 规则库）
			if err := tx.Where("name = ?", payload.RuleSet.Name).First(&rs).Error; err != nil {
				if !errors.Is(err, gorm.ErrRecordNotFound) {
					return err
				}
				created = true
				rs = database.RuleSet{
					Name:        clamp(payload.RuleSet.Name, 100),
					Description: payload.RuleSet.Description,
					Type:        "imported",
					Source:      clamp(payload.RuleSet.Source, 100),
					Version:     clamp(payload.RuleSet.Version, 50),
					Enabled:     true,
					Editable:    false,
				}
				if payload.RuleSet.Enabled != nil {
					rs.Enabled = *payload.RuleSet.Enabled
				}
				if payload.RuleSet.Editable != nil {
					rs.Editable = *payload.RuleSet.Editable
				}
				if err := tx.Create(&rs).Error; err != nil {
					return err
				}
			}
		}

		// 对已有 ruleset，做最小字段刷新（不强制覆盖 enabled）
		updates := map[string]any{}
		if strings.TrimSpace(payload.RuleSet.Description) != "" {
			updates["description"] = payload.RuleSet.Description
		}
		if strings.TrimSpace(payload.RuleSet.Source) != "" {
			updates["source"] = clamp(payload.RuleSet.Source, 100)
		}
		if strings.TrimSpace(payload.RuleSet.Version) != "" {
			updates["version"] = clamp(payload.RuleSet.Version, 50)
		}
		// 重要：导入到“自定义规则库(ID=1)”时，保留其 custom/可编辑属性。
		if rs.ID != 1 {
			updates["type"] = "imported"
			updates["editable"] = false
		}
		if len(updates) > 0 {
			if err := tx.Model(&database.RuleSet{}).Where("id = ?", rs.ID).Updates(updates).Error; err != nil {
				return err
			}
		}

		// 取已存在的 (pattern, pattern_type) 用于去重
		type existingKey struct {
			Pattern     string
			PatternType string
		}
		var existing []struct {
			Pattern     string
			PatternType string
		}
		if err := tx.Model(&database.AttackPattern{}).
			Select("pattern, pattern_type").
			Where("ruleset_id = ?", rs.ID).
			Find(&existing).Error; err != nil {
			return err
		}
		existingSet := map[existingKey]struct{}{}
		for _, e := range existing {
			existingSet[existingKey{Pattern: e.Pattern, PatternType: e.PatternType}] = struct{}{}
		}

		seenInFile := map[existingKey]struct{}{}
		var toCreate []database.AttackPattern

		for _, p := range payload.Patterns {
			name := strings.TrimSpace(p.Name)
			pattern := strings.TrimSpace(p.Pattern)
			pt := strings.TrimSpace(p.PatternType)

			if name == "" || pattern == "" {
				summary.SkippedInvalid++
				continue
			}
			if pt != "regex" && pt != "string" {
				summary.SkippedInvalid++
				continue
			}

			key := existingKey{Pattern: pattern, PatternType: pt}
			if _, ok := seenInFile[key]; ok {
				summary.SkippedExisting++
				continue
			}
			seenInFile[key] = struct{}{}

			if _, ok := existingSet[key]; ok {
				summary.SkippedExisting++
				continue
			}

			enabled := true
			if p.Enabled != nil {
				enabled = *p.Enabled
			}
			autoAdded := false
			if p.AutoAdded != nil {
				autoAdded = *p.AutoAdded
			}

			risk := normalizeRisk(p.RiskLevel)
			atk := strings.TrimSpace(p.AttackType)
			if atk == "" {
				atk = "generic"
			}

			toCreate = append(toCreate, database.AttackPattern{
				RuleSetID:   rs.ID,
				Name:        clamp(name, 200),
				Pattern:     pattern,
				PatternType: pt,
				AttackType:  atk,
				RiskLevel:   risk,
				Enabled:     enabled,
				Description: p.Description,
				AutoAdded:   autoAdded,
			})
		}

		if len(toCreate) > 0 {
			if err := tx.CreateInBatches(&toCreate, 200).Error; err != nil {
				return err
			}
			summary.Inserted = len(toCreate)
		}

		// 更新 rule_count
		var count int64
		if err := tx.Model(&database.AttackPattern{}).Where("ruleset_id = ? AND deleted_at IS NULL", rs.ID).Count(&count).Error; err != nil {
			return err
		}
		if err := tx.Model(&database.RuleSet{}).Where("id = ?", rs.ID).Update("rule_count", count).Error; err != nil {
			return err
		}

		summary.RuleSetID = rs.ID
		summary.RuleSetCreated = created
		if created {
			summary.Message = "已创建新规则库并导入"
		} else {
			summary.Message = "已导入到已有规则库"
		}
		return nil
	})

	if err != nil {
		return nil, err
	}
	return summary, nil
}

func normalizeRisk(r string) string {
	r = strings.ToLower(strings.TrimSpace(r))
	switch r {
	case "low", "medium", "high", "critical":
		return r
	default:
		return "medium"
	}
}

func clamp(s string, max int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

func fetchJSONFromURL(raw string) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("url 格式不正确")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("仅支持 http/https")
	}
	if u.Hostname() == "" {
		return nil, errors.New("url host 不能为空")
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return nil, errors.New("禁止访问 localhost")
	}
	if err := blockPrivateHosts(u.Hostname()); err != nil {
		return nil, err
	}

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(raw)
	if err != nil {
		return nil, fmt.Errorf("下载失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("下载失败: http %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return io.ReadAll(io.LimitReader(resp.Body, 10<<20))
}

func blockPrivateHosts(host string) error {
	// If host is an IP literal, validate directly.
	if ip := net.ParseIP(host); ip != nil {
		if !isPublicIP(ip) {
			return errors.New("禁止访问内网/本地地址")
		}
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return errors.New("域名解析失败")
	}
	for _, a := range ips {
		if !isPublicIP(a.IP) {
			return errors.New("禁止访问内网/本地地址")
		}
	}
	return nil
}

func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if ip.IsMulticast() {
		return false
	}
	if ip.IsPrivate() {
		return false
	}
	// Ensure global unicast (filters out unspecified, etc.)
	return ip.IsGlobalUnicast()
}
