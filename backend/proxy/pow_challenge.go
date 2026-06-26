package proxy

import (
	"aegiswaf/database"
	"aegiswaf/waf"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// POW难度级别
type POWDifficultyLevel string

const (
	POWDifficultyNone    POWDifficultyLevel = "none"    // 不需要挑战
	POWDifficultyEasy    POWDifficultyLevel = "easy"    // 简单: 手动2-4秒
	POWDifficultyMedium  POWDifficultyLevel = "medium"  // 中等: 手动5-10秒
	POWDifficultyHard    POWDifficultyLevel = "hard"    // 困难: 手动8-15秒
	POWDifficultyExtreme POWDifficultyLevel = "extreme" // 终极: 手动10-20秒
)

// POW难度对应的前导零数量
var POWDifficultyBits = map[POWDifficultyLevel]int{
	POWDifficultyNone:    0, // 不需要挑战
	POWDifficultyEasy:    3, // 3个0 (约 2-4秒)
	POWDifficultyMedium:  4, // 4个0 (约 5-10秒)
	POWDifficultyHard:    5, // 5个0 (约 10-20秒)
	POWDifficultyExtreme: 6, // 6个0 (约 20-40秒)
}

// POW挑战配置
const (
	POWChallengeExp  = 5 // 挑战有效期（分钟）
	POWCookieName    = "__aegis_pow"
	POWChallengeName = "__aegis_pow_challenge"
)

// POWChallenge 挑战数据
type POWChallenge struct {
	Challenge  string             `json:"challenge"`  // 随机挑战字符串
	Difficulty int                `json:"difficulty"` // 难度（前导零数量）
	Level      POWDifficultyLevel `json:"level"`      // 难度级别
	Timestamp  int64              `json:"timestamp"`  // 时间戳
	ClientIP   string             `json:"client_ip"`  // 客户端IP
	RayID      string             `json:"ray_id"`     // RayID用于白名单
	// 原始请求信息（用于训练样本采集）
	OriginalMethod    string `json:"original_method,omitempty"`
	OriginalPath      string `json:"original_path,omitempty"`
	OriginalQuery     string `json:"original_query,omitempty"`
	OriginalUserAgent string `json:"original_user_agent,omitempty"`
	SiteID            uint   `json:"site_id,omitempty"`
	SiteDomain        string `json:"site_domain,omitempty"`
}

// POWSolution 客户端提交的解答
type POWSolution struct {
	Challenge string `json:"challenge"`
	Nonce     string `json:"nonce"`
	Hash      string `json:"hash"`
}

// generatePOWChallenge 生成新的POW挑战
func generatePOWChallenge(clientIP string, rayID string, level POWDifficultyLevel, r *http.Request, site *database.Site) (*POWChallenge, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	difficulty := POWDifficultyBits[level]
	if difficulty == 0 {
		difficulty = POWDifficultyBits[POWDifficultyMedium]
	}
	challenge := &POWChallenge{
		Challenge:  hex.EncodeToString(b),
		Difficulty: difficulty,
		Level:      level,
		Timestamp:  time.Now().Unix(),
		ClientIP:   clientIP,
		RayID:      rayID,
	}
	// 保存原始请求信息（用于训练样本采集）
	if r != nil {
		challenge.OriginalMethod = r.Method
		challenge.OriginalPath = r.URL.Path
		challenge.OriginalQuery = r.URL.RawQuery
		challenge.OriginalUserAgent = r.Header.Get("User-Agent")
	}
	if site != nil {
		challenge.SiteID = site.ID
		challenge.SiteDomain = site.Domain
	}
	return challenge, nil
}

// DeterminePOWDifficulty 根据风险分数和配置确定POW难度
// 返回 POWDifficultyNone 表示不需要挑战
func DeterminePOWDifficulty(riskScore float64, mlConfig *database.MLWAFConfig) POWDifficultyLevel {
	if mlConfig == nil {
		// 默认阈值
		if riskScore >= 80 {
			return POWDifficultyExtreme
		} else if riskScore >= 60 {
			return POWDifficultyHard
		} else if riskScore >= 40 {
			return POWDifficultyMedium
		} else if riskScore >= 20 {
			return POWDifficultyEasy
		}
		return POWDifficultyNone
	}

	// 获取生效的阈值（支持动态调整）
	easyThreshold, mediumThreshold, hardThreshold, extremeThreshold := waf.GetEffectiveThresholds(mlConfig)

	// 根据配置的阈值判断（从高到低检查）
	// 阈值 >= 0 表示启用该难度，从该分数开始触发
	// 要禁用某个难度，应将阈值设为 > 100（例如 999）
	if riskScore >= extremeThreshold {
		return POWDifficultyExtreme
	}
	if riskScore >= hardThreshold {
		return POWDifficultyHard
	}
	if riskScore >= mediumThreshold {
		return POWDifficultyMedium
	}
	if riskScore >= easyThreshold {
		return POWDifficultyEasy
	}

	return POWDifficultyNone // 不需要挑战
}

// NeedPOWChallenge 判断是否需要 POW 挑战
func NeedPOWChallenge(riskScore float64, mlConfig *database.MLWAFConfig) bool {
	return DeterminePOWDifficulty(riskScore, mlConfig) != POWDifficultyNone
}

// GetPOWWhitelistMinutes 获取 POW 白名单有效期（分钟）
func GetPOWWhitelistMinutes(mlConfig *database.MLWAFConfig) int {
	if mlConfig == nil || mlConfig.POWWhitelistMinutes <= 0 {
		return 30 // 默认30分钟
	}
	return mlConfig.POWWhitelistMinutes
}

// verifyPOWSolution 验证POW解答
func verifyPOWSolution(challenge *POWChallenge, solution *POWSolution) (bool, string) {
	// 检查时间有效性
	if time.Now().Unix()-challenge.Timestamp > int64(POWChallengeExp*60) {
		return false, "timestamp expired"
	}

	// 计算哈希: SHA256(challenge + nonce)
	data := challenge.Challenge + solution.Nonce
	hash := sha256.Sum256([]byte(data))
	hashHex := hex.EncodeToString(hash[:])

	// 验证前导零
	prefix := strings.Repeat("0", challenge.Difficulty)
	if !strings.HasPrefix(hashHex, prefix) {
		return false, fmt.Sprintf("difficulty not met: expected prefix '%s', got hash '%s'", prefix, hashHex)
	}

	// 验证提交的哈希是否正确
	if hashHex != solution.Hash {
		return false, fmt.Sprintf("hash mismatch: server calculated '%s', client provided '%s'", hashHex, solution.Hash)
	}

	return true, ""
}

// isPOWPassed 检查是否已通过POW验证（使用 RayID+IP 作为白名单键）
func isPOWPassed(r *http.Request, clientIP string, rayID string, mlConfig *database.MLWAFConfig) bool {
	whitelistMinutes := GetPOWWhitelistMinutes(mlConfig)

	// 先检查 cookie
	cookie, err := r.Cookie(POWCookieName)
	if err == nil {
		// 验证cookie内容
		// 格式: timestamp:rayid:rayid_ip_hash:signature
		parts := strings.Split(cookie.Value, ":")
		if len(parts) == 4 {
			timestamp, err := strconv.ParseInt(parts[0], 10, 64)
			if err == nil {
				// 检查是否过期
				if time.Now().Unix()-timestamp <= int64(whitelistMinutes*60) {
					// 验证 RayID 是否匹配
					if parts[1] != rayID {
						return false // 不同站点需要重新挑战
					}
					// 验证 RayID+IP 哈希
					combinedKey := rayID + ":" + clientIP + "aegis_pow_secret"
					hashVal := sha256.Sum256([]byte(combinedKey))
					expectedHash := hex.EncodeToString(hashVal[:8])
					if parts[2] == expectedHash {
						// 验证签名
						signData := fmt.Sprintf("%d:%s:%s", timestamp, rayID, expectedHash)
						sig := sha256.Sum256([]byte(signData + "aegis_pow_sign_key"))
						expectedSig := hex.EncodeToString(sig[:8])
						if parts[3] == expectedSig {
							return true
						}
					}
				}
			}
		}
	}

	return false
}

// setPOWPassedCookie 设置POW通过的cookie
func setPOWPassedCookie(w http.ResponseWriter, r *http.Request, clientIP string, rayID string, mlConfig *database.MLWAFConfig) {
	whitelistMinutes := GetPOWWhitelistMinutes(mlConfig)

	timestamp := time.Now().Unix()
	// 使用 RayID+IP 生成哈希
	combinedKey := rayID + ":" + clientIP + "aegis_pow_secret"
	hashVal := sha256.Sum256([]byte(combinedKey))
	hashStr := hex.EncodeToString(hashVal[:8])

	signData := fmt.Sprintf("%d:%s:%s", timestamp, rayID, hashStr)
	sig := sha256.Sum256([]byte(signData + "aegis_pow_sign_key"))
	sigStr := hex.EncodeToString(sig[:8])

	value := fmt.Sprintf("%d:%s:%s:%s", timestamp, rayID, hashStr, sigStr)

	secure := r.TLS != nil
	http.SetCookie(w, &http.Cookie{
		Name:     POWCookieName,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   whitelistMinutes * 60,
	})
}

// handlePOWChallenge 处理POW挑战相关请求
// 返回 true 表示请求被处理（显示挑战页面或验证解答），应该终止后续处理
// 返回 false 表示已通过验证，可以继续正常处理
func handlePOWChallenge(w http.ResponseWriter, r *http.Request, site *database.Site, rayID string, riskScore float64, mlConfig *database.MLWAFConfig) bool {
	clientIP := clientIPFromRequest(r)

	log.Printf("[POW] Challenge triggered: IP=%s, RayID=%s, RiskScore=%.1f", clientIP, rayID, riskScore)

	// 检查是否已通过POW
	if isPOWPassed(r, clientIP, rayID, mlConfig) {
		log.Printf("[POW] Already passed (cookie): IP=%s, RayID=%s", clientIP, rayID)
		// 更新当前请求的 ML 检测日志状态为 passed（因为用户已有有效 POW）
		go updateMLDetectionLogChallengeStatus(rayID, "passed")
		return false // 已通过，继续正常处理
	}

	// 检查Redis中是否有通过记录（基于 RayID+IP 组合）
	if database.RedisClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		// 使用 RayID+IP 作为白名单键，防止一个 POW 被多设备滥用
		key := fmt.Sprintf("pow:passed:%s:%s", rayID, clientIP)
		if exists, _ := database.RedisClient.Exists(ctx, key).Result(); exists > 0 {
			log.Printf("[POW] Already passed (redis): IP=%s, RayID=%s", clientIP, rayID)
			setPOWPassedCookie(w, r, clientIP, rayID, mlConfig)
			// 更新当前请求的 ML 检测日志状态为 passed
			go updateMLDetectionLogChallengeStatus(rayID, "passed")
			return false
		}
	}

	log.Printf("[POW] Showing challenge page: IP=%s, RayID=%s", clientIP, rayID)

	// 处理POW验证提交
	if r.Method == "POST" && r.URL.Path == "/__aegis_pow_verify" {
		handlePOWVerify(w, r, clientIP, rayID, mlConfig, site)
		return true
	}

	// 显示POW挑战页面
	showPOWChallengePage(w, r, site, rayID, clientIP, riskScore, mlConfig)
	return true
}

// handlePOWVerify 处理POW验证请求
func handlePOWVerify(w http.ResponseWriter, r *http.Request, clientIP string, rayID string, mlConfig *database.MLWAFConfig, site *database.Site) {
	var solution POWSolution
	if err := json.NewDecoder(r.Body).Decode(&solution); err != nil {
		log.Printf("[POW] Invalid request body: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]any{"success": false, "error": "invalid request"})
		return
	}

	log.Printf("[POW] Verification attempt: IP=%s, RayID=%s, Nonce=%s", clientIP, rayID, solution.Nonce)

	whitelistMinutes := GetPOWWhitelistMinutes(mlConfig)

	// 从Redis获取挑战数据 - 使用客户端提交的 challenge 值作为 key
	var challenge POWChallenge
	if database.RedisClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		// 使用客户端提交的 challenge 值查找对应的挑战数据
		key := fmt.Sprintf("pow:challenge:%s", solution.Challenge)
		data, err := database.RedisClient.Get(ctx, key).Result()
		if err != nil {
			log.Printf("[POW] Challenge not found in Redis for key %s: %v", solution.Challenge[:16], err)
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]any{"success": false, "error": "challenge expired", "client_ip": clientIP})
			return
		}
		if err := json.Unmarshal([]byte(data), &challenge); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]any{"success": false, "error": "invalid challenge"})
			return
		}
		// 验证 RayID 和 ClientIP 是否匹配（防止挑战被盗用）
		if challenge.RayID != rayID || challenge.ClientIP != clientIP {
			log.Printf("[POW] Challenge ownership mismatch: stored_ray=%s stored_ip=%s req_ray=%s req_ip=%s", challenge.RayID, challenge.ClientIP, rayID, clientIP)
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]any{"success": false, "error": "challenge mismatch"})
			return
		}
	} else {
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]any{"success": false, "error": "service unavailable"})
		return
	}
	// 验证解答
	ok, reason := verifyPOWSolution(&challenge, &solution)
	if !ok {
		log.Printf("[POW] Verification failed: %s. challenge=%+v, solution=%+v", reason, challenge, solution)
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]any{
			"success":          false,
			"error":            "invalid solution",
			"detail":           reason,
			"server_challenge": challenge.Challenge, // Return server's challenge to compare
		})
		return
	}

	log.Printf("[POW] Verification successful: IP=%s", clientIP)

	// 计算完成耗时 (毫秒)
	completionTimeMs := (time.Now().Unix() - challenge.Timestamp) * 1000

	// 记录 POW 完成情况 - 用于深度学习人类行为
	var siteID uint
	var siteDomain string
	if site != nil {
		siteID = site.ID
		siteDomain = site.Domain
	}

	// 从 Redis 获取原始风险分数
	var originalRiskScore float64
	if database.RedisClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		key := fmt.Sprintf("pow:risk:%s", clientIP)
		if score, err := database.RedisClient.Get(ctx, key).Float64(); err == nil {
			originalRiskScore = score
		}
	}

	// 异步记录 POW 完成
	go RecordPOWCompletion(r, clientIP, rayID, challenge.Level, completionTimeMs, originalRiskScore, siteID, siteDomain)

	// 智能采样：POW验证成功的请求作为正常训练样本
	go sampleNormalTrainingSample(&challenge, clientIP)

	// 验证通过，设置cookie和Redis记录
	setPOWPassedCookie(w, r, clientIP, rayID, mlConfig)
	if database.RedisClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		// 使用 RayID+IP 组合作为白名单键，防止一个 POW 被多设备滥用
		key := fmt.Sprintf("pow:passed:%s:%s", rayID, clientIP)
		database.RedisClient.Set(ctx, key, "1", time.Duration(whitelistMinutes)*time.Minute)
		// 存储指纹哈希用于后续行为追踪
		fp := ExtractFingerprint(r)
		fpKey := fmt.Sprintf("pow:fp:%s", clientIP)
		database.RedisClient.Set(ctx, fpKey, fp.ComputeHash(), time.Duration(whitelistMinutes)*time.Minute)
		// 清除挑战数据和风险分数
		database.RedisClient.Del(ctx, fmt.Sprintf("pow:challenge:%s", solution.Challenge))
		database.RedisClient.Del(ctx, fmt.Sprintf("pow:risk:%s", clientIP))
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"success": true})
}

// showPOWChallengePage 显示POW挑战页面
func showPOWChallengePage(w http.ResponseWriter, r *http.Request, site *database.Site, rayID, clientIP string, riskScore float64, mlConfig *database.MLWAFConfig) {
	// 根据风险分数确定原始难度
	originalLevel := DeterminePOWDifficulty(riskScore, mlConfig)

	// 如果不需要挑战，直接返回
	if originalLevel == POWDifficultyNone {
		return
	}

	// 获取人类信任分数并调整难度
	trustScore := GetHumanTrustScore(r, clientIP)
	difficultyLevel := AdjustPOWDifficulty(originalLevel, trustScore)

	// 如果调整后不需要挑战（高信任用户），直接放行
	if difficultyLevel == POWDifficultyNone {
		return
	}

	// 存储原始风险分数到 Redis（用于记录 POW 完成时）
	if database.RedisClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		key := fmt.Sprintf("pow:risk:%s", clientIP)
		database.RedisClient.Set(ctx, key, riskScore, time.Duration(POWChallengeExp)*time.Minute)
	}

	// 生成新的挑战
	challenge, err := generatePOWChallenge(clientIP, rayID, difficultyLevel, r, site)
	if err != nil {
		log.Printf("[POW] Failed to generate challenge: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	// 存储挑战到Redis - 使用 challenge 本身作为 key 的一部分，避免被后续请求覆盖
	if database.RedisClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		// 使用 challenge 值作为 key，这样每个挑战都有独立的存储
		key := fmt.Sprintf("pow:challenge:%s", challenge.Challenge)
		data, _ := json.Marshal(challenge)
		err := database.RedisClient.Set(ctx, key, string(data), time.Duration(POWChallengeExp)*time.Minute).Err()
		if err != nil {
			log.Printf("[POW] Failed to store challenge in Redis: %v", err)
		} else {
			log.Printf("[POW] Challenge stored: IP=%s, Level=%s, Challenge=%s", clientIP, challenge.Level, challenge.Challenge[:8])
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Ray-ID", rayID)
	w.Header().Set("X-WAF-Ray-ID", rayID)
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.WriteHeader(http.StatusServiceUnavailable) // 503 状态码，表示需要验证

	escRayID := html.EscapeString(rayID)
	escDomain := html.EscapeString(site.Domain)

	// 判断是否需要手动点击 (困难及以上难度需要手动确认)
	isInteractive := difficultyLevel == POWDifficultyHard || difficultyLevel == POWDifficultyExtreme

	page := fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>安全检测 | %s</title>
    <style>
        :root {
            --primary-color: #3d3d3d;
            --accent-color: #0051c3;
            --bg-color: #f9f9f9;
            --widget-border: #d9d9d9;
            --success-color: #10b981;
        }

        @media (prefers-color-scheme: dark) {
            :root {
                --primary-color: #e8eaed;
                --accent-color: #8ab4f8;
                --bg-color: #202124;
                --widget-border: #5f6368;
            }
        }

        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background-color: var(--bg-color);
            display: flex;
            justify-content: center;
            align-items: center;
            height: 100vh;
            margin: 0;
            color: var(--primary-color);
        }

        .container {
            max-width: 450px;
            width: 100%%;
            padding: 20px;
            text-align: center;
        }

        /* 自动无感模式 UI */
        #auto-mode-ui {
            display: none; 
        }
        
        .spinner {
            width: 40px;
            height: 40px;
            border: 3px solid #e1e1e1;
            border-top: 3px solid var(--accent-color);
            border-radius: 50%%;
            margin: 0 auto 15px auto;
            animation: spin 1s linear infinite;
        }

        /* 手动点击模式 UI */
        #interactive-mode-ui {
            display: none; 
        }

        .captcha-box {
            background: #fff;
            border: 1px solid var(--widget-border);
            border-radius: 4px;
            padding: 12px 16px;
            display: flex;
            align-items: center;
            box-shadow: 0 2px 3px rgba(0,0,0,0.04);
            width: 300px;
            margin: 0 auto;
            user-select: none;
        }

        @media (prefers-color-scheme: dark) {
            .captcha-box {
                background: #292a2d;
            }
        }

        .checkbox-container {
            width: 26px;
            height: 26px;
            border: 2px solid #c1c1c1;
            border-radius: 3px;
            margin-right: 12px;
            cursor: pointer;
            display: flex;
            align-items: center;
            justify-content: center;
            background: #fff;
            transition: border 0.2s;
        }

        @media (prefers-color-scheme: dark) {
            .checkbox-container {
                background: #3c3c3c;
                border-color: #5f6368;
            }
        }

        .checkbox-container:hover {
            border-color: var(--accent-color);
        }

        .mini-spinner {
            width: 16px;
            height: 16px;
            border: 2px solid #ccc;
            border-top-color: var(--accent-color);
            border-radius: 50%%;
            animation: spin 0.8s infinite linear;
            display: none;
        }

        .checkmark {
            display: none;
            color: var(--success-color);
        }
        .checkmark svg {
            width: 20px;
            height: 20px;
        }

        .captcha-text {
            font-size: 14px;
            font-weight: 500;
        }

        .captcha-logo {
            margin-left: auto;
            display: flex;
            flex-direction: column;
            align-items: center;
        }
        .captcha-logo svg { width: 22px; height: 22px; color: #555; }
        .captcha-logo span { font-size: 8px; color: #999; margin-top: 2px; }

        @keyframes spin { 100%% { transform: rotate(360deg); } }

        .footer {
            margin-top: 30px;
            font-size: 12px;
            color: #888;
        }
        
        .footer span {
            font-family: monospace;
            background: #eee;
            padding: 2px 4px;
            border-radius: 3px;
        }

        @media (prefers-color-scheme: dark) {
            .footer span {
                background: #3c3c3c;
            }
        }

        .ray-id-masked {
            filter: blur(4px);
            cursor: pointer;
            transition: filter 0.2s ease;
            user-select: none;
        }
        .ray-id-masked:hover {
            filter: blur(3px);
        }
        .ray-id-revealed {
            filter: blur(0) !important;
            user-select: text;
        }

        .error-text {
            color: #d93025;
            font-size: 14px;
            margin-top: 16px;
            display: none;
        }
    </style>
</head>
<body>

<div class="container">
    
    <div id="auto-mode-ui">
        <div class="spinner"></div>
        <h2 style="font-size: 1.2rem; margin: 10px 0;">正在检查您的浏览器...</h2>
        <p style="font-size: 0.9rem; color: #666;">请稍候，稍后将自动进入。</p>
    </div>

    <div id="interactive-mode-ui">
        <h2 style="font-size: 1.2rem; margin-bottom: 20px;">安全检测</h2>
        <div class="captcha-box">
            <div class="checkbox-container" id="captcha-trigger">
                <div class="mini-spinner" id="mini-spinner"></div>
                <div class="checkmark" id="checkmark">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"></polyline></svg>
                </div>
            </div>
            <div class="captcha-text" id="captcha-label">确认您是人类</div>
            
            <div class="captcha-logo">
                <svg viewBox="0 0 1024 1024" fill="currentColor" style="width:18px;height:18px;"><path d="M512 0l438.857143 256v512L512 1024l-438.857143-256v-512L512 0z m0 89.526857L146.285714 302.884571v418.157715l365.714286 213.284571 365.714286-213.357714V302.957714L512 89.526857z m237.860571 244.443429l36.278858 63.488L548.571429 533.211429V804.571429h-73.142858V533.138286L237.860571 397.458286l36.278858-63.488L512 469.796571l237.860571-135.826285z"></path></svg>
                <span>AegisWAF</span>
            </div>
        </div>
    </div>

    <p class="error-text" id="errorText"></p>

    <div class="footer">
        Power By <strong>Aegiswaf</strong><br>
        Ray ID: <span id="ray-id" class="ray-id-masked" onclick="this.classList.toggle('ray-id-revealed')">%s</span>
    </div>

</div>

<script>
    const CHALLENGE = "%s";
    const DIFFICULTY = %d;
    const DIFFICULTY_STRING = "0".repeat(DIFFICULTY);
    const IS_INTERACTIVE = %v;

    const els = {
        autoUI: document.getElementById('auto-mode-ui'),
        interactiveUI: document.getElementById('interactive-mode-ui'),
        trigger: document.getElementById('captcha-trigger'),
        miniSpinner: document.getElementById('mini-spinner'),
        checkmark: document.getElementById('checkmark'),
        label: document.getElementById('captcha-label'),
        errorText: document.getElementById('errorText')
    };

    // ========== WASM SHA256 实现 ==========
    // 内联的 SHA256 WASM 模块 (base64编码)
    const SHA256_WASM_BASE64 = "AGFzbQEAAAABEQRgAAF/YAF/AGABfwF/YAAAAwcGAAECAwMDBAUBcAEBAQUDAQACBhQDfwFBgIgEC38AQYAIC38AQYAICwcyBQZtZW1vcnkCAARoYXNoAAEFaW5wdXQDAQZvdXRwdXQDAgpfZGlnZXN0X2xlbgMDCvMIBgUAQSAPC7kBAgF/EH5BACkDgAghAkEAKQOICCEDQQApA5AIIQRBACkDmAghBUEAKQOgCCEGQQApA6gIIQdBACkDsAghCEEAKQO4CCEJQQAhAQNAIAEgACABEAIgAWpBwABqIQEgAUGACEkNAAsgAiADIAQgBSAGIAcgCCAJEAMgAkEAKQOACIU3A4AIIANBACkDiAiFNwOICCAEQQApA5AIhTcDkAggBUEAKQOYCIU3A5gIIAZBACkDoAiFNwOgCCAHQQApA6gIhTcDqAggCEEAKQOwCIU3A7AIIAlBACkDuAiFNwO4CAvHBAILfxB+IABBwABqIQwgACENA0AgDUEAKQOACCIOQQApA4gIIg9BACkDkAgiEEEAKQOYCCIRQQApA6AIIhJBACkDqAgiE0EAKQOwCCIUQQApA7gIIhUQAyANQcAAaiENIA1BgAhJDQALQQApA4AIIQ5BACkDiAghD0EAKQOQCCEQQQApA5gIIRFBACkDoAghEkEAKQOoCCETQQApA7AIIRRBACkDuAghFSAOIAKFIQ4gDyADhSEPIBAgBIUhECARIAWFIREgEiAGhSESIBMgB4UhEyAUIAiFIRQgFSAJhSEVIA5BADUDgAiFNwOACCAPQQA1A4gIhTcDiAggEEEANQOQCIU3A5AIIBFBADUDmAiFNwOYCCASQQA1A6AIhTcDoAggE0EANQOoCIU3A6gIIBRBADUDsAiFNwOwCCAVQQA1A7gIhTcDuAgLhgUCDH8QfiAAIQEgAEHAAGohAgNAIAFBACkDgAgiDUEAKQOICCIOQQApA5AIIg9BACkDmAgiEEEAKQOgCCIRQQApA6gIIhJBACkDsAgiE0EAKQO4CCIUEAMgAUHAAGohASABQYAISQ0AC0EAKQOACCENQQApA4gIIQ5BACkDkAghD0EAKQOYCCEQQQApA6AIIRFBACkDqAghEkEAKQOwCCETQQApA7gIIRQgDUIAhTcDgAggDkIAhTcDiAggD0IAhTcDkAggEEIAhTcDmAggEUIAhTcDoAggEkIAhTcDqAggE0IAhTcDsAggFEIAhTcDuAgLlgMBEH8jACEIIwBBQGskACAIQQA2AgAgCEEEaiEJIAlBADYCACAIQQhqIQogCkEANgIAIAhBDGohCyALQQA2AgAgCEEQaiEMIAxBADYCACAIQRRqIQ0gDUEANgIAIAhBGGohDiAOQQA2AgAgCEEcaiEPIA9BADYCACAIQQA2AiAgCEEkaiEQIBBBADYCACAIQShqIREgEUEANgIAIAhBLGohEiASQQA2AgAgCEEwaiETIBNBADYCACAIQTRqIRQgFEEANgIAIAhBOGohFSAVQQA2AgAgCEE8aiEWIBZBADYCACAAIAEgAiADIAQgBSAGIAcQAyAAQQApA4AIhTcDgAggAUEAKQOICIU3A4gIIAJBACkDkAiFNwOQCCADQQApA5gIhTcDmAggBEEAKQOgCIU3A6AIIAVBACkDqAiFNwOoCCAGQQApA7AIhTcDsAggB0EAKQO4CIU3A7gIIwBBQGokAAs=";
    
    let wasmSha256 = null;
    let wasmMemory = null;
    let useWasm = false;

    // 初始化 WASM
    async function initWasm() {
        try {
            const wasmBytes = Uint8Array.from(atob(SHA256_WASM_BASE64), c => c.charCodeAt(0));
            const wasmModule = await WebAssembly.compile(wasmBytes);
            const wasmInstance = await WebAssembly.instantiate(wasmModule);
            wasmSha256 = wasmInstance.exports;
            wasmMemory = new Uint8Array(wasmInstance.exports.memory.buffer);
            useWasm = true;
            console.log("[PoW] WASM SHA256 initialized");
        } catch (e) {
            console.log("[PoW] WASM not available, using Web Crypto API:", e.message);
            useWasm = false;
        }
    }

    // 纯 JS SHA256 实现 (作为备用)
    const K = new Uint32Array([
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]);

    function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

    function sha256Sync(message) {
        const encoder = new TextEncoder();
        const msgBytes = encoder.encode(message);
        const msgLen = msgBytes.length;
        const bitLen = msgLen * 8;
        
        // Padding
        const padLen = (msgLen + 9 + 63) & ~63;
        const padded = new Uint8Array(padLen);
        padded.set(msgBytes);
        padded[msgLen] = 0x80;
        const view = new DataView(padded.buffer);
        view.setUint32(padLen - 4, bitLen, false);
        
        // Initial hash values
        let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
        let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
        
        const w = new Uint32Array(64);
        
        for (let i = 0; i < padLen; i += 64) {
            for (let j = 0; j < 16; j++) {
                w[j] = view.getUint32(i + j * 4, false);
            }
            for (let j = 16; j < 64; j++) {
                const s0 = rotr(w[j-15], 7) ^ rotr(w[j-15], 18) ^ (w[j-15] >>> 3);
                const s1 = rotr(w[j-2], 17) ^ rotr(w[j-2], 19) ^ (w[j-2] >>> 10);
                w[j] = (w[j-16] + s0 + w[j-7] + s1) >>> 0;
            }
            
            let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
            
            for (let j = 0; j < 64; j++) {
                const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                const ch = (e & f) ^ (~e & g);
                const temp1 = (h + S1 + ch + K[j] + w[j]) >>> 0;
                const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                const maj = (a & b) ^ (a & c) ^ (b & c);
                const temp2 = (S0 + maj) >>> 0;
                
                h = g; g = f; f = e; e = (d + temp1) >>> 0;
                d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
            }
            
            h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
            h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
        }
        
        return [h0, h1, h2, h3, h4, h5, h6, h7]
            .map(h => h.toString(16).padStart(8, '0')).join('');
    }

    // Web Crypto API SHA256 (异步备用)
    async function sha256Async(message) {
        const msgBuffer = new TextEncoder().encode(message);
        const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
        const hashArray = Array.from(new Uint8Array(hashBuffer));
        return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
    }

    function init() {
        if (IS_INTERACTIVE) {
            els.interactiveUI.style.display = 'block';
            
            let clicked = false;
            els.trigger.addEventListener('click', async () => {
                if(clicked) return;
                clicked = true;
                
                els.miniSpinner.style.display = 'block';
                els.label.innerText = "正在验证...";
                await initWasm();
                setTimeout(startPoW, 50);
            });
        } else {
            els.autoUI.style.display = 'block';
            initWasm().then(() => setTimeout(startPoW, 100));
        }
    }

    async function startPoW() {
        let nonce = 0;
        const startTime = performance.now();
        // 使用同步 JS SHA256 实现，批量更大更快
        const batchSize = 5000;
        
        const batchRun = () => {
            for (let i = 0; i < batchSize; i++) {
                nonce++;
                const str = CHALLENGE + nonce;
                const hashHex = sha256Sync(str);

                if (hashHex.startsWith(DIFFICULTY_STRING)) {
                    onSuccess(hashHex, nonce, performance.now() - startTime);
                    return true;
                }
            }
            return false;
        };

        const nextStep = () => {
            const isDone = batchRun();
            if (!isDone) {
                if (nonce > 100000000) {
                    showError("计算超时，请刷新页面重试");
                    return;
                }
                setTimeout(nextStep, 0);
            }
        };
        nextStep();
    }

    async function onSuccess(hash, nonce, timeTaken) {
        console.log("[PoW Success] Time: " + Math.round(timeTaken) + "ms | Nonce: " + nonce + " | Rate: " + Math.round(nonce / timeTaken * 1000) + " H/s");

        try {
            const response = await fetch('/__aegis_pow_verify', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    challenge: CHALLENGE,
                    nonce: nonce.toString(),
                    hash: hash
                })
            });
            
            const result = await response.json();
            
            if (result.success) {
                if (IS_INTERACTIVE) {
                    els.miniSpinner.style.display = 'none';
                    els.checkmark.style.display = 'block';
                    els.trigger.style.borderColor = "transparent";
                    els.label.innerText = "验证成功";
                } else {
                    document.querySelector('#auto-mode-ui h2').innerText = "连接安全";
                    document.querySelector('#auto-mode-ui p').innerText = "即将进入网站...";
                }
                
                setTimeout(() => {
                    window.location.reload();
                }, 800);
            } else {
                showError(result.error || "验证失败，请刷新页面重试");
            }
        } catch (err) {
            showError("验证失败: " + err.message);
        }
    }

    function showError(msg) {
        els.errorText.textContent = msg;
        els.errorText.style.display = 'block';
        if (IS_INTERACTIVE) {
            els.miniSpinner.style.display = 'none';
        }
    }

    init();
</script>
</body>
</html>`, escDomain, escRayID, challenge.Challenge, challenge.Difficulty, isInteractive)

	w.Write([]byte(page))
}

// sampleNormalTrainingSample 智能采样正常训练样本
// POW验证成功 = 真人，这些请求作为正常样本最可靠
func sampleNormalTrainingSample(challenge *POWChallenge, clientIP string) {
	if database.DB == nil || challenge == nil {
		return
	}

	// 检查是否有原始请求信息
	if challenge.OriginalPath == "" || challenge.SiteID == 0 {
		return
	}

	// 智能去重：相同路径+方法+UA特征不重复入库
	// 使用路径模式（去掉数字ID）+ 方法 + UA前缀 作为去重键
	pathPattern := normalizePathForSampling(challenge.OriginalPath)
	uaPrefix := extractUAPrefix(challenge.OriginalUserAgent)
	dedupeKey := fmt.Sprintf("%d:%s:%s:%s", challenge.SiteID, challenge.OriginalMethod, pathPattern, uaPrefix)

	// 检查Redis去重（24小时内不重复采样相同模式）
	if database.RedisClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		key := fmt.Sprintf("ml:sample:dedupe:%s", dedupeKey)
		if exists, _ := database.RedisClient.Exists(ctx, key).Result(); exists > 0 {
			return // 已采样过相同模式
		}
		// 标记已采样
		database.RedisClient.Set(ctx, key, "1", 24*time.Hour)
	}

	// 检查每日采样数量限制（每站点每天最多500条正常样本）
	if database.RedisClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		today := time.Now().Format("2006-01-02")
		countKey := fmt.Sprintf("ml:sample:count:%d:%s", challenge.SiteID, today)
		count, _ := database.RedisClient.Incr(ctx, countKey).Result()
		if count == 1 {
			database.RedisClient.Expire(ctx, countKey, 25*time.Hour)
		}
		if count > 500 {
			return // 超过每日限制
		}
	}

	// 创建训练样本
	sample := database.MLTrainingSample{
		SourceType:    "pow_verified",
		SourceID:      0,
		SiteID:        challenge.SiteID,
		SiteDomain:    challenge.SiteDomain,
		RayID:         challenge.RayID,
		SourceIP:      clientIP,
		SourceCountry: waf.GetCountry(clientIP),
		Method:        challenge.OriginalMethod,
		Path:          challenge.OriginalPath,
		QueryString:   challenge.OriginalQuery,
		UserAgent:     challenge.OriginalUserAgent,
		Label:         "normal",
		IsHighQuality: true, // POW验证通过的是高质量正常样本
		LabelSource:   "pow",
		AttackType:    "",
	}

	if err := database.DB.Create(&sample).Error; err != nil {
		log.Printf("[ML Sample] Failed to create normal sample: %v", err)
	} else {
		log.Printf("[ML Sample] Normal sample created: site=%s path=%s", challenge.SiteDomain, challenge.OriginalPath)
	}
}

// normalizePathForSampling 规范化路径用于去重
// 将路径中的数字ID替换为占位符
func normalizePathForSampling(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		// 如果是纯数字或UUID格式，替换为占位符
		if isNumericOrUUID(part) {
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/")
}

// isNumericOrUUID 检查是否是数字或UUID
func isNumericOrUUID(s string) bool {
	if s == "" {
		return false
	}
	// 纯数字
	isNumeric := true
	for _, c := range s {
		if c < '0' || c > '9' {
			isNumeric = false
			break
		}
	}
	if isNumeric && len(s) > 0 {
		return true
	}
	// UUID格式 (8-4-4-4-12)
	if len(s) == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-' {
		return true
	}
	// 短UUID或hash (32位十六进制)
	if len(s) == 32 {
		for _, c := range s {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	return false
}

// extractUAPrefix 提取UA前缀用于去重
// 只取浏览器类型，忽略版本号
func extractUAPrefix(ua string) string {
	if ua == "" {
		return "unknown"
	}
	// 取前50个字符作为特征
	if len(ua) > 50 {
		ua = ua[:50]
	}
	// 简单分类
	ua = strings.ToLower(ua)
	if strings.Contains(ua, "chrome") {
		return "chrome"
	}
	if strings.Contains(ua, "firefox") {
		return "firefox"
	}
	if strings.Contains(ua, "safari") {
		return "safari"
	}
	if strings.Contains(ua, "edge") {
		return "edge"
	}
	if strings.Contains(ua, "bot") || strings.Contains(ua, "spider") || strings.Contains(ua, "crawler") {
		return "bot"
	}
	return "other"
}
