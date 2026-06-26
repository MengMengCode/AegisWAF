package proxy

import (
	"aegiswaf/database"
	"aegiswaf/waf"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

var (
	siteCache       map[string]*database.Site
	siteCacheMux    sync.RWMutex
	lastCacheTime   time.Time
	acmeManagers    map[string]*autocert.Manager // key = normalized email or ""
	acmeManagersMux sync.RWMutex
)

func getOrCreateACMEManager(email string) *autocert.Manager {
	e := strings.ToLower(strings.TrimSpace(email))

	acmeManagersMux.RLock()
	if m, ok := acmeManagers[e]; ok {
		acmeManagersMux.RUnlock()
		// Ensure HTTP-01 is enabled for this manager.
		_ = m.HTTPHandler(nil)
		return m
	}
	acmeManagersMux.RUnlock()

	acmeManagersMux.Lock()
	defer acmeManagersMux.Unlock()
	// double-check
	if m, ok := acmeManagers[e]; ok {
		return m
	}
	m := &autocert.Manager{
		Prompt: autocert.AcceptTOS,
		Cache:  dbAutocertCache{Prefix: autocertCachePrefix(e)},
		Email:  e,
		HostPolicy: func(_ context.Context, host string) error {
			h := strings.ToLower(strings.TrimSpace(host))
			s := getSite(h)
			if s == nil {
				return fmt.Errorf("acme not enabled for host")
			}
			if strings.TrimSpace(s.Status) != "active" {
				return fmt.Errorf("site disabled")
			}
			// 允许：站点当前绑定邮箱 == manager 邮箱
			siteEmail := strings.ToLower(strings.TrimSpace(s.ACMEEmail))
			if siteEmail == e {
				return nil
			}
			// 允许：该站点已存在此邮箱的证书记录（支持同域名多证书）
			var cnt int64
			database.DB.Model(&database.SiteCertificate{}).
				Where("site_id = ? AND domain = ? AND type = ? AND acme_email = ? AND status IN ?", s.ID, h, "acme", e, []string{"pending", "running", "success"}).
				Count(&cnt)
			if cnt > 0 {
				return nil
			}
			return fmt.Errorf("acme email mismatch")
		},
	}
	// Enable HTTP-01 challenge support (needed for proactive issuance).
	_ = m.HTTPHandler(nil)
	acmeManagers[e] = m
	return m
}

// acmeHTTPHandler handles ACME HTTP-01 challenges for any registered manager.
// Wraps the base handler and short-circuits known ACME paths if any manager claims it.
func acmeHTTPHandler(base http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
			// 1) Our SAN ACME issuer (x/crypto/acme): token -> keyAuthorization
			token := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
			if token != "" {
				if keyAuth, ok := getHTTP01Token(token); ok {
					w.Header().Set("Content-Type", "text/plain")
					_, _ = w.Write([]byte(keyAuth))
					return
				}
			}

			// Route by Host -> Site -> ACMEEmail, so the correct manager answers.
			host := strings.ToLower(strings.TrimSpace(strings.Split(r.Host, ":")[0]))
			s := getSite(host)
			if s != nil {
				email := strings.ToLower(strings.TrimSpace(s.ACMEEmail))
				if email != "" {
					mgr := getOrCreateACMEManager(email)
					mgr.HTTPHandler(base).ServeHTTP(w, r)
					return
				}
			}
		}
		base.ServeHTTP(w, r)
	})
}

func StartWAFProxy() {
	// 初始化缓存
	refreshSiteCache()
	acmeManagers = make(map[string]*autocert.Manager)

	// 定期刷新站点缓存
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		for range ticker.C {
			refreshSiteCache()
		}
	}()

	// 启动HTTP服务器
	go func() {
		httpServer := &http.Server{
			Addr:         ":80",
			Handler:      acmeHTTPHandler(http.HandlerFunc(handleRequest)),
			ReadTimeout:  30 * time.Second,
			WriteTimeout: 30 * time.Second,
		}
		log.Println("HTTP代理服务器启动在端口 80")
		if err := httpServer.ListenAndServe(); err != nil {
			log.Printf("HTTP服务器错误: %v", err)
		}
	}()

	// 启动HTTPS服务器
	httpsServer := &http.Server{
		Addr:         ":443",
		Handler:      http.HandlerFunc(handleRequest),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		TLSConfig: &tls.Config{
			GetCertificate: getCertificate,
			MinVersion:     tls.VersionTLS12,
		},
	}

	log.Println("HTTPS代理服务器启动在端口 443")
	if err := httpsServer.ListenAndServeTLS("", ""); err != nil {
		log.Printf("HTTPS服务器错误: %v", err)
	}
}

// RefreshSiteCache 供管理端在更新站点配置后立刻生效
func RefreshSiteCache() {
	refreshSiteCache()
}

func refreshSiteCache() {
	var sites []database.Site
	database.DB.Find(&sites)

	siteCacheMux.Lock()
	defer siteCacheMux.Unlock()

	siteCache = make(map[string]*database.Site)
	for i := range sites {
		mainDomain := strings.ToLower(strings.TrimSpace(sites[i].Domain))
		if mainDomain != "" {
			siteCache[mainDomain] = &sites[i]
		}

		// extra_domains: JSON array of additional domains
		if strings.TrimSpace(sites[i].ExtraDomains) != "" {
			var extra []string
			if err := json.Unmarshal([]byte(sites[i].ExtraDomains), &extra); err == nil {
				for _, d := range extra {
					dn := strings.ToLower(strings.TrimSpace(d))
					if dn == "" || dn == mainDomain {
						continue
					}
					siteCache[dn] = &sites[i]
				}
			}
		}
	}
	lastCacheTime = time.Now()
}

func getSite(domain string) *database.Site {
	siteCacheMux.RLock()
	defer siteCacheMux.RUnlock()
	return siteCache[domain]
}

func handleRequest(w http.ResponseWriter, r *http.Request) {
	startTime := time.Now()

	// RayID：仅保留该标识用于追踪（类似 Cloudflare Ray ID）。
	// 通过持久化 Cookie 保持稳定：更换浏览器/无痕会自然变化。
	rayID := getOrCreateRayID(w, r)
	r.Header.Set("X-Ray-ID", rayID)
	w.Header().Set("X-Ray-ID", rayID)
	w.Header().Set("X-WAF-Ray-ID", rayID)

	// 获取站点配置
	host := strings.ToLower(strings.TrimSpace(strings.Split(r.Host, ":")[0]))
	site := getSite(host)

	if site == nil {
		http.Error(w, "Site not found", http.StatusNotFound)
		return
	}
	if strings.TrimSpace(site.Status) != "active" {
		http.Error(w, "Site disabled", http.StatusForbidden)
		return
	}

	wafEnabled := site.ProtectionEnabled

	// 仅在启用 WAF 时做统计/审计，关闭 WAF 时走纯反代
	if wafEnabled && database.RedisClient != nil {
		clientIP := clientIPFromRequest(r)
		country := strings.TrimSpace(waf.GetCountry(clientIP))
		if country != "" && country != "Unknown" {
			country = strings.ToUpper(country)
			now := time.Now()
			dayKey := "waf:stats:requests:day:" + now.Format("2006-01-02")
			minKey := "waf:stats:requests:min:" + now.Format("2006-01-02:15:04")
			secKey := "waf:stats:requests:sec:" + now.Format("2006-01-02:15:04:05")
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			_, _ = database.RedisClient.HIncrBy(ctx, dayKey, country, 1).Result()
			_, _ = database.RedisClient.HIncrBy(ctx, minKey, country, 1).Result()
			_, _ = database.RedisClient.HIncrBy(ctx, secKey, country, 1).Result()
			// day 维度保留更久，支持 7d/30d 统计
			_, _ = database.RedisClient.Expire(ctx, dayKey, 35*24*time.Hour).Result()
			// min 维度只用于短窗口（1m/30m/1h/12h/1d），保留 48 小时
			_, _ = database.RedisClient.Expire(ctx, minKey, 48*time.Hour).Result()
			// sec 维度只用于 1m 的精确统计，保留 2 小时
			_, _ = database.RedisClient.Expire(ctx, secKey, 2*time.Hour).Result()
			cancel()
		}
	}

	// IP限制检查（在WAF检测之前，独立于WAF开关）
	ipResult := waf.CheckIPRestriction(r, site.ID)
	if ipResult.Blocked {
		w.Header().Set("X-WAF-Blocked", "true")
		w.Header().Set("X-WAF-Block-Reason", "ip-restriction")
		writeIPRestrictionBlockedResponse(w, r, ipResult)
		return
	}

	// 获取 ML-WAF 配置（用于 POW 相关设置）
	var mlConfig *database.MLWAFConfig
	var mlCfg database.MLWAFConfig
	if database.DB != nil {
		if err := database.DB.First(&mlCfg).Error; err == nil {
			mlConfig = &mlCfg
		}
	}

	// 处理 POW 验证请求（在WAF检测之前）
	if r.URL.Path == "/__aegis_pow_verify" {
		clientIP := clientIPFromRequest(r)
		handlePOWVerify(w, r, clientIP, rayID, mlConfig, site)
		return
	}

	// 在 WAF 检测之前，先检查是否已通过 POW 验证
	clientIP := clientIPFromRequest(r)
	powAlreadyPassed := isPOWPassed(r, clientIP, rayID, mlConfig)
	if !powAlreadyPassed && database.RedisClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		key := fmt.Sprintf("pow:passed:%s:%s", rayID, clientIP)
		if exists, _ := database.RedisClient.Exists(ctx, key).Result(); exists > 0 {
			powAlreadyPassed = true
		}
		cancel()
	}

	// WAF检测（仅在启用 WAF 时）
	result := waf.CheckResult{Blocked: false, RiskLevel: "low"}
	if wafEnabled {
		result = waf.CheckRequest(r, site)
		log.Printf("[WAF] Site=%s, Path=%s, MLWAFDecision=%s, RiskScore=%.2f, POWPassed=%v", site.Domain, r.URL.Path, result.MLWAFDecision, result.MLWAFRiskScore, powAlreadyPassed)
		
		// 如果用户已通过 POW 验证，将 challenge 决策改为 allow
		if powAlreadyPassed && result.MLWAFDecision == "challenge" {
			result.MLWAFDecision = "allow"
			// 更新已创建的日志记录状态
			go updateMLDetectionLogToPassedByRayID(rayID)
		}
	}

	// ML-WAF 决策为 challenge 时，显示 POW 挑战页面
	if wafEnabled && result.MLWAFDecision == "challenge" {
		log.Printf("[WAF] Triggering POW challenge for %s", r.URL.Path)
		if handlePOWChallenge(w, r, site, rayID, result.MLWAFRiskScore, mlConfig) {
			return // POW 挑战页面已显示，终止请求处理
		}
		// 已通过 POW 验证，继续正常处理
		// 增加正常请求计数（用于人类信任学习）
		go IncrementNormalRequestsByRayID(rayID)
	}

	// 只记录规则命中的攻击请求或有风险的请求（仅在启用 WAF 时）
	// ML相关（ml_*）不进入攻击日志，避免与规则命中混淆
	if wafEnabled && (result.Blocked || result.RiskLevel != "low" || result.AttackType != "") && !strings.HasPrefix(result.AttackType, "ml_") {
		go waf.LogAttack(r, site, result)

		// 如果用户通过了 POW 验证后仍触发攻击检测，降低其信任分数
		if result.Blocked {
			go IncrementAttackAttemptsByRayID(rayID)
		}
	}

	// 阻止请求（注意：ML-WAF 现在不会返回 block，只有规则引擎会拦截）
	if wafEnabled && result.Blocked {
		w.Header().Set("X-WAF-Blocked", "true")
		writeBlockedResponse(w, r, site, result)
		return
	}

	// 反代：启用 WAF 时才做流量审计，否则只做纯反代
	proxyToUpstreamWithAudit(w, r, site, startTime, rayID, wafEnabled)

	log.Printf("%s %s %s - %v", r.Method, r.Host, r.URL.Path, time.Since(startTime))
}

type fingerprintInfo struct {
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

func fingerprintFromRequest(r *http.Request) fingerprintInfo {
	get := func(k string) string { return strings.TrimSpace(r.Header.Get(k)) }
	return fingerprintInfo{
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

func fingerprintCode(fp fingerprintInfo) string {
	// 生成稳定“码子”，不存 JSON
	b, _ := json.Marshal(fp)
	h := sha256.Sum256(b)
	return fmt.Sprintf("%x", h[:])
}

func newRayID() string {
	// 16字节随机 + hex，足够短且可读
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("ray-%d", time.Now().UnixNano())
	}
	return fmt.Sprintf("%x", b)
}

func getOrCreateRayID(w http.ResponseWriter, r *http.Request) string {
	// Cookie 优先：确保同一浏览器长期稳定；无痕/换浏览器会自然变化
	if c, err := r.Cookie("__aegis_rayid"); err == nil {
		v := strings.TrimSpace(c.Value)
		if v != "" {
			if len(v) > 64 {
				v = v[:64]
			}
			return v
		}
	}

	id := newRayID()
	secure := r.TLS != nil
	http.SetCookie(w, &http.Cookie{
		Name:     "__aegis_rayid",
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(365 * 24 * time.Hour),
		MaxAge:   365 * 24 * 3600,
	})
	return id
}

func isMediaContentType(ct string) bool {
	v := strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
	if v == "" {
		return false
	}
	if strings.HasPrefix(v, "image/") || strings.HasPrefix(v, "audio/") || strings.HasPrefix(v, "video/") {
		return true
	}
	if v == "application/octet-stream" || v == "application/pdf" || v == "application/zip" || v == "application/x-gzip" {
		return true
	}
	return false
}

func shouldCaptureRequestBody(r *http.Request) bool {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if strings.HasPrefix(ct, "multipart/") {
		return false
	}
	return true
}

func readBodyUpToAndRestore(r *http.Request, max int64) string {
	if r == nil || r.Body == nil {
		return ""
	}
	// 读取最多 max 字节，避免占用过大
	limited := io.LimitReader(r.Body, max+1)
	data, _ := io.ReadAll(limited)
	// 还原（把已读内容放回去）
	r.Body = io.NopCloser(io.MultiReader(strings.NewReader(string(data)), r.Body))
	if int64(len(data)) > max {
		return string(data[:max]) + "\n...[truncated]"
	}
	return string(data)
}

type captureReadCloser struct {
	rc       io.ReadCloser
	buf      *strings.Builder
	maxBytes int

	captured int
}

func (c *captureReadCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 && c.buf != nil && c.captured < c.maxBytes {
		remain := c.maxBytes - c.captured
		toCopy := n
		if toCopy > remain {
			toCopy = remain
		}
		_, _ = c.buf.Write(p[:toCopy])
		c.captured += toCopy
	}
	return n, err
}

func (c *captureReadCloser) Close() error { return c.rc.Close() }

func proxyToUpstreamWithAudit(w http.ResponseWriter, r *http.Request, site *database.Site, startTime time.Time, rayID string, auditEnabled bool) {
	// 自动补全 upstream URL 协议
	upstreamStr := site.UpstreamURL
	if upstreamStr != "" && !strings.HasPrefix(upstreamStr, "http://") && !strings.HasPrefix(upstreamStr, "https://") {
		upstreamStr = "https://" + upstreamStr
	}
	upstreamURL, err := url.Parse(upstreamStr)
	if err != nil || upstreamURL.Host == "" {
		http.Error(w, "Invalid upstream URL", http.StatusInternalServerError)
		return
	}

	proxy := httputil.NewSingleHostReverseProxy(upstreamURL)

	proxy.Transport = &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   100,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
	}

	originalHost := r.Host
	originalScheme := getScheme(r)

	clientIP := clientIPFromRequest(r)

	// 捕获请求信息（仅在审计开启时）
	// 已改用 RayID 识别访客，关闭指纹码持久化
	requestHeadersJSON := []byte("{}")
	requestBody := ""
	if auditEnabled {
		requestHeadersJSON, _ = json.Marshal(r.Header)
		if shouldCaptureRequestBody(r) {
			requestBody = readBodyUpToAndRestore(r, 64*1024)
		}
	}
	requestPath := r.URL.Path
	requestQuery := r.URL.RawQuery

	// 响应捕获（仅在审计开启时）
	var responseCode int
	var responseHeadersJSON string
	var responseBodyBuilder strings.Builder
	var responseBodyCaptured bool

	proxy.Director = func(req *http.Request) {
		req.URL.Scheme = upstreamURL.Scheme
		req.URL.Host = upstreamURL.Host

		// 关键：某些源站/CDN 要求 Host 头为源站地址，否则返回 403
		// 策略：如果上游是域名（非 IP），使用上游域名作为 Host
		// 如果上游是 IP，保留原始 Host（源站可能依赖 Host 头做虚拟主机路由）
		upstreamHostname := upstreamURL.Hostname()
		if net.ParseIP(upstreamHostname) != nil {
			// 上游是 IP 地址，保留原始请求的 Host
			req.Host = originalHost
		} else {
			// 上游是域名，使用上游域名作为 Host（通过机房/CDN 的 Host 校验）
			req.Host = upstreamURL.Host
		}

		if upstreamURL.Path != "" && upstreamURL.Path != "/" {
			req.URL.Path = singleJoiningSlash(upstreamURL.Path, req.URL.Path)
		}

		// 标准代理头
		if prior := req.Header.Get("X-Forwarded-For"); prior != "" {
			req.Header.Set("X-Forwarded-For", prior+", "+clientIP)
		} else {
			req.Header.Set("X-Forwarded-For", clientIP)
		}
		req.Header.Set("X-Real-IP", clientIP)
		req.Header.Set("X-Forwarded-Proto", originalScheme)
		req.Header.Set("X-Forwarded-Host", originalHost)

		// 增强兼容性：添加 Via 头标识代理（RFC 7230）
		via := "1.1 aegiswaf"
		if priorVia := req.Header.Get("Via"); priorVia != "" {
			via = priorVia + ", " + via
		}
		req.Header.Set("Via", via)

		// 确保有 Accept 头（某些 WAF/CDN 会检查）
		if req.Header.Get("Accept") == "" {
			req.Header.Set("Accept", "*/*")
		}

		// 确保有 Accept-Language 头
		if req.Header.Get("Accept-Language") == "" {
			req.Header.Set("Accept-Language", "en-US,en;q=0.9,zh-CN;q=0.8,zh;q=0.7")
		}

		// 确保有 User-Agent（如果客户端没传，给一个正常的）
		if req.Header.Get("User-Agent") == "" {
			req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; AegisWAF/1.0)")
		}

		// 删除可能导致问题的 hop-by-hop 头
		hopHeaders := []string{
			"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
			"Te", "Trailers", "Transfer-Encoding", "Upgrade",
		}
		for _, h := range hopHeaders {
			req.Header.Del(h)
		}

		// 重新设置 Connection 为 keep-alive（源站友好）
		req.Header.Set("Connection", "keep-alive")
	}

	proxy.ModifyResponse = func(resp *http.Response) error {
		responseCode = resp.StatusCode

		// WebSocket/Upgrade (101) 响应的 Body 不可写，触碰/包裹会导致反代报错。
		// 这类响应不做重写/不捕获响应体，只记录状态码与响应头。
		conn := strings.ToLower(strings.TrimSpace(resp.Header.Get("Connection")))
		upgrade := strings.ToLower(strings.TrimSpace(resp.Header.Get("Upgrade")))
		if resp.StatusCode == http.StatusSwitchingProtocols || strings.Contains(conn, "upgrade") || upgrade != "" {
			if auditEnabled {
				h, _ := json.Marshal(resp.Header)
				responseHeadersJSON = string(h)
				responseBodyCaptured = false
			}
			return nil
		}

		// 重写 Location 头（处理重定向）
		if location := resp.Header.Get("Location"); location != "" {
			newLocation := rewriteURL(location, upstreamURL, originalHost, originalScheme)
			resp.Header.Set("Location", newLocation)
		}
		if contentLocation := resp.Header.Get("Content-Location"); contentLocation != "" {
			newContentLocation := rewriteURL(contentLocation, upstreamURL, originalHost, originalScheme)
			resp.Header.Set("Content-Location", newContentLocation)
		}
		if cookies := resp.Header["Set-Cookie"]; len(cookies) > 0 {
			resp.Header.Del("Set-Cookie")
			for _, cookie := range cookies {
				newCookie := rewriteCookie(cookie, upstreamURL.Host, originalHost)
				resp.Header.Add("Set-Cookie", newCookie)
			}
		}
		if refresh := resp.Header.Get("Refresh"); refresh != "" {
			newRefresh := rewriteRefreshHeader(refresh, upstreamURL, originalHost, originalScheme)
			resp.Header.Set("Refresh", newRefresh)
		}

		if auditEnabled {
			// 响应体：只记录“非媒体/非二进制”且限制大小
			ct := resp.Header.Get("Content-Type")
			if !isMediaContentType(ct) {
				responseBodyCaptured = true
				resp.Body = &captureReadCloser{rc: resp.Body, buf: &responseBodyBuilder, maxBytes: 64 * 1024}
			}
			h, _ := json.Marshal(resp.Header)
			responseHeadersJSON = string(h)
		}
		return nil
	}

	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		log.Printf("代理错误: %v", err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
	}

	proxy.ServeHTTP(w, r)

	if !auditEnabled {
		return
	}

	// 写入审计日志（异步）- 脱敏处理，不记录密码等敏感数据
	go func() {
		dur := time.Since(startTime)
		respBody := ""
		if responseBodyCaptured {
			respBody = responseBodyBuilder.String()
			if len(respBody) >= 64*1024 {
				respBody = respBody + "\n...[truncated]"
			}
		}

		// 敏感数据脱敏处理
		contentType := r.Header.Get("Content-Type")
		sanitizedBody := waf.SanitizeRequestBody(requestBody, contentType)
		sanitizedHeaders := waf.SanitizeRequestHeaders(string(requestHeadersJSON))
		sanitizedQuery := waf.SanitizeQueryString(requestQuery)

		// 提取payload特征签名（用于ML变化检测）
		payloadSignature := waf.ExtractPayloadSignature(r.Method, requestPath, requestQuery, requestBody, contentType)

		logRow := database.TrafficLog{
			CreatedAt:       time.Now(),
			RequestID:       "",
			RayID:           rayID,
			SiteID:          site.ID,
			SiteDomain:      site.Domain,
			SourceIP:        clientIP,
			SourceCountry:   waf.GetCountry(clientIP),
			RequestMethod:   r.Method,
			RequestPath:     requestPath,
			RequestQuery:    sanitizedQuery,   // 脱敏后的查询字符串
			RequestHeaders:  sanitizedHeaders, // 脱敏后的请求头
			RequestBody:     sanitizedBody,    // 脱敏后的请求体
			Fingerprint:     payloadSignature, // payload特征签名
			ResponseCode:    responseCode,
			ResponseHeaders: responseHeadersJSON,
			ResponseBody:    respBody,
			DurationMs:      dur.Milliseconds(),
		}
		_ = database.DB.Create(&logRow).Error

		// ML基线学习：检测payload模式变化，决定是否需要AI审查
		waf.GetMLEngine().LearnFromTrafficLog(&logRow)
	}()
}

func prefersJSON(r *http.Request) bool {
	accept := strings.ToLower(r.Header.Get("Accept"))
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(accept, "application/json") {
		return true
	}
	if strings.Contains(ct, "application/json") {
		return true
	}
	// 兼容：API 路径默认返回 JSON，避免调用方收到 HTML
	if strings.HasPrefix(r.URL.Path, "/api/") {
		return true
	}
	return false
}

func writeBlockedResponse(w http.ResponseWriter, r *http.Request, site *database.Site, result waf.CheckResult) {
	rayID := strings.TrimSpace(r.Header.Get("X-Ray-ID"))
	clientIP := clientIPFromRequest(r)
	w.Header().Set("X-Ray-ID", rayID)
	w.Header().Set("X-WAF-Ray-ID", rayID)
	w.Header().Set("X-WAF-Client-IP", clientIP)

	status := http.StatusForbidden
	if prefersJSON(r) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":     "request_blocked",
			"message":   "Request blocked by WAF",
			"ray_id":    rayID,
			"client_ip": clientIP,
			"detail": map[string]any{
				"site":         site.Domain,
				"path":         r.URL.Path,
				"method":       r.Method,
				"attack_type":  result.AttackType,
				"risk_level":   result.RiskLevel,
				"blocked":      true,
				"blocked_time": time.Now().Format(time.RFC3339),
			},
		})
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)

	escReqID := html.EscapeString(rayID)
	escClientIP := html.EscapeString(clientIP)

	page := `<!DOCTYPE html>
<html lang="zh-CN">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>访问受限 | 403 Forbidden</title>
	<style>
		:root {
			--primary-color: #d93025; /* Google 风格的警告红 */
			--text-main: #202124;
			--text-sub: #5f6368;
			--bg-color: #ffffff;
			--font-mono: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace;
		}

		@media (prefers-color-scheme: dark) {
			:root {
				--primary-color: #e8eaed;
				--text-main: #e8eaed;
				--text-sub: #9aa0a6;
				--bg-color: #202124;
			}
		}

		* {
			margin: 0;
			padding: 0;
			box-sizing: border-box;
		}

		body {
			font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
			background-color: var(--bg-color);
			color: var(--text-main);
			height: 100vh;
			position: relative;
			overflow: hidden;
			display: flex;
			flex-direction: column;
			justify-content: center;
			align-items: center;
			text-align: center;
			padding: 20px;
		}

		.bg-logo {
			position: fixed;
			inset: 0;
			display: flex;
			align-items: center;
			justify-content: center;
			pointer-events: none;
			z-index: 0;
		}

		.bg-logo svg {
			width: min(760px, 92vw);
			height: auto;
			opacity: 0.06;
			color: var(--text-main);
		}

		/* 限制内容最大宽度，防止在大屏上文字拉得太长 */
		.content-wrapper {
			max-width: 500px;
			width: 100%;
			position: relative;
			z-index: 1;
		}

		/* 警告图标 */
		.icon {
			width: 64px;
			height: 64px;
			margin-bottom: 24px;
			fill: var(--primary-color);
		}

		h1 {
			font-size: 28px;
			font-weight: 500;
			margin-bottom: 16px;
			letter-spacing: -0.5px;
		}

		p {
			color: var(--text-sub);
			font-size: 16px;
			line-height: 1.6;
			margin-bottom: 40px;
		}

		/* 数据展示区域 - 无边框列表 */
		.meta-info {
			display: flex;
			flex-direction: column;
			gap: 12px;
			margin-bottom: 40px;
			font-size: 14px;
			color: var(--text-sub);
		}

		.meta-row {
			display: flex;
			justify-content: space-between;
			align-items: center;
			border-bottom: 1px solid rgba(0,0,0,0.1); /* 极淡的分隔线 */
			padding-bottom: 8px;
		}

		/* 暗黑模式下的分割线适配 */
		@media (prefers-color-scheme: dark) {
			.meta-row {
				border-bottom: 1px solid rgba(255,255,255,0.1);
			}
		}

		.meta-val {
			font-family: var(--font-mono);
			font-weight: 500;
			color: var(--text-main);
			position: relative;
			display: inline-block;
		}

		/* 模糊覆盖层：不替换原文，像刮刮乐一样盖一层 */
		.mask-layer {
			position: absolute;
			inset: -3px -6px;
			border-radius: 6px;
			cursor: pointer;
			/* 轻微纹理 + 半透明遮罩 */
			background:
				repeating-linear-gradient(135deg, rgba(0,0,0,0.06), rgba(0,0,0,0.06) 6px, rgba(0,0,0,0.03) 6px, rgba(0,0,0,0.03) 12px),
				rgba(255,255,255,0.55);
			backdrop-filter: blur(8px);
			-webkit-backdrop-filter: blur(8px);
		}

		@media (prefers-color-scheme: dark) {
			.mask-layer {
				background:
					repeating-linear-gradient(135deg, rgba(255,255,255,0.08), rgba(255,255,255,0.08) 6px, rgba(255,255,255,0.04) 6px, rgba(255,255,255,0.04) 12px),
					rgba(0,0,0,0.35);
			}
		}

		/* 按钮样式 */
		.btn {
			background-color: transparent;
			color: var(--primary-color);
			border: 1px solid var(--primary-color);
			padding: 10px 24px;
			border-radius: 99px; /* 胶囊形状 */
			font-size: 14px;
			font-weight: 600;
			cursor: pointer;
			transition: all 0.2s ease;
		}

		.btn:hover {
			background-color: var(--primary-color);
			color: var(--bg-color);
		}

		.footer {
			margin-top: 40px;
			font-size: 12px;
			color: var(--text-sub);
			opacity: 0.6;
		}

		/* 复制提示 */
		#toast {
			visibility: hidden;
			min-width: 200px;
			background-color: #333;
			color: #fff;
			text-align: center;
			border-radius: 4px;
			padding: 10px;
			position: fixed;
			z-index: 1;
			bottom: 30px;
			font-size: 13px;
			opacity: 0;
			transition: opacity 0.3s;
		}
        
		#toast.show {
			visibility: visible;
			opacity: 1;
		}
	</style>
</head>
<body>
	<div class="bg-logo" aria-hidden="true">
		<svg viewBox="0 0 1024 1024" version="1.1" xmlns="http://www.w3.org/2000/svg">
			<path d="M512 0l438.857143 256v512L512 1024l-438.857143-256v-512L512 0z m0 89.526857L146.285714 302.884571v418.157715l365.714286 213.284571 365.714286-213.357714V302.957714L512 89.526857z m237.860571 244.443429l36.278858 63.488L548.571429 533.211429V804.571429h-73.142858V533.138286L237.860571 397.458286l36.278858-63.488L512 469.796571l237.860571-135.826285z" fill="currentColor"/>
		</svg>
	</div>

	<div class="content-wrapper">
		<svg class="icon" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
			<path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z"/>
		</svg>

		<h1>访问受限 (Access Denied)</h1>
        
		<p>
			您的请求触发了防火墙安全策略（WAF）。<br>
			为了保护服务器安全，该连接已被终止。
		</p>

		<div class="meta-info">
			<div class="meta-row">
				<span>Ray ID</span>
				<span class="meta-val" id="req-id" title="点击显示完整 Ray ID">{{REQ_ID}}<span class="mask-layer" data-mask-for="req-id" aria-hidden="true" title="点击显示完整 Ray ID"></span></span>
			</div>
			<div class="meta-row">
				<span>Client IP</span>
				<span class="meta-val" id="client-ip" title="点击显示完整 IP">{{CLIENT_IP}}<span class="mask-layer" data-mask-for="client-ip" aria-hidden="true" title="点击显示完整 IP"></span></span>
			</div>
			<div class="meta-row">
				<span>Date</span>
				<span class="meta-val" id="time-val">--</span>
			</div>
		</div>

		<button class="btn" onclick="copyId()">复制 RayID</button>

		<div class="footer">
			Secured by AegisWAF
		</div>
	</div>

	<div id="toast">Ray ID 已复制</div>

	<script>
		// 设置当前时间（精确到秒）
		const now = new Date();
		const yyyy = now.getFullYear();
		const mm = String(now.getMonth() + 1).padStart(2, '0');
		const dd = String(now.getDate()).padStart(2, '0');
		const hh = String(now.getHours()).padStart(2, '0');
		const min = String(now.getMinutes()).padStart(2, '0');
		const ss = String(now.getSeconds()).padStart(2, '0');
		document.getElementById('time-val').innerText = yyyy + '-' + mm + '-' + dd + ' ' + hh + ':' + min + ':' + ss;

		function setupMaskClick(maskEl) {
			if (!maskEl) return;
			maskEl.addEventListener('click', function (e) {
				e.preventDefault();
				e.stopPropagation();
				maskEl.remove();
			});
		}

		document.querySelectorAll('.mask-layer').forEach(function (el) {
			setupMaskClick(el);
		});

		function copyId() {
			const el = document.getElementById('req-id');
			const idText = el ? el.childNodes[0].nodeValue : '';
			navigator.clipboard.writeText(idText).then(() => {
				const toast = document.getElementById("toast");
				toast.className = "show";
				setTimeout(function(){ toast.className = toast.className.replace("show", ""); }, 3000);
			});
		}
	</script>
</body>
</html>
`
	page = strings.ReplaceAll(page, "{{REQ_ID}}", escReqID)
	page = strings.ReplaceAll(page, "{{CLIENT_IP}}", escClientIP)
	_, _ = w.Write([]byte(page))
}

func writeIPRestrictionBlockedResponse(w http.ResponseWriter, r *http.Request, result waf.IPRestrictionResult) {
	rayID := strings.TrimSpace(r.Header.Get("X-Ray-ID"))
	clientIP := clientIPFromRequest(r)
	w.Header().Set("X-Ray-ID", rayID)
	w.Header().Set("X-WAF-Ray-ID", rayID)
	w.Header().Set("X-WAF-Client-IP", clientIP)

	status := http.StatusForbidden
	if prefersJSON(r) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":     "ip_restricted",
			"message":   "Request blocked by IP restriction",
			"ray_id":    rayID,
			"client_ip": clientIP,
			"detail": map[string]any{
				"rule_name":    result.RuleName,
				"reason":       result.Reason,
				"blocked":      true,
				"blocked_time": time.Now().Format(time.RFC3339),
			},
		})
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)

	escReqID := html.EscapeString(rayID)
	escClientIP := html.EscapeString(clientIP)
	escReason := html.EscapeString(result.Reason)

	page := `<!DOCTYPE html>
<html lang="zh-CN">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>IP限制 | 403 Forbidden</title>
	<style>
		:root {
			--primary-color: #d93025;
			--text-main: #202124;
			--text-sub: #5f6368;
			--bg-color: #ffffff;
		}
		@media (prefers-color-scheme: dark) {
			:root {
				--primary-color: #e8eaed;
				--text-main: #e8eaed;
				--text-sub: #9aa0a6;
				--bg-color: #202124;
			}
		}
		* { margin: 0; padding: 0; box-sizing: border-box; }
		body {
			font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
			background-color: var(--bg-color);
			color: var(--text-main);
			height: 100vh;
			display: flex;
			align-items: center;
			justify-content: center;
		}
		.content {
			text-align: center;
			max-width: 500px;
			padding: 40px;
		}
		.icon {
			width: 80px;
			height: 80px;
			margin-bottom: 24px;
			fill: var(--primary-color);
		}
		h1 {
			font-size: 28px;
			margin-bottom: 16px;
		}
		p {
			font-size: 16px;
			color: var(--text-sub);
			margin-bottom: 24px;
			line-height: 1.6;
		}
		.reason {
			background: rgba(217, 48, 37, 0.1);
			border: 1px solid rgba(217, 48, 37, 0.3);
			border-radius: 8px;
			padding: 16px;
			margin-bottom: 24px;
			font-size: 14px;
			color: var(--primary-color);
		}
		.meta {
			font-size: 12px;
			color: var(--text-sub);
			margin-top: 24px;
		}
		.footer {
			margin-top: 40px;
			font-size: 12px;
			color: var(--text-sub);
			opacity: 0.6;
		}
	</style>
</head>
<body>
	<div class="content">
		<svg class="icon" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">
			<path d="M333.811373 255.772512h60.534862V625.187784h-60.534862V255.772512z m132.896915 0h153.117593c89.021857 0 134.041482 37.770702 134.041482 113.286672 0 76.050101-45.019625 114.354934-135.058874 114.354934h-91.565339v141.773666h-60.534862V255.772512z m60.534862 51.734417v124.172773h87.953595c26.910036 0 46.545714-5.188703 58.983339-14.497846 12.41219-9.817839 18.618285-25.867208 18.618285-48.122672 0-22.230029-6.714791-37.745267-19.152416-47.05441-12.41219-9.843274-32.047868-14.497845-58.449208-14.497845h-87.953595z" fill="currentColor"/>
			<path d="M506.233992 0c222.630947 0 415.350549 183.232416 426.134912 396.65596-9.283708 174.737188-44.002232 212.940282-103.596007 303.971489l-13.683931 14.243497-13.709366 14.243497-7.935663 8.24088-15.84589 16.405457a26083.963637 26083.963637 0 0 1-249.057721 253.635987l-4.578267 4.578267-1.017393 1.042828-7.274357 7.325227-1.119132 1.093697-2.136525 2.136525-0.406957 0.432391-0.890218-0.890218-3.891527-3.916962-0.712175-0.68674-4.12044-4.17131A16047.410577 16047.410577 0 0 1 221.058832 723.645957l-14.421541-15.311759-7.223487-7.706749C137.836113 607.586891 91.621052 549.722684 91.621052 396.681394 91.621052 204.775706 283.603045 0 506.233992 0zM167.086152 420.386643c0 190.506774 154.414769 344.896108 344.896108 344.896109 97.160998 0 184.911114-40.13614 247.607937-104.740574L221.796442 233.873135a343.31915 343.31915 0 0 0-54.71029 186.513508z m344.896108-344.921543c-106.266662 0-201.342005 48.071803-264.623828 123.664076l540.286367 428.627524a343.395454 343.395454 0 0 0 69.28444-207.370057c0-190.506774-154.440204-344.921543-344.921544-344.921543z" fill="currentColor"/>
		</svg>
		<h1>IP 访问限制</h1>
		<p>您的请求触发了IP访问限制策略，访问已被阻止。</p>
		<div class="reason">{{REASON}}</div>
		<div class="meta">
			Ray ID: {{REQ_ID}}<br>
			Client IP: {{CLIENT_IP}}
		</div>
		<div class="footer">Secured by AegisWAF</div>
	</div>
</body>
</html>`
	page = strings.ReplaceAll(page, "{{REQ_ID}}", escReqID)
	page = strings.ReplaceAll(page, "{{CLIENT_IP}}", escClientIP)
	page = strings.ReplaceAll(page, "{{REASON}}", escReason)
	_, _ = w.Write([]byte(page))
}

func newRequestID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// 极端情况下兜底，不影响功能
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	// UUID v4
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// rewriteURL 将上游URL重写为代理URL
func rewriteURL(rawURL string, upstream *url.URL, proxyHost, proxyScheme string) string {
	// 处理相对路径
	if strings.HasPrefix(rawURL, "/") {
		return rawURL
	}

	// 处理协议相对URL
	if strings.HasPrefix(rawURL, "//") {
		parsed, err := url.Parse("https:" + rawURL)
		if err != nil {
			return rawURL
		}
		if parsed.Host == upstream.Host {
			result := proxyScheme + "://" + proxyHost + parsed.Path
			if parsed.RawQuery != "" {
				result += "?" + parsed.RawQuery
			}
			return result
		}
		return rawURL
	}

	// 处理绝对URL
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}

	// 只重写指向上游服务器的URL
	if parsed.Host == upstream.Host {
		parsed.Scheme = proxyScheme
		parsed.Host = proxyHost
		return parsed.String()
	}

	return rawURL
}

// rewriteCookie 重写Cookie的域名
func rewriteCookie(cookie string, _, _ string) string {
	// 移除或替换 Domain 属性
	domainRegex := regexp.MustCompile(`(?i)(;\s*domain=)[^;]+`)
	cookie = domainRegex.ReplaceAllString(cookie, "")

	// 移除 Secure 标记（如果代理使用HTTP）
	// cookie = regexp.MustCompile(`(?i);\s*secure`).ReplaceAllString(cookie, "")

	// 处理 Path
	// 通常不需要修改 path

	return cookie
}

// rewriteRefreshHeader 重写 Refresh 头
func rewriteRefreshHeader(refresh string, upstream *url.URL, proxyHost, proxyScheme string) string {
	// Refresh: 0; url=http://example.com/page
	parts := strings.SplitN(refresh, ";", 2)
	if len(parts) < 2 {
		return refresh
	}

	urlPart := strings.TrimSpace(parts[1])
	if strings.HasPrefix(strings.ToLower(urlPart), "url=") {
		rawURL := strings.TrimPrefix(urlPart, "url=")
		rawURL = strings.TrimPrefix(rawURL, "URL=")
		newURL := rewriteURL(rawURL, upstream, proxyHost, proxyScheme)
		return parts[0] + "; url=" + newURL
	}

	return refresh
}

// singleJoiningSlash 正确连接路径
func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}

func getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	sni := strings.ToLower(strings.TrimSpace(hello.ServerName))
	site := getSite(sni)
	if site == nil {
		return nil, io.EOF
	}

	// 优先使用证书库中“已启用”的证书（Site.SSLCertID 指向 SiteCertificate）
	if site.SSLCertID != 0 {
		var row database.SiteCertificate
		if err := database.DB.First(&row, site.SSLCertID).Error; err == nil {
			if row.SiteID == site.ID {
				certPEM := strings.TrimSpace(row.CertPEM)
				keyPEM := strings.TrimSpace(row.KeyPEM)
				if certPEM != "" && keyPEM != "" {
					cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
					if err != nil {
						return nil, err
					}
					return &cert, nil
				}
			}
		}
	}

	// 优先使用手工配置证书
	if site.SSLCert != "" && site.SSLKey != "" {
		cert, err := tls.X509KeyPair([]byte(site.SSLCert), []byte(site.SSLKey))
		if err != nil {
			return nil, err
		}
		return &cert, nil
	}

	// 兜底：尝试找到该站点该域名最近一次成功的证书（避免 SSLCertID 为空导致 HTTPS 直接不可用）
	{
		var row database.SiteCertificate
		err := database.DB.
			Where("site_id = ? AND domain = ? AND status = ?", site.ID, sni, "success").
			Order("updated_at DESC").
			First(&row).Error
		if err == nil {
			certPEM := strings.TrimSpace(row.CertPEM)
			keyPEM := strings.TrimSpace(row.KeyPEM)
			if certPEM != "" && keyPEM != "" {
				cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
				if err != nil {
					return nil, err
				}
				return &cert, nil
			}
		}
	}

	// 否则使用ACME自动签发：取站点配置的邮箱对应的 manager
	// 注意：仅在站点开启 SSL 时允许自动签发，避免“仅访问 HTTPS 就触发签发”。
	if !site.SSLEnabled {
		return nil, io.EOF
	}
	acmeEmail := strings.ToLower(strings.TrimSpace(site.ACMEEmail))
	if acmeEmail == "" {
		return nil, io.EOF // 未配置 ACME 账号则不签发
	}
	mgr := getOrCreateACMEManager(acmeEmail)
	return mgr.GetCertificate(hello)
}

func clientIPFromRequest(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[0])
	}
	if xrip := r.Header.Get("X-Real-IP"); xrip != "" {
		return strings.TrimSpace(xrip)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func getScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	return "http"
}
