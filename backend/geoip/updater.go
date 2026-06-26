package geoip

import (
	"aegiswaf/database"
	"aegiswaf/waf"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/oschwald/geoip2-golang"
)

const (
	settingEnabled      = "geoip_auto_update_enabled"
	settingIntervalHour = "geoip_update_interval_hours"
	settingURL          = "geoip_update_url"
	settingLastUpdate   = "geoip_last_update_unix"
	settingLastError    = "geoip_last_error"
	settingETag         = "geoip_update_etag"
	settingLastModified = "geoip_update_last_modified"
)

var updating int32

func managedGeoIPDBPath() string {
	// 固定落点：优先当前工作目录 ./data/GeoLite2-Country.mmdb。
	// 说明：如果用 `go run` 启动，os.Executable() 的路径会落在 /tmp/go-build...，不适合作为持久化目录。
	if cwd, err := os.Getwd(); err == nil && strings.TrimSpace(cwd) != "" {
		return filepath.Join(cwd, "data", "GeoLite2-Country.mmdb")
	}
	// 兜底：可执行文件同目录
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		return filepath.Join(exeDir, "data", "GeoLite2-Country.mmdb")
	}
	return filepath.Join(".", "data", "GeoLite2-Country.mmdb")
}

// StartAutoUpdater 启动 GeoIP 数据库自动更新（根据系统设置）。
// 说明：由于 GeoLite2 下载通常需要授权/内部镜像，这里通过 geoip_update_url 由用户提供下载源。
func StartAutoUpdater() {
	go func() {
		// 定期检查（设置可能在后台被修改），真正的更新间隔由 settingIntervalHour 控制。
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()

		// 启动后先跑一轮（如果到期/首次启用会立即下载）。
		runOnce(false)
		for range ticker.C {
			runOnce(false)
		}
	}()
}

func runOnce(force bool) {
	if !atomic.CompareAndSwapInt32(&updating, 0, 1) {
		return
	}
	defer atomic.StoreInt32(&updating, 0)

	enabled := false
	if v, ok := database.GetSetting(settingEnabled); ok {
		enabled = strings.EqualFold(strings.TrimSpace(v), "true")
	}
	if !enabled && !force {
		return
	}

	urlStr := ""
	if v, ok := database.GetSetting(settingURL); ok {
		urlStr = strings.TrimSpace(v)
	}
	if urlStr == "" {
		return
	}
	if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
		_ = database.SetSetting(settingLastError, "geoip_update_url 仅支持 http/https")
		return
	}

	intervalHours := int64(24)
	if v, ok := database.GetSetting(settingIntervalHour); ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n > 0 {
			intervalHours = n
		}
	}
	if intervalHours <= 0 {
		intervalHours = 24
	}

	lastUpdateUnix := int64(0)
	if v, ok := database.GetSetting(settingLastUpdate); ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			lastUpdateUnix = n
		}
	}

	now := time.Now().Unix()
	if !force && lastUpdateUnix > 0 {
		if now-lastUpdateUnix < intervalHours*3600 {
			return
		}
	}

	if err := downloadAndSwap(urlStr); err != nil {
		_ = database.SetSetting(settingLastError, err.Error())
		return
	}

	_ = database.SetSetting(settingLastUpdate, strconv.FormatInt(now, 10))
	_ = database.SetSetting(settingLastError, "")
	// 热重载，让后续请求使用新 mmdb
	waf.ReloadGeoIP()
}

func downloadAndSwap(urlStr string) error {
	client := &http.Client{Timeout: 60 * time.Second}
	req, err := http.NewRequest(http.MethodGet, urlStr, nil)
	if err != nil {
		return err
	}

	if etag, ok := database.GetSetting(settingETag); ok {
		etag = strings.TrimSpace(etag)
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
	}
	if lm, ok := database.GetSetting(settingLastModified); ok {
		lm = strings.TrimSpace(lm)
		if lm != "" {
			req.Header.Set("If-Modified-Since", lm)
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GeoIP 下载失败：HTTP %d", resp.StatusCode)
	}

	targetPath := managedGeoIPDBPath()
	if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
		return err
	}

	tmpPath := targetPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}

	var bodyReader io.Reader = resp.Body
	// 支持下载 .mmdb.gz（例如 jsDelivr 上的 geolite2-city/dbip-city-lite）。
	// 注意：这里解压的是“文件本身为 gzip”的情况，不是 HTTP 传输的 Content-Encoding。
	if strings.HasSuffix(strings.ToLower(urlStr), ".gz") {
		gz, gzErr := gzip.NewReader(resp.Body)
		if gzErr != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return fmt.Errorf("GeoIP gzip 解压初始化失败：%v", gzErr)
		}
		defer gz.Close()
		bodyReader = gz
	}

	// 限制解压后的 mmdb 大小，避免异常下载占满磁盘。
	// GeoLite2-City 解压后体积会明显大于压缩包，给到更宽松上限。
	_, copyErr := io.Copy(f, io.LimitReader(bodyReader, 300*1024*1024))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}

	// 校验 mmdb 文件可被打开
	reader, err := geoip2.Open(tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("GeoIP 数据库校验失败：%v", err)
	}
	_ = reader.Close()

	// 原子替换
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	if etag := strings.TrimSpace(resp.Header.Get("ETag")); etag != "" {
		_ = database.SetSetting(settingETag, etag)
	}
	if lm := strings.TrimSpace(resp.Header.Get("Last-Modified")); lm != "" {
		_ = database.SetSetting(settingLastModified, lm)
	}

	return nil
}
