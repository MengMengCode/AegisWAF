package handlers

import (
	"aegiswaf/database"
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
)

// ==================== 仪表盘统计 ====================

const cst8OffsetSeconds = 8 * 3600

func cst8Location() *time.Location {
	return time.FixedZone("UTC+8", 8*3600)
}

func startOfLocalDay(t time.Time) time.Time {
	y, m, d := t.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, t.Location())
}

type rangeSpec struct {
	Window      time.Duration
	Bucket      time.Duration
	LabelLayout string
	AlignToDay  bool
}

func parseRangeSpec(rangeRaw string, daysFallback int) rangeSpec {
	r := strings.TrimSpace(strings.ToLower(rangeRaw))
	switch r {
	case "1m", "1min", "1minute":
		return rangeSpec{Window: time.Minute, Bucket: time.Second, LabelLayout: "15:04:05"}
	case "10m", "10min", "10minute":
		return rangeSpec{Window: 10 * time.Minute, Bucket: 10 * time.Second, LabelLayout: "15:04:05"}
	case "30m", "30min", "30minute":
		return rangeSpec{Window: 30 * time.Minute, Bucket: time.Minute, LabelLayout: "15:04"}
	case "1h", "1hour":
		return rangeSpec{Window: time.Hour, Bucket: time.Minute, LabelLayout: "15:04"}
	case "12h", "12hour":
		return rangeSpec{Window: 12 * time.Hour, Bucket: 10 * time.Minute, LabelLayout: "01-02 15:04"}
	case "1d", "1day":
		return rangeSpec{Window: 24 * time.Hour, Bucket: time.Hour, LabelLayout: "01-02 15:00"}
	case "7d", "7day":
		return rangeSpec{Window: 7 * 24 * time.Hour, Bucket: 24 * time.Hour, LabelLayout: "2006-01-02", AlignToDay: true}
	case "30d", "30day":
		return rangeSpec{Window: 30 * 24 * time.Hour, Bucket: 24 * time.Hour, LabelLayout: "2006-01-02", AlignToDay: true}
	}
	if daysFallback <= 0 {
		daysFallback = 7
	}
	if daysFallback == 1 {
		return rangeSpec{Window: 24 * time.Hour, Bucket: time.Hour, LabelLayout: "01-02 15:00"}
	}
	return rangeSpec{Window: time.Duration(daysFallback) * 24 * time.Hour, Bucket: 24 * time.Hour, LabelLayout: "2006-01-02", AlignToDay: true}
}

func calcWindow(now time.Time, spec rangeSpec) (start time.Time, end time.Time, startBucket time.Time, endBucket time.Time) {
	if spec.AlignToDay {
		end = startOfLocalDay(now).AddDate(0, 0, 1)
		start = end.Add(-spec.Window)
		startBucket = start
		endBucket = end.Add(-spec.Bucket)
		return
	}
	end = now
	start = end.Add(-spec.Window)
	startBucket = start.Truncate(spec.Bucket)
	endBucket = end.Truncate(spec.Bucket)
	return
}

// GetDashboardStats 获取仪表盘统计
func GetDashboardStats(c *gin.Context) {
	var stats struct {
		TotalSites    int64 `json:"total_sites"`
		ActiveSites   int64 `json:"active_sites"`
		TotalAttacks  int64 `json:"total_attacks"`
		BlockedToday  int64 `json:"blocked_today"`
		HighRiskToday int64 `json:"high_risk_today"`
	}

	now := time.Now().In(cst8Location())
	dayStart := startOfLocalDay(now)
	dayEnd := dayStart.AddDate(0, 0, 1)

	database.DB.Model(&database.Site{}).Count(&stats.TotalSites)
	database.DB.Model(&database.Site{}).Where("status = ?", "active").Count(&stats.ActiveSites)
	database.DB.Model(&database.AttackLog{}).Count(&stats.TotalAttacks)
	database.DB.Model(&database.AttackLog{}).
		Where("blocked = ? AND created_at >= ? AND created_at < ?", true, dayStart, dayEnd).
		Count(&stats.BlockedToday)
	database.DB.Model(&database.AttackLog{}).
		Where("risk_level IN (?, ?) AND created_at >= ? AND created_at < ?", "high", "critical", dayStart, dayEnd).
		Count(&stats.HighRiskToday)

	c.JSON(http.StatusOK, gin.H{"data": stats})
}

// GetTrends 获取趋势数据
func GetTrends(c *gin.Context) {
	rangeRaw := c.Query("range")
	daysRaw := c.DefaultQuery("days", "7")
	days, err := strconv.Atoi(daysRaw)
	if err != nil || days <= 0 || days > 365 {
		days = 7
	}

	spec := parseRangeSpec(rangeRaw, days)
	now := time.Now()
	start, end, startBucket, endBucket := calcWindow(now, spec)

	type DayStats struct {
		Date    string `json:"date"`
		Total   int    `json:"total"`
		Blocked int    `json:"blocked"`
	}

	type bucketRow struct {
		Bucket  time.Time `gorm:"column:bucket"`
		Total   int       `gorm:"column:total"`
		Blocked int       `gorm:"column:blocked"`
	}

	bucketSeconds := int(spec.Bucket / time.Second)
	if bucketSeconds <= 0 {
		bucketSeconds = 60
	}

	var rows []bucketRow
	database.DB.Raw(`
		SELECT 
			FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP(created_at) / ?) * ?) as bucket,
			COUNT(*) as total,
			SUM(CASE WHEN blocked = 1 THEN 1 ELSE 0 END) as blocked
		FROM attack_logs
		WHERE created_at >= ? AND created_at < ?
		GROUP BY bucket
		ORDER BY bucket
	`, bucketSeconds, bucketSeconds, start, end).Scan(&rows)

	byBucket := map[int64]bucketRow{}
	for _, r := range rows {
		byBucket[r.Bucket.Unix()] = r
	}

	maxPoints := 500
	count := 0
	var trends []DayStats
	for t := startBucket; !t.After(endBucket) && count < maxPoints; t = t.Add(spec.Bucket) {
		count++
		key := t.Unix()
		if v, ok := byBucket[key]; ok {
			trends = append(trends, DayStats{Date: t.Format(spec.LabelLayout), Total: v.Total, Blocked: v.Blocked})
			continue
		}
		trends = append(trends, DayStats{Date: t.Format(spec.LabelLayout), Total: 0, Blocked: 0})
	}

	c.JSON(http.StatusOK, gin.H{"data": trends})
}

// GetTrafficTrends 获取流量统计趋势
func GetTrafficTrends(c *gin.Context) {
	rangeRaw := c.Query("range")
	daysRaw := c.DefaultQuery("days", "7")
	days, err := strconv.Atoi(daysRaw)
	if err != nil || days <= 0 || days > 365 {
		days = 7
	}

	spec := parseRangeSpec(rangeRaw, days)
	now := time.Now().In(cst8Location())
	start, end, startBucket, endBucket := calcWindow(now, spec)
	startUTC := start.UTC()
	endUTC := end.UTC()

	type Point struct {
		Date     string `json:"date"`
		Bytes    int64  `json:"bytes"`
		BytesIn  int64  `json:"bytes_in"`
		BytesOut int64  `json:"bytes_out"`
	}

	type bucketRow struct {
		Bucket   time.Time `gorm:"column:bucket"`
		BytesIn  int64     `gorm:"column:bytes_in"`
		BytesOut int64     `gorm:"column:bytes_out"`
	}

	bucketSeconds := int(spec.Bucket / time.Second)
	if bucketSeconds <= 0 {
		bucketSeconds = 60
	}

	var rows []bucketRow
	database.DB.Raw(`
		SELECT 
			FROM_UNIXTIME(FLOOR((UNIX_TIMESTAMP(created_at) + ?) / ?) * ? - ?) as bucket,
			SUM(IFNULL(OCTET_LENGTH(request_headers), 0) + IFNULL(OCTET_LENGTH(request_body), 0)) as bytes_in,
			SUM(IFNULL(OCTET_LENGTH(response_headers), 0) + IFNULL(OCTET_LENGTH(response_body), 0)) as bytes_out
		FROM traffic_logs
		WHERE created_at >= ? AND created_at < ?
		GROUP BY bucket
		ORDER BY bucket
	`, cst8OffsetSeconds, bucketSeconds, bucketSeconds, cst8OffsetSeconds, startUTC, endUTC).Scan(&rows)

	byBucket := map[int64]bucketRow{}
	for _, r := range rows {
		byBucket[r.Bucket.UTC().Unix()] = r
	}

	maxPoints := 800
	count := 0
	points := make([]Point, 0, 256)
	for t := startBucket; !t.After(endBucket) && count < maxPoints; t = t.Add(spec.Bucket) {
		count++
		key := t.UTC().Unix()
		if v, ok := byBucket[key]; ok {
			points = append(points, Point{
				Date: t.In(cst8Location()).Format(spec.LabelLayout),
				Bytes: v.BytesIn + v.BytesOut, BytesIn: v.BytesIn, BytesOut: v.BytesOut,
			})
			continue
		}
		points = append(points, Point{Date: t.In(cst8Location()).Format(spec.LabelLayout), Bytes: 0, BytesIn: 0, BytesOut: 0})
	}

	c.JSON(http.StatusOK, gin.H{"data": points})
}

// GetAttackTypeDistribution 获取攻击类型分布
func GetAttackTypeDistribution(c *gin.Context) {
	type TypeCount struct {
		AttackType string `json:"attack_type"`
		Count      int    `json:"count"`
	}

	rangeRaw := c.Query("range")
	daysRaw := c.DefaultQuery("days", "7")
	days, err := strconv.Atoi(daysRaw)
	if err != nil || days <= 0 || days > 365 {
		days = 7
	}

	spec := parseRangeSpec(rangeRaw, days)
	now := time.Now()
	start, end, _, _ := calcWindow(now, spec)

	var distribution []TypeCount
	database.DB.Raw(`
		SELECT 
			COALESCE(NULLIF(attack_type, ''), '未知') as attack_type,
			COUNT(*) as count
		FROM attack_logs
		WHERE created_at >= ? AND created_at < ?
		GROUP BY attack_type
		ORDER BY count DESC
		LIMIT 10
	`, start, end).Scan(&distribution)

	c.JSON(http.StatusOK, gin.H{"data": distribution})
}

// GetTodayCountryStats 获取按国家的请求/攻击统计
func GetTodayCountryStats(c *gin.Context) {
	type CountryRow struct {
		Country  string `json:"country"`
		Requests int    `json:"requests"`
		Attacks  int    `json:"attacks"`
	}

	rangeRaw := c.Query("range")
	spec := parseRangeSpec(rangeRaw, 7)
	now := time.Now()
	start, end, _, _ := calcWindow(now, spec)

	requestsByCountry := map[string]int{}
	if database.RedisClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		mergeMap := func(m map[string]string) {
			for k, v := range m {
				country := strings.TrimSpace(strings.ToUpper(k))
				if country == "" || country == "UNKNOWN" {
					continue
				}
				n, err := strconv.Atoi(strings.TrimSpace(v))
				if err != nil || n <= 0 {
					continue
				}
				requestsByCountry[country] += n
			}
		}

		if end.Sub(start) <= time.Hour {
			pipe := database.RedisClient.Pipeline()
			tasks := make([]*redis.StringStringMapCmd, 0, 3700)
			for t := start.Truncate(time.Second); t.Before(end); t = t.Add(time.Second) {
				key := "waf:stats:requests:sec:" + t.Format("2006-01-02:15:04:05")
				tasks = append(tasks, pipe.HGetAll(ctx, key))
			}
			_, _ = pipe.Exec(ctx)
			for _, cmd := range tasks {
				if m, err := cmd.Result(); err == nil {
					mergeMap(m)
				}
			}
		} else if end.Sub(start) <= 48*time.Hour {
			pipe := database.RedisClient.Pipeline()
			tasks := make([]*redis.StringStringMapCmd, 0, 3000)
			for t := start.Truncate(time.Minute); t.Before(end); t = t.Add(time.Minute) {
				key := "waf:stats:requests:min:" + t.Format("2006-01-02:15:04")
				tasks = append(tasks, pipe.HGetAll(ctx, key))
			}
			_, _ = pipe.Exec(ctx)
			for _, cmd := range tasks {
				if m, err := cmd.Result(); err == nil {
					mergeMap(m)
				}
			}
		} else {
			pipe := database.RedisClient.Pipeline()
			tasks := make([]*redis.StringStringMapCmd, 0, 64)
			for d := startOfLocalDay(start); d.Before(end); d = d.AddDate(0, 0, 1) {
				key := "waf:stats:requests:day:" + d.Format("2006-01-02")
				tasks = append(tasks, pipe.HGetAll(ctx, key))
			}
			_, _ = pipe.Exec(ctx)
			for _, cmd := range tasks {
				if m, err := cmd.Result(); err == nil {
					mergeMap(m)
				}
			}
		}
	}

	attacksByCountry := map[string]int{}
	{
		type attackRow struct {
			Country string `gorm:"column:country"`
			Attacks int    `gorm:"column:attacks"`
		}
		var rows []attackRow
		database.DB.Raw(`
			SELECT UPPER(source_country) as country, COUNT(*) as attacks
			FROM attack_logs
			WHERE created_at >= ? AND created_at < ?
				AND source_country IS NOT NULL AND TRIM(source_country) <> '' AND source_country <> 'Unknown'
			GROUP BY country
		`, start, end).Scan(&rows)
		for _, r := range rows {
			country := strings.TrimSpace(strings.ToUpper(r.Country))
			if country == "" || country == "UNKNOWN" {
				continue
			}
			if r.Attacks > 0 {
				attacksByCountry[country] = r.Attacks
			}
		}
	}

	merged := map[string]*CountryRow{}
	for country, n := range requestsByCountry {
		merged[country] = &CountryRow{Country: country, Requests: n, Attacks: 0}
	}
	for country, n := range attacksByCountry {
		row, ok := merged[country]
		if !ok {
			row = &CountryRow{Country: country}
			merged[country] = row
		}
		row.Attacks = n
	}

	rows := make([]CountryRow, 0, len(merged))
	for _, v := range merged {
		rows = append(rows, *v)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Requests != rows[j].Requests {
			return rows[i].Requests > rows[j].Requests
		}
		if rows[i].Attacks != rows[j].Attacks {
			return rows[i].Attacks > rows[j].Attacks
		}
		return rows[i].Country < rows[j].Country
	})

	c.JSON(http.StatusOK, gin.H{"data": rows})
}

// POW 统计相关类型
type POWLevelStat struct {
	Level   string  `json:"level"`
	Total   int64   `json:"total"`
	Passed  int64   `json:"passed"`
	Rate    float64 `json:"rate"`
	AvgTime float64 `json:"avg_time_ms"`
}

type POWTrendPoint struct {
	Date    string `json:"date"`
	Easy    int    `json:"easy"`
	Medium  int    `json:"medium"`
	Hard    int    `json:"hard"`
	Extreme int    `json:"extreme"`
	Passed  int    `json:"passed"`
}

// GetPOWStats 获取 POW 挑战统计
func GetPOWStats(c *gin.Context) {
	rangeRaw := c.Query("range")
	spec := parseRangeSpec(rangeRaw, 7)
	now := time.Now()
	start, end, startBucket, endBucket := calcWindow(now, spec)

	type POWStats struct {
		TotalChallenges int64           `json:"total_challenges"`
		TotalPassed     int64           `json:"total_passed"`
		TotalFailed     int64           `json:"total_failed"` // 未通过 = 总数 - 已通过
		PassRate        float64         `json:"pass_rate"`
		LevelStats      []POWLevelStat  `json:"level_stats"`
		Trends          []POWTrendPoint `json:"trends"`
	}

	var stats POWStats

	// 总体统计 - 从 MLDetectionLog 获取
	database.DB.Model(&database.MLDetectionLog{}).
		Where("decision = ? AND created_at >= ? AND created_at < ?", "challenge", start, end).
		Count(&stats.TotalChallenges)

	database.DB.Model(&database.MLDetectionLog{}).
		Where("decision = ? AND challenge_status = ? AND created_at >= ? AND created_at < ?", "challenge", "passed", start, end).
		Count(&stats.TotalPassed)

	// 未通过 = 总数 - 已通过
	stats.TotalFailed = stats.TotalChallenges - stats.TotalPassed

	if stats.TotalChallenges > 0 {
		stats.PassRate = float64(stats.TotalPassed) / float64(stats.TotalChallenges) * 100
	}

	// 按等级统计
	levels := []string{"easy", "medium", "hard", "extreme"}
	for _, level := range levels {
		var total, passed int64
		var avgTime float64

		database.DB.Model(&database.MLDetectionLog{}).
			Where("decision = ? AND challenge_level = ? AND created_at >= ? AND created_at < ?", "challenge", level, start, end).
			Count(&total)

		database.DB.Model(&database.MLDetectionLog{}).
			Where("decision = ? AND challenge_level = ? AND challenge_status = ? AND created_at >= ? AND created_at < ?", "challenge", level, "passed", start, end).
			Count(&passed)

		// 从 POWCompletionLog 获取平均完成时间
		database.DB.Model(&database.POWCompletionLog{}).
			Where("challenge_level = ? AND created_at >= ? AND created_at < ?", level, start, end).
			Select("COALESCE(AVG(completion_time), 0)").
			Scan(&avgTime)

		rate := 0.0
		if total > 0 {
			rate = float64(passed) / float64(total) * 100
		}

		stats.LevelStats = append(stats.LevelStats, POWLevelStat{
			Level:   level,
			Total:   total,
			Passed:  passed,
			Rate:    rate,
			AvgTime: avgTime,
		})
	}

	// 趋势数据
	bucketSeconds := int(spec.Bucket / time.Second)
	if bucketSeconds <= 0 {
		bucketSeconds = 3600
	}

	type trendRow struct {
		Bucket time.Time `gorm:"column:bucket"`
		Level  string    `gorm:"column:level"`
		Total  int       `gorm:"column:total"`
		Passed int       `gorm:"column:passed"`
	}

	var rows []trendRow
	database.DB.Raw(`
		SELECT 
			FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP(created_at) / ?) * ?) as bucket,
			challenge_level as level,
			COUNT(*) as total,
			SUM(CASE WHEN challenge_status = 'passed' THEN 1 ELSE 0 END) as passed
		FROM ml_detection_logs
		WHERE decision = 'challenge' AND created_at >= ? AND created_at < ?
		GROUP BY bucket, level
		ORDER BY bucket
	`, bucketSeconds, bucketSeconds, start, end).Scan(&rows)

	// 按时间桶聚合
	type bucketData struct {
		Easy    int
		Medium  int
		Hard    int
		Extreme int
		Passed  int
	}
	byBucket := map[int64]*bucketData{}
	for _, r := range rows {
		key := r.Bucket.Unix()
		if _, ok := byBucket[key]; !ok {
			byBucket[key] = &bucketData{}
		}
		switch r.Level {
		case "easy":
			byBucket[key].Easy += r.Total
		case "medium":
			byBucket[key].Medium += r.Total
		case "hard":
			byBucket[key].Hard += r.Total
		case "extreme":
			byBucket[key].Extreme += r.Total
		}
		byBucket[key].Passed += r.Passed
	}

	maxPoints := 500
	count := 0
	for t := startBucket; !t.After(endBucket) && count < maxPoints; t = t.Add(spec.Bucket) {
		count++
		key := t.Unix()
		point := POWTrendPoint{Date: t.Format(spec.LabelLayout)}
		if data, ok := byBucket[key]; ok {
			point.Easy = data.Easy
			point.Medium = data.Medium
			point.Hard = data.Hard
			point.Extreme = data.Extreme
			point.Passed = data.Passed
		}
		stats.Trends = append(stats.Trends, point)
	}

	c.JSON(http.StatusOK, gin.H{"data": stats})
}
