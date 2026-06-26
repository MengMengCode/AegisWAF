package handlers

import (
	"aegiswaf/database"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// ==================== 流量日志管理 ====================

// GetTrafficLogs 获取全量流量审计日志列表
func GetTrafficLogs(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "50"))
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 50
	}
	if pageSize > 200 {
		pageSize = 200
	}

	searchField := strings.TrimSpace(c.Query("search_field"))
	searchValue := strings.TrimSpace(c.Query("search_value"))
	matchMode := strings.TrimSpace(c.DefaultQuery("match_mode", "contains"))
	startTimeStr := strings.TrimSpace(c.Query("start_time"))
	endTimeStr := strings.TrimSpace(c.Query("end_time"))

	rayID := strings.TrimSpace(c.Query("ray_id"))
	requestID := strings.TrimSpace(c.Query("request_id"))
	if rayID == "" && requestID != "" {
		rayID = requestID
	}
	sourceIP := strings.TrimSpace(c.Query("source_ip"))
	siteDomain := strings.TrimSpace(c.Query("site_domain"))
	requestMethod := strings.TrimSpace(c.Query("request_method"))
	requestPath := strings.TrimSpace(c.Query("request_path"))
	respCode := strings.TrimSpace(c.Query("response_code"))

	query := database.DB.Model(&database.TrafficLog{})

	if startTimeStr != "" {
		if t, err := parseFlexibleTime(startTimeStr); err == nil && t != nil {
			query = query.Where("created_at >= ?", *t)
		}
	}
	if endTimeStr != "" {
		if t, err := parseFlexibleTime(endTimeStr); err == nil && t != nil {
			query = query.Where("created_at <= ?", *t)
		}
	}

	if searchField != "" && searchValue != "" {
		allowed := map[string]string{
			"request_id": "ray_id", "ray_id": "ray_id", "source_ip": "source_ip",
			"site_domain": "site_domain", "request_method": "request_method",
			"request_path": "request_path",
		}
		if col, ok := allowed[searchField]; ok {
			if searchField == "request_method" {
				query = query.Where(col+" = ?", strings.ToUpper(searchValue))
			} else if matchMode == "exact" {
				query = query.Where(col+" = ?", searchValue)
			} else if like, ok := buildLike(matchMode, searchValue); ok {
				query = query.Where(col+" LIKE ?", like)
			}
		}
	}

	applyLikeFilter := func(q *gorm.DB, col, val, mode string) *gorm.DB {
		if val == "" {
			return q
		}
		if mode == "exact" {
			return q.Where(col+" = ?", val)
		}
		if like, ok := buildLike(mode, val); ok {
			return q.Where(col+" LIKE ?", like)
		}
		return q
	}

	query = applyLikeFilter(query, "ray_id", rayID, matchMode)
	query = applyLikeFilter(query, "source_ip", sourceIP, matchMode)
	query = applyLikeFilter(query, "site_domain", siteDomain, matchMode)
	if requestMethod != "" {
		query = query.Where("request_method = ?", strings.ToUpper(requestMethod))
	}
	query = applyLikeFilter(query, "request_path", requestPath, matchMode)
	if respCode != "" {
		if n, err := strconv.Atoi(respCode); err == nil {
			query = query.Where("response_code = ?", n)
		}
	}

	var total int64
	query.Count(&total)

	var logs []database.TrafficLog
	query.Order("created_at DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&logs)

	c.JSON(http.StatusOK, gin.H{
		"data": logs, "total": total, "page": page, "page_size": pageSize,
	})
}

// GetTrafficLog 获取单条流量审计日志
func GetTrafficLog(c *gin.Context) {
	id := c.Param("id")
	var logRow database.TrafficLog
	if err := database.DB.First(&logRow, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "日志不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": logRow})
}
