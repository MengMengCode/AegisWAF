package database

import (
	"context"
	"log"
	"strconv"
	"strings"
	"time"
)

func parseRetentionDays(key string) int {
	v, ok := GetSetting(key)
	if !ok {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func runRetentionCleanupOnce() {
	trafficDays := parseRetentionDays("traffic_log_retention_days")
	attackDays := parseRetentionDays("attack_log_retention_days")

	now := time.Now()

	if trafficDays > 0 {
		cutoff := now.Add(-time.Duration(trafficDays) * 24 * time.Hour)
		res := DB.Where("created_at < ?", cutoff).Delete(&TrafficLog{})
		if res.Error != nil {
			log.Printf("清理流量日志失败: %v", res.Error)
		} else if res.RowsAffected > 0 {
			log.Printf("已清理流量日志: %d (cutoff=%s)", res.RowsAffected, cutoff.Format(time.RFC3339))
		}
	}

	if attackDays > 0 {
		cutoff := now.Add(-time.Duration(attackDays) * 24 * time.Hour)
		res := DB.Where("created_at < ?", cutoff).Delete(&AttackLog{})
		if res.Error != nil {
			log.Printf("清理攻击日志失败: %v", res.Error)
		} else if res.RowsAffected > 0 {
			log.Printf("已清理攻击日志: %d (cutoff=%s)", res.RowsAffected, cutoff.Format(time.RFC3339))
		}
	}

	// 清理不活跃的人类信任记录
	cleanupInactiveTrustRecords(now)

	// 清理 ML 检测日志
	cleanupMLDetectionLogs(now)
}

// cleanupInactiveTrustRecords 清理不活跃的人类信任记录
func cleanupInactiveTrustRecords(now time.Time) {
	// 从 MLWAFConfig 获取保留天数
	var config MLWAFConfig
	if err := DB.First(&config).Error; err != nil {
		return
	}

	retentionDays := config.TrustRetentionDays
	if retentionDays <= 0 {
		return // 0 表示永久保留
	}

	cutoff := now.Add(-time.Duration(retentionDays) * 24 * time.Hour)

	// 清理不活跃的 HumanTrustScore 记录（基于 updated_at）
	res := DB.Where("updated_at < ?", cutoff).Delete(&HumanTrustScore{})
	if res.Error != nil {
		log.Printf("清理人类信任记录失败: %v", res.Error)
	} else if res.RowsAffected > 0 {
		log.Printf("已清理不活跃人类信任记录: %d (不活跃超过 %d 天)", res.RowsAffected, retentionDays)
	}

	// 清理对应的 POW 完成记录
	res = DB.Where("created_at < ?", cutoff).Delete(&POWCompletionLog{})
	if res.Error != nil {
		log.Printf("清理POW完成记录失败: %v", res.Error)
	} else if res.RowsAffected > 0 {
		log.Printf("已清理过期POW完成记录: %d (超过 %d 天)", res.RowsAffected, retentionDays)
	}
}

// cleanupMLDetectionLogs 清理 ML 检测日志
func cleanupMLDetectionLogs(now time.Time) {
	var config MLWAFConfig
	if err := DB.First(&config).Error; err != nil {
		return
	}

	// 按天数清理
	if config.LogRetentionDays > 0 {
		cutoff := now.Add(-time.Duration(config.LogRetentionDays) * 24 * time.Hour)
		res := DB.Where("created_at < ?", cutoff).Delete(&MLDetectionLog{})
		if res.Error != nil {
			log.Printf("清理ML检测日志失败: %v", res.Error)
		} else if res.RowsAffected > 0 {
			log.Printf("已清理过期ML检测日志: %d (超过 %d 天)", res.RowsAffected, config.LogRetentionDays)
		}
	}

	// 按数量清理
	if config.MaxLogCount > 0 {
		var count int64
		DB.Model(&MLDetectionLog{}).Count(&count)
		if count > int64(config.MaxLogCount) {
			// 找到要保留的最小 ID
			var minKeepID uint
			DB.Model(&MLDetectionLog{}).
				Order("created_at DESC").
				Offset(config.MaxLogCount).
				Limit(1).
				Pluck("id", &minKeepID)
			if minKeepID > 0 {
				res := DB.Where("id <= ?", minKeepID).Delete(&MLDetectionLog{})
				if res.Error != nil {
					log.Printf("清理超量ML检测日志失败: %v", res.Error)
				} else if res.RowsAffected > 0 {
					log.Printf("已清理超量ML检测日志: %d (保留最新 %d 条)", res.RowsAffected, config.MaxLogCount)
				}
			}
		}
	}
}

// StartRetentionCleaner starts a background loop that periodically cleans expired logs.
// Retention days are read from SystemSetting:
// - traffic_log_retention_days
// - attack_log_retention_days
// 0 means unlimited (no cleanup).
func StartRetentionCleaner(ctx context.Context) {
	// 进程启动后稍等一会，避免与迁移/seed 抢资源
	t := time.NewTimer(30 * time.Second)
	defer t.Stop()

	select {
	case <-ctx.Done():
		return
	case <-t.C:
	}

	// 先跑一遍
	runRetentionCleanupOnce()

	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runRetentionCleanupOnce()
		}
	}
}
