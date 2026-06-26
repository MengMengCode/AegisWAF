package proxy

import (
	"aegiswaf/database"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"golang.org/x/crypto/acme/autocert"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// dbAutocertCache implements autocert.Cache using the SQL database.
// This keeps ACME account key and issued certificates inside MySQL, and autocert will
// renew automatically before expiry as long as HTTP-01 (port 80) remains reachable.
type dbAutocertCache struct {
	Prefix string
}

func autocertCachePrefix(acmeEmail string) string {
	e := strings.ToLower(strings.TrimSpace(acmeEmail))
	if e == "" {
		// legacy: no prefix
		return ""
	}
	sum := sha256.Sum256([]byte(e))
	// keep it short but stable
	return "acme:" + hex.EncodeToString(sum[:8]) + ":"
}

// AutocertCacheKey returns the actual DB cache_key used for a given autocert key.
// When acmeEmail is empty, it returns the legacy key without prefix.
func AutocertCacheKey(acmeEmail, key string) string {
	k := strings.TrimSpace(key)
	if k == "" {
		return ""
	}
	return autocertCachePrefix(acmeEmail) + k
}

func (c dbAutocertCache) fullKey(key string) string {
	k := strings.TrimSpace(key)
	if k == "" {
		return ""
	}
	return c.Prefix + k
}

func (c dbAutocertCache) Get(ctx context.Context, key string) ([]byte, error) {
	_ = ctx
	k := c.fullKey(key)
	if k == "" {
		return nil, autocert.ErrCacheMiss
	}
	var row database.ACMECertCache
	if err := database.DB.Where("cache_key = ?", k).First(&row).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, autocert.ErrCacheMiss
		}
		return nil, err
	}
	if len(row.Data) == 0 {
		return nil, autocert.ErrCacheMiss
	}
	return row.Data, nil
}

func (c dbAutocertCache) Put(ctx context.Context, key string, data []byte) error {
	_ = ctx
	k := c.fullKey(key)
	if k == "" {
		return nil
	}
	row := database.ACMECertCache{CacheKey: k, Data: data}
	return database.DB.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "cache_key"}},
		DoUpdates: clause.AssignmentColumns([]string{"data", "updated_at"}),
	}).Create(&row).Error
}

func (c dbAutocertCache) Delete(ctx context.Context, key string) error {
	_ = ctx
	k := c.fullKey(key)
	if k == "" {
		return nil
	}
	return database.DB.Where("cache_key = ?", k).Delete(&database.ACMECertCache{}).Error
}
