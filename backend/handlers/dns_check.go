package handlers

import (
	"net"
	"strings"
	"sync"
	"time"
)

type dnsCacheEntry struct {
	status    string
	expiresAt time.Time
}

var (
	dnsStatusCache   = map[string]dnsCacheEntry{}
	dnsStatusCacheMu sync.Mutex
)

func getARecordStatus(domain string) string {
	host := strings.TrimSpace(domain)
	if host == "" {
		return "a_record_error"
	}

	now := time.Now()
	dnsStatusCacheMu.Lock()
	if v, ok := dnsStatusCache[host]; ok && now.Before(v.expiresAt) {
		dnsStatusCacheMu.Unlock()
		return v.status
	}
	dnsStatusCacheMu.Unlock()

	ips, err := net.LookupIP(host)
	status := "a_record_error"
	if err == nil {
		for _, ip := range ips {
			if ip.To4() != nil {
				status = "ok"
				break
			}
		}
	}

	dnsStatusCacheMu.Lock()
	dnsStatusCache[host] = dnsCacheEntry{status: status, expiresAt: now.Add(60 * time.Second)}
	dnsStatusCacheMu.Unlock()

	return status
}
