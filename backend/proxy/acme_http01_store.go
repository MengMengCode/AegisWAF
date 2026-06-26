package proxy

import "sync"

// http01TokenStore stores token -> keyAuthorization for ACME HTTP-01 challenges.
// It is used by our SAN ACME issuer (x/crypto/acme), served via port 80.
var http01TokenStore sync.Map // map[string]string

func putHTTP01Token(token, keyAuth string) {
	if token == "" || keyAuth == "" {
		return
	}
	http01TokenStore.Store(token, keyAuth)
}

func getHTTP01Token(token string) (string, bool) {
	v, ok := http01TokenStore.Load(token)
	if !ok {
		return "", false
	}
	s, _ := v.(string)
	if s == "" {
		return "", false
	}
	return s, true
}

func deleteHTTP01Token(token string) {
	if token == "" {
		return
	}
	http01TokenStore.Delete(token)
}
