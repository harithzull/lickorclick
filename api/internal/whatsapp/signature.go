package whatsapp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// VerifySignature validates Meta's X-Hub-Signature-256 header ("sha256=<hex>")
// against the raw webhook request body using constant-time HMAC comparison.
func VerifySignature(appSecret string, body []byte, signatureHeader string) bool {
	if appSecret == "" || signatureHeader == "" {
		return false
	}
	const prefix = "sha256="
	if !strings.HasPrefix(signatureHeader, prefix) {
		return false
	}
	providedHex := strings.TrimSpace(signatureHeader[len(prefix):])
	providedBytes, err := hex.DecodeString(providedHex)
	if err != nil || len(providedBytes) != sha256.Size {
		return false
	}

	mac := hmac.New(sha256.New, []byte(appSecret))
	_, _ = mac.Write(body)
	expected := mac.Sum(nil)

	return hmac.Equal(expected, providedBytes)
}

// SignPayload produces a Meta-compatible X-Hub-Signature-256 header value (used in tests).
func SignPayload(appSecret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(appSecret))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// HashSender hashes a WhatsApp user phone ID with a server salt so raw phone numbers
// are never stored in Postgres or rate-limit keys.
func HashSender(senderID, salt string) string {
	sum := sha256.Sum256([]byte(salt + ":" + strings.TrimSpace(senderID)))
	return hex.EncodeToString(sum[:])
}
