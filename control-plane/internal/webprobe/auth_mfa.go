package webprobe

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 - RFC 6238 TOTP defaults to HMAC-SHA1
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"math"
	"strings"
	"time"
)

// GenerateTOTP computes an RFC 6238 time-based one-time password from a Base32 secret.
// Defaults to 6 digits and a 30-second time step using HMAC-SHA1 (or SHA256 when alg == "SHA256").
func GenerateTOTP(secretBase32 string, at time.Time, digits int, periodSec int, alg string) (string, error) {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secretBase32), " ", ""))
	norm = strings.ReplaceAll(norm, "-", "")
	if norm == "" {
		return "", fmt.Errorf("empty TOTP secret")
	}
	if mod := len(norm) % 8; mod != 0 {
		norm += strings.Repeat("=", 8-mod)
	}
	key, err := base32.StdEncoding.DecodeString(norm)
	if err != nil {
		return "", fmt.Errorf("invalid base32 TOTP secret: %w", err)
	}
	if digits <= 0 {
		digits = 6
	}
	if digits < 6 || digits > 8 {
		return "", fmt.Errorf("TOTP digits must be between 6 and 8")
	}
	if periodSec <= 0 {
		periodSec = 30
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	counter := uint64(at.Unix() / int64(periodSec))
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)

	var hFn func() hash.Hash
	switch strings.ToUpper(strings.TrimSpace(alg)) {
	case "", "SHA1":
		hFn = sha1.New
	case "SHA256":
		hFn = sha256.New
	default:
		return "", fmt.Errorf("unsupported TOTP algorithm %q", alg)
	}

	mac := hmac.New(hFn, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	modVal := uint32(math.Pow10(digits))
	otp := binCode % modVal
	return fmt.Sprintf("%0*d", digits, otp), nil
}
