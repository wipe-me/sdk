// Package wipeme implements the Wipe.me protocol and API.
package wipeme

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"golang.org/x/text/unicode/norm"
	"io"
	"net/url"
	"strings"
)

const (
	Base58BTCAlphabet        = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	MessageIDLength          = 12
	CustomMessageIDLength    = 8
	AutomaticMessageIDLength = 9
	AutomaticSecretLength    = 12
	SecretLength             = 16
	ProtocolVersion          = 1
)

type ApplicationLink struct {
	MessageID        string
	Secret           string
	CustomPassphrase bool
	Legacy           bool
}

// ParseApplicationPrivateLink accepts both current application link forms.
// Secret is empty for custom-passphrase links.
func ParseApplicationPrivateLink(value string) (ApplicationLink, error) {
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" {
		return ApplicationLink{}, fmt.Errorf("invalid private link")
	}
	segments := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	if len(segments) == 0 || segments[len(segments)-1] == "" {
		return ApplicationLink{}, fmt.Errorf("invalid private link")
	}
	raw := strings.ReplaceAll(strings.ReplaceAll(segments[len(segments)-1], "-", ""), " ", "")
	if len(raw) == CustomMessageIDLength {
		if !validGroups(segments[len(segments)-1], 4, 2) {
			return ApplicationLink{}, fmt.Errorf("invalid private link")
		}
		id, err := NormalizeBase58(raw, CustomMessageIDLength)
		if err != nil || parsed.Fragment != "" {
			return ApplicationLink{}, fmt.Errorf("invalid private link")
		}
		return ApplicationLink{MessageID: id, CustomPassphrase: true}, nil
	}
	if len(raw) == AutomaticMessageIDLength {
		if !validGroups(segments[len(segments)-1], 3, 3) || !validGroups(parsed.Fragment, 3, 4) {
			return ApplicationLink{}, fmt.Errorf("invalid private link")
		}
		id, err := NormalizeBase58(raw, AutomaticMessageIDLength)
		secret, secretErr := NormalizeBase58(parsed.Fragment, AutomaticSecretLength)
		if err != nil || secretErr != nil {
			return ApplicationLink{}, fmt.Errorf("invalid private link")
		}
		return ApplicationLink{MessageID: id, Secret: secret}, nil
	}
	if !validGroups(segments[len(segments)-1], 4, 3) || !validGroups(parsed.Fragment, 4, 4) {
		return ApplicationLink{}, fmt.Errorf("invalid private link")
	}
	id, secret, err := ParsePrivateLink(value)
	if err != nil {
		return ApplicationLink{}, fmt.Errorf("invalid private link")
	}
	return ApplicationLink{MessageID: id, Secret: secret, Legacy: true}, nil
}

func validGroups(value string, size, count int) bool {
	parts := strings.Split(value, "-")
	if len(parts) != count {
		return false
	}
	for _, part := range parts {
		if len(part) != size {
			return false
		}
	}
	return true
}

// EnvelopeCryptoParameters expands compact automatic application capabilities
// into the canonical 12/16 v1 envelope inputs. Legacy links already contain
// canonical inputs.
func (link ApplicationLink) EnvelopeCryptoParameters() (string, string, error) {
	if link.CustomPassphrase {
		return "", "", fmt.Errorf("custom passphrase is required")
	}
	if link.Legacy {
		return link.MessageID, link.Secret, nil
	}
	id, err := NormalizeBase58(link.MessageID, AutomaticMessageIDLength)
	if err != nil {
		return "", "", err
	}
	secret, err := NormalizeBase58(link.Secret, AutomaticSecretLength)
	if err != nil {
		return "", "", err
	}
	return "111" + id, "1111" + secret, nil
}

func GenerateApplicationCapabilities() (messageID, secret string, err error) {
	messageID, err = randomBase58(AutomaticMessageIDLength, rand.Reader)
	if err != nil {
		return "", "", err
	}
	secret, err = randomBase58(AutomaticSecretLength, rand.Reader)
	return
}

func FormatApplicationPrivateLink(site, messageID, secret string) (string, error) {
	parsed, err := url.Parse(site)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("invalid site URL")
	}
	messageID, err = NormalizeBase58(messageID, AutomaticMessageIDLength)
	if err != nil {
		return "", err
	}
	secret, err = NormalizeBase58(secret, AutomaticSecretLength)
	if err != nil {
		return "", err
	}
	groupedID, _ := GroupBase58(messageID, 3)
	groupedSecret, _ := GroupBase58(secret, 3)
	parsed.Path = strings.TrimRight(parsed.Path, "/") + "/" + groupedID
	parsed.RawQuery = ""
	parsed.Fragment = groupedSecret
	return parsed.String(), nil
}

// FormatCustomPrivateLink produces the grouped link for a manual-passphrase
// message. It has no fragment because the passphrase is shared out of band.
func FormatCustomPrivateLink(site, messageID string) (string, error) {
	parsed, err := url.Parse(site)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("invalid site URL")
	}
	messageID, err = NormalizeBase58(messageID, CustomMessageIDLength)
	if err != nil {
		return "", err
	}
	groupedID, _ := GroupBase58(messageID, 4)
	parsed.Path = strings.TrimRight(parsed.Path, "/") + "/" + groupedID
	parsed.RawQuery, parsed.ForceQuery = "", false
	parsed.Fragment = ""
	return parsed.String(), nil
}

// DeriveCustomCryptoParameters maps an application passphrase and public ID to
// the canonical v1 envelope capabilities used by the web client.
func DeriveCustomCryptoParameters(passphrase, publicMessageID string) (messageID, secret string, err error) {
	id, err := NormalizeBase58(publicMessageID, CustomMessageIDLength)
	if err != nil {
		return "", "", err
	}
	passphrase = norm.NFC.String(passphrase)
	if len([]rune(passphrase)) < 8 || len([]rune(passphrase)) > 256 {
		return "", "", fmt.Errorf("passphrase must contain 8 through 256 characters")
	}
	digest := sha256.Sum256([]byte("wipe.me/custom-passphrase/v1\x00" + id + "\x00" + passphrase))
	encoded := encodeBase58(digest[:])
	if len(encoded) < SecretLength {
		encoded = strings.Repeat("1", SecretLength-len(encoded)) + encoded
	}
	return "1111" + id, encoded[len(encoded)-SecretLength:], nil
}

func encodeBase58(input []byte) string {
	if len(input) == 0 {
		return ""
	}
	digits := []byte{0}
	for _, b := range input {
		carry := int(b)
		for i := 0; i < len(digits); i++ {
			carry += int(digits[i]) << 8
			digits[i] = byte(carry % 58)
			carry /= 58
		}
		for carry > 0 {
			digits = append(digits, byte(carry%58))
			carry /= 58
		}
	}
	for _, b := range input {
		if b != 0 {
			break
		}
		digits = append(digits, 0)
	}
	var out strings.Builder
	for i := len(digits) - 1; i >= 0; i-- {
		out.WriteByte(Base58BTCAlphabet[digits[i]])
	}
	return out.String()
}

// GenerateMessageID creates a cryptographically random canonical message ID.
func GenerateMessageID() (string, error) { return randomBase58(MessageIDLength, rand.Reader) }

// GenerateCustomMessageID creates a cryptographically random public message ID
// for a manual-passphrase message.
func GenerateCustomMessageID() (string, error) {
	return randomBase58(CustomMessageIDLength, rand.Reader)
}

// GenerateSecret creates a cryptographically random fragment secret.
func GenerateSecret() (string, error) { return randomBase58(SecretLength, rand.Reader) }

func randomBase58(length int, source io.Reader) (string, error) {
	if length < 1 {
		return "", fmt.Errorf("length must be positive")
	}
	result := make([]byte, 0, length)
	batch := make([]byte, 32)
	for len(result) < length {
		if _, err := io.ReadFull(source, batch); err != nil {
			return "", fmt.Errorf("generate Base58 capability: %w", err)
		}
		for _, value := range batch {
			if value >= 232 {
				continue
			}
			result = append(result, Base58BTCAlphabet[int(value)%len(Base58BTCAlphabet)])
			if len(result) == length {
				break
			}
		}
	}
	return string(result), nil
}

// NormalizeBase58 removes presentation separators and validates Base58BTC text.
func NormalizeBase58(value string, expectedLength int) (string, error) {
	value = strings.ReplaceAll(strings.ReplaceAll(value, "-", ""), " ", "")
	if len(value) != expectedLength {
		return "", fmt.Errorf("expected %d Base58 characters, got %d", expectedLength, len(value))
	}
	for _, character := range value {
		if !strings.ContainsRune(Base58BTCAlphabet, character) {
			return "", fmt.Errorf("invalid Base58 character %q", character)
		}
	}
	return value, nil
}

// GroupBase58 inserts presentation dashes at the requested interval.
func GroupBase58(value string, size int) (string, error) {
	if size < 1 {
		return "", fmt.Errorf("group size must be positive")
	}
	parts := make([]string, 0, (len(value)+size-1)/size)
	for start := 0; start < len(value); start += size {
		end := start + size
		if end > len(value) {
			end = len(value)
		}
		parts = append(parts, value[start:end])
	}
	return strings.Join(parts, "-"), nil
}

// ParsePrivateLink returns canonical link capabilities. Callers must never send Secret to the service.
func ParsePrivateLink(value string) (messageID, secret string, err error) {
	parsed, err := url.Parse(value)
	if err != nil {
		return "", "", fmt.Errorf("parse private link: %w", err)
	}
	segments := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	messageID, err = NormalizeBase58(segments[len(segments)-1], MessageIDLength)
	if err != nil {
		return "", "", err
	}
	secret, err = NormalizeBase58(parsed.Fragment, SecretLength)
	if err != nil {
		return "", "", err
	}
	return messageID, secret, nil
}

// FormatPrivateLink produces the grouped, human-readable private link.
func FormatPrivateLink(site, messageID, secret string) (string, error) {
	parsed, err := url.Parse(site)
	if err != nil {
		return "", fmt.Errorf("parse site URL: %w", err)
	}
	messageID, err = NormalizeBase58(messageID, MessageIDLength)
	if err != nil {
		return "", err
	}
	secret, err = NormalizeBase58(secret, SecretLength)
	if err != nil {
		return "", err
	}
	groupedID, _ := GroupBase58(messageID, 4)
	groupedSecret, _ := GroupBase58(secret, 4)
	parsed.Path = strings.TrimRight(parsed.Path, "/") + "/" + groupedID
	parsed.Fragment = groupedSecret
	return parsed.String(), nil
}
