package webvpncore

import (
	"net/http"
	"strings"
	"testing"
)

func TestEncryptHost(t *testing.T) {
	tests := []struct {
		host           string
		expectedLength int
	}{
		{"127.0.0.1", 32 + 9*2}, // 32 位 IV 字节 hex + 18 位加密主机名 hex
		{"google.com", 32 + 10*2},
		{"internal-service-with-very-long-name.local", 32 + 42*2},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			enc := EncryptHost(tt.host)
			if len(enc) != tt.expectedLength {
				t.Errorf("expected encrypted length %d for host %q, got %d (result: %s)", tt.expectedLength, tt.host, len(enc), enc)
			}

			// 验证其始终以 IV 的 hex 开头：wrdvpnisthebest! 的 hex 表示
			expectedIVHex := "77726476706e69737468656265737421"
			if !strings.HasPrefix(enc, expectedIVHex) {
				t.Errorf("expected prefix to be IV hex %q, got %q", expectedIVHex, enc[:32])
			}

			// 确定性验证（多次加密结果必须一致）
			enc2 := EncryptHost(tt.host)
			if enc != enc2 {
				t.Errorf("encryption is not deterministic: %s vs %s", enc, enc2)
			}
		})
	}
}

func TestTextRightAppend(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"", ""},                                   // 长度为 0 的情况，不填充直接返回
		{"1234567890123456", "1234567890123456"}, // 已经是 16 字节倍数的情况，不填充直接返回
		{"a", "a000000000000000"},                  // 填充为 16 字节
		{"123456789012345", "1234567890123450"},     // 填充 1 字节
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := textRightAppend(tt.input)
			if got != tt.expected {
				t.Errorf("expected %q, got %q", tt.expected, got)
			}
		})
	}
}

func TestProxyConfigAndRotation(t *testing.T) {
	initialCookie := "sduuid=123; route=abc"
	InitProxy("https://v.guet.edu.cn", initialCookie, "Mozilla/5.0")

	if GetCookie() != initialCookie {
		t.Errorf("expected cookie %q, got %q", initialCookie, GetCookie())
	}

	// 手动更新 Cookie
	UpdateCookie("sduuid=456")
	if GetCookie() != "sduuid=456" {
		t.Errorf("expected updated cookie %q, got %q", "sduuid=456", GetCookie())
	}

	// 模拟使用 http.Cookie 进行自动轮转
	newCookies := []*http.Cookie{
		{Name: "route", Value: "xyz"},
		{Name: "refresh", Value: "1"},
	}

	rotateCookies(newCookies)

	updated := GetCookie()
	// 应该合并新 Cookie（route 和 refresh）并保留原有的 sduuid=456
	if !strings.Contains(updated, "sduuid=456") {
		t.Errorf("lost sduuid during rotation: %s", updated)
	}
	if !strings.Contains(updated, "route=xyz") {
		t.Errorf("failed to update route in rotation: %s", updated)
	}
	if !strings.Contains(updated, "refresh=1") {
		t.Errorf("failed to add refresh in rotation: %s", updated)
	}
}

func TestFindInputValueByID(t *testing.T) {
	mockHTML1 := `<input type="hidden" name="execution" id="execution" value="e1s1" />`
	mockHTML2 := `<input type="hidden" id="pwdEncryptSalt" value="testSalt123" name="pwdEncryptSalt" />`
	mockHTML3 := `<input id='execution' value='e2s2'>`
	mockHTML4 := `<input value="testSalt456" id="pwdEncryptSalt">`
	mockHTML5 := `<input type="hidden" name="execution" value="e3s3" />`
	mockHTML6 := `<input value="testSalt789" name="pwdEncryptSalt">`

	if val := FindInputValueByID(mockHTML1, "execution"); val != "e1s1" {
		t.Errorf("expected e1s1, got %q", val)
	}
	if val := FindInputValueByID(mockHTML2, "pwdEncryptSalt"); val != "testSalt123" {
		t.Errorf("expected testSalt123, got %q", val)
	}
	if val := FindInputValueByID(mockHTML3, "execution"); val != "e2s2" {
		t.Errorf("expected e2s2, got %q", val)
	}
	if val := FindInputValueByID(mockHTML4, "pwdEncryptSalt"); val != "testSalt456" {
		t.Errorf("expected testSalt456, got %q", val)
	}
	if val := FindInputValueByID(mockHTML5, "execution"); val != "e3s3" {
		t.Errorf("expected e3s3, got %q", val)
	}
	if val := FindInputValueByID(mockHTML6, "pwdEncryptSalt"); val != "testSalt789" {
		t.Errorf("expected testSalt789, got %q", val)
	}
}

func TestCasEncryptPassword(t *testing.T) {
	password := "mypassword123"
	salt := "abcdefghijklmnop"

	encrypted, err := CasEncryptPassword(password, salt)
	if err != nil {
		t.Fatalf("CasEncryptPassword failed: %v", err)
	}
	if len(encrypted) == 0 {
		t.Errorf("expected non-empty encrypted string")
	}
}

func TestLocalSecureCrypto(t *testing.T) {
	key := []byte("mysecretkey12345") // 16-byte AES-128 key
	plaintext := "BistuPassword2026!"

	ciphertext, err := LocalSecureEncrypt(plaintext, key)
	if err != nil {
		t.Fatalf("LocalSecureEncrypt failed: %v", err)
	}

	decrypted, err := LocalSecureDecrypt(ciphertext, key)
	if err != nil {
		t.Fatalf("LocalSecureDecrypt failed: %v", err)
	}

	if decrypted != plaintext {
		t.Errorf("expected plaintext %q, got %q", plaintext, decrypted)
	}
}

func TestExtractWebVpnAesKey(t *testing.T) {
	mockHTML1 := `var key = CryptoJS.enc.Utf8.parse("customkey1234567");`
	mockHTML2 := `var wengine_key = "anothersecretkey";`
	mockHTML3 := `random html body without key`

	if key := ExtractWebVpnAesKey(mockHTML1); key != "customkey1234567" {
		t.Errorf("expected customkey1234567, got %q", key)
	}
	if key := ExtractWebVpnAesKey(mockHTML2); key != "anothersecretkey" {
		t.Errorf("expected anothersecretkey, got %q", key)
	}
	if key := ExtractWebVpnAesKey(mockHTML3); key != "wrdvpnisthebest!" {
		t.Errorf("expected default key, got %q", key)
	}
}

func TestSetAesKey(t *testing.T) {
	newKey := "guetvpnkey123456"
	SetAesKey(newKey)

	// EncryptHost should now use the newKey and its hex prefix
	enc := EncryptHost("127.0.0.1")
	expectedPrefix := "6775657476706e6b6579313233343536" // hex of guetvpnkey123456
	if !strings.HasPrefix(enc, expectedPrefix) {
		t.Errorf("expected prefix %s, got %s", expectedPrefix, enc[:32])
	}
}

func TestWebvpnUrlEncryptDecrypt(t *testing.T) {
	key := []byte("wrdvpnisthebest!")
	iv := []byte("wrdvpnisthebest!")
	targetHost := "10.10.1.2"

	encrypted, err := WebvpnUrlEncrypt(targetHost, key, iv)
	if err != nil {
		t.Fatalf("WebvpnUrlEncrypt failed: %v", err)
	}

	decrypted, err := WebvpnUrlDecrypt(encrypted, key, iv)
	if err != nil {
		t.Fatalf("WebvpnUrlDecrypt failed: %v", err)
	}

	if decrypted != targetHost {
		t.Errorf("expected decrypted host to be %q, got %q", targetHost, decrypted)
	}
}



