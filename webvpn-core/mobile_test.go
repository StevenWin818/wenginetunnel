package webvpncore

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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

type mockSessionCallback struct {
	mu      sync.Mutex
	cookies []string
	expired []string
	errors  []string
}

func (m *mockSessionCallback) OnCookieUpdated(newCookie string) {
	m.mu.Lock()
	m.cookies = append(m.cookies, newCookie)
	m.mu.Unlock()
}

func (m *mockSessionCallback) OnSessionExpired(reason string) {
	m.mu.Lock()
	m.expired = append(m.expired, reason)
	m.mu.Unlock()
}

func (m *mockSessionCallback) OnProxyError(errMsg string) {
	m.mu.Lock()
	m.errors = append(m.errors, errMsg)
	m.mu.Unlock()
}

func TestCasLoginFastPathRejectsInvalidGateway(t *testing.T) {
	defer ResetSession()
	defer SetSessionCallback(nil)

	t.Run("redirects_to_signin_on_portal", func(t *testing.T) {
		ResetSession()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/authserver/login":
				if r.Method == http.MethodGet {
					// 模拟带旧 Cookie 访问登录页被重定向到一个看似非登录页，但网关 /portal 实际未认证
					http.Redirect(w, r, "/home", http.StatusFound)
					return
				}
				// Fallback POST 也失败
				w.WriteHeader(http.StatusUnauthorized)
			case "/home":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<html>home</html>"))
			case "/portal", "/":
				http.Redirect(w, r, "/users/sign_in", http.StatusFound)
			case "/users/sign_in":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<form action="/users/sign_in"><input name="password" /></form>`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		_, err := CasLoginStart(srv.URL+"/authserver/login", "userB", "wrong", srv.URL, "", "wengine_vpn_ticket=stale_ticket_A")
		if err == nil {
			t.Fatalf("expected Fast-Path with stale ticket and invalid /portal to fail, got nil error")
		}
		if GetCookie() != "" {
			t.Fatalf("expected global cookie to remain empty on failure, got %q", GetCookie())
		}
	})

	t.Run("portal_returns_500", func(t *testing.T) {
		ResetSession()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/authserver/login":
				if r.Method == http.MethodGet {
					http.Redirect(w, r, "/home", http.StatusFound)
					return
				}
				w.WriteHeader(http.StatusBadGateway)
			case "/home":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok"))
			case "/portal", "/":
				w.WriteHeader(http.StatusInternalServerError)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		_, err := CasLoginStart(srv.URL+"/authserver/login", "userB", "wrong", srv.URL, "", "wengine_vpn_ticket=stale_ticket_A")
		if err == nil {
			t.Fatalf("expected Fast-Path when /portal returns 500 to fail, got nil error")
		}
	})
}

func TestCasLoginFailedAttemptDoesNotOverwriteActiveSession(t *testing.T) {
	defer ResetSession()
	defer SetSessionCallback(nil)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/authserver/login":
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<input type="hidden" id="execution" value="execA" />`))
				return
			}
			_ = r.ParseForm()
			if r.FormValue("username") == "userA" && r.FormValue("password") == "passA" {
				http.SetCookie(w, &http.Cookie{Name: "wengine_vpn_ticket", Value: "ticketA", Path: "/"})
				http.Redirect(w, r, "/portal", http.StatusFound)
				return
			}
			// 账号 B 登录失败，停留在登录页且不下发 ticket
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>login failed</html>`))
		case "/bfp/info":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case "/portal":
			c, err := r.Cookie("wengine_vpn_ticket")
			if err != nil || c.Value != "ticketA" {
				http.Redirect(w, r, "/users/sign_in", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<script>var wengine_key = "customkey1234567";</script>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 1. 账号 A 登录成功
	resA, err := CasLoginStart(srv.URL+"/authserver/login", "userA", "passA", srv.URL, "", "")
	if err != nil {
		t.Fatalf("userA login failed: %v", err)
	}
	if resA.Status != "SUCCESS" || !strings.Contains(resA.Execution, "wengine_vpn_ticket=ticketA") {
		t.Fatalf("unexpected userA login result: %+v", resA)
	}

	// 2. 切换账号 B 但密码错误，不应覆盖 userA 的活动会话
	_, err = CasLoginStart(srv.URL+"/authserver/login", "userB", "wrongB", srv.URL, "", "")
	if err == nil {
		t.Fatalf("expected userB login to fail")
	}

	if !strings.Contains(GetCookie(), "wengine_vpn_ticket=ticketA") {
		t.Fatalf("expected active cookie to stay ticketA, got %q", GetCookie())
	}
	stateMu.RLock()
	gotActiveUser := activeUsername
	stateMu.RUnlock()
	if gotActiveUser != "userA" {
		t.Fatalf("expected activeUsername to remain userA, got %q", gotActiveUser)
	}

	// 3. ResetSession 彻底清理
	ResetSession()
	if GetCookie() != "" {
		t.Fatalf("expected empty cookie after ResetSession, got %q", GetCookie())
	}
	stateMu.RLock()
	gotActiveUser = activeUsername
	stateMu.RUnlock()
	if gotActiveUser != "" {
		t.Fatalf("expected empty activeUsername after ResetSession, got %q", gotActiveUser)
	}
	if enc := EncryptHost("127.0.0.1"); !strings.HasPrefix(enc, "77726476706e69737468656265737421") {
		t.Fatalf("expected AES key reset to default after ResetSession, got prefix %s", enc[:32])
	}
}

func TestCasLoginMfaFlowAndSmsErrorHandling(t *testing.T) {
	defer ResetSession()
	defer SetSessionCallback(nil)

	smsAttempt := 0
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/authserver/login":
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<input type="hidden" id="execution" value="exec1" />`))
				return
			}
			http.Redirect(w, r, "/authserver/reAuthLoginView.do?isMultifactor=true&execution=exec2", http.StatusFound)
		case "/authserver/reAuthLoginView.do":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>MFA</html>`))
		case "/bfp/info":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case "/authserver/dynamicCode/getDynamicCodeByReauth.do":
			smsAttempt++
			w.Header().Set("Content-Type", "application/json")
			if smsAttempt == 1 {
				_, _ = w.Write([]byte(`{"res":"fail","message":"发送过于频繁"}`))
				return
			}
			_, _ = w.Write([]byte(`{"res":"success"}`))
		case "/authserver/reAuthCheck/reAuthSubmit.do":
			_ = r.ParseForm()
			expectedService := srv.URL + "/login?cas_login=true"
			if r.FormValue("service") != expectedService {
				t.Errorf("expected dynamic service %q, got %q", expectedService, r.FormValue("service"))
			}
			if r.FormValue("dynamicCode") != "654321" {
				http.Redirect(w, r, "/authserver/reAuthLoginView.do", http.StatusFound)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "wengine_vpn_ticket", Value: "mfaTicket123", Path: "/"})
			http.Redirect(w, r, "/portal", http.StatusFound)
		case "/portal":
			c, err := r.Cookie("wengine_vpn_ticket")
			if err != nil || c.Value != "mfaTicket123" {
				http.Redirect(w, r, "/users/sign_in", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>portal ok</html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res, err := CasLoginStart(srv.URL+"/authserver/login", "mfaUser", "mfaPass", srv.URL, "", "")
	if err != nil {
		t.Fatalf("CasLoginStart failed: %v", err)
	}
	if res.Status != "NEED_MFA" || res.Execution != "exec2" {
		t.Fatalf("expected NEED_MFA with exec2, got %+v", res)
	}

	// 第一次发送短信：接口返回业务失败，应返回 error
	if err := CasSendSmsCode("mfaUser"); err == nil || !strings.Contains(err.Error(), "发送过于频繁") {
		t.Fatalf("expected sms error containing 发送过于频繁, got %v", err)
	}

	// 第二次发送短信：成功
	if err := CasSendSmsCode("mfaUser"); err != nil {
		t.Fatalf("expected sms success, got %v", err)
	}

	// 提交错误验证码：失败
	if _, err := CasLoginSubmitMfa(res.Execution, "000000", true, true); err == nil {
		t.Fatalf("expected wrong sms code to fail")
	}

	// 提交正确验证码：成功并初始化代理
	cookie, err := CasLoginSubmitMfa(res.Execution, "654321", true, true)
	if err != nil {
		t.Fatalf("CasLoginSubmitMfa failed: %v", err)
	}
	if !strings.Contains(cookie, "wengine_vpn_ticket=mfaTicket123") {
		t.Fatalf("expected mfaTicket123 in cookie, got %q", cookie)
	}

	stateMu.RLock()
	gotBase := webvpnBase
	gotUser := activeUsername
	gotClient := httpClient
	stateMu.RUnlock()
	if gotBase != srv.URL || gotUser != "mfaUser" || gotClient == nil {
		t.Fatalf("expected proxy & active session initialized after MFA, got base=%q user=%q clientNil=%v", gotBase, gotUser, gotClient == nil)
	}
}

func TestStartProxySyncBindAndPortConflictRecovery(t *testing.T) {
	defer ResetSession()
	defer StopProxy()

	ResetSession()
	// 未 InitProxy 前启动应直接失败
	if err := StartProxy("127.0.0.1:0"); err == nil {
		t.Fatalf("expected StartProxy without InitProxy to fail")
	}

	InitProxy("https://v.guet.edu.cn", "wengine_vpn_ticket=test", "")

	// 预先占用端口
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	busyAddr := ln.Addr().String()

	if err := StartProxy(busyAddr); err == nil {
		ln.Close()
		t.Fatalf("expected StartProxy on occupied port %s to fail synchronously", busyAddr)
	}

	stateMu.RLock()
	srvPtr := serverInstance
	stateMu.RUnlock()
	if srvPtr != nil {
		ln.Close()
		t.Fatalf("expected serverInstance to remain nil after bind failure")
	}

	// 释放端口后应可恢复正常启动与停止
	ln.Close()
	if err := StartProxy(busyAddr); err != nil {
		t.Fatalf("expected StartProxy recovery on %s to succeed, got %v", busyAddr, err)
	}
	if err := StopProxy(); err != nil {
		t.Fatalf("StopProxy failed: %v", err)
	}
}

func TestSessionCallbackNotifications(t *testing.T) {
	defer ResetSession()
	defer SetSessionCallback(nil)

	cb := &mockSessionCallback{}
	SetSessionCallback(cb)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/users/sign_in", http.StatusFound)
		case "/authserver/login":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	InitProxy(srv.URL, "wengine_vpn_ticket=old", "")
	stateMu.Lock()
	activeCasLoginURL = srv.URL + "/authserver/login"
	activeUsername = "cbUser"
	activePassword = "cbPass"
	stateMu.Unlock()

	rotateCookies([]*http.Cookie{{Name: "wengine_vpn_ticket", Value: "rotated1"}})

	cb.mu.Lock()
	cookieCount := len(cb.cookies)
	cb.mu.Unlock()
	if cookieCount == 0 {
		t.Fatalf("expected OnCookieUpdated callback on cookie rotation")
	}

	checkAndMaintainSession()

	cb.mu.Lock()
	expiredCount := len(cb.expired)
	cb.mu.Unlock()
	if expiredCount == 0 {
		t.Fatalf("expected OnSessionExpired callback when heartbeat reconnect fails")
	}
}

func TestCasLoginAutoAppendsServiceAndTokenExchange(t *testing.T) {
	defer ResetSession()
	defer SetSessionCallback(nil)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/https/cas/authserver/login":
			if r.URL.Query().Get("service") != srv.URL+"/login?cas_login=true" {
				t.Errorf("expected service query param %q, got %q", srv.URL+"/login?cas_login=true", r.URL.Query().Get("service"))
			}
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<input type="hidden" id="execution" value="execSso" />`))
				return
			}
			http.Redirect(w, r, "/https/vpn/login?cas_login=true&ticket=ST-12345", http.StatusFound)
		case "/https/vpn/login":
			http.Redirect(w, r, "/https/vpn/wengine-vpn-token-login?token=tok1", http.StatusFound)
		case "/https/vpn/wengine-vpn-token-login":
			http.Redirect(w, r, "/token-login?token=tok1", http.StatusFound)
		case "/token-login":
			http.SetCookie(w, &http.Cookie{Name: "wengine_vpn_ticket", Value: "ticket_sso_ok", Path: "/"})
			http.Redirect(w, r, "/", http.StatusFound)
		case "/":
			c, err := r.Cookie("wengine_vpn_ticket")
			if err != nil || c.Value != "ticket_sso_ok" {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>GUET WebVPN Home</html>`))
		case "/portal":
			// 模拟 /portal 不可用但 / 有效的情况，确保优先探测 /
			http.Redirect(w, r, "/login", http.StatusFound)
		case "/https/cas/authserver/bfp/info":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 传入不带 ?service= 的 casLoginUrl（与 ProxyConfig.kt 一致）
	res, err := CasLoginStart(srv.URL+"/https/cas/authserver/login", "testuser01", "pass123", srv.URL, "", "")
	if err != nil {
		t.Fatalf("expected CasLoginStart to succeed with auto service param, got %v", err)
	}
	if res.Status != "SUCCESS" || !strings.Contains(res.Execution, "wengine_vpn_ticket=ticket_sso_ok") {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestCasLoginMfaJson200FollowsSsoExchange(t *testing.T) {
	defer ResetSession()
	defer SetSessionCallback(nil)

	var mfaVerified bool
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/https/cas/authserver/login":
			if r.Method == http.MethodGet {
				if mfaVerified {
					if r.URL.Query().Get("service") != srv.URL+"/login?cas_login=true" {
						t.Errorf("expected service query param on SSO exchange, got %q", r.URL.Query().Get("service"))
					}
					http.Redirect(w, r, "/https/vpn/login?cas_login=true&ticket=ST-MFA-999", http.StatusFound)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<input type="hidden" id="execution" value="execMfa1" />`))
				return
			}
			http.Redirect(w, r, "/https/cas/authserver/reAuthCheck/reAuthLoginView.do?isMultifactor=true", http.StatusFound)
		case "/https/cas/authserver/reAuthCheck/reAuthLoginView.do":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>MFA view</html>`))
		case "/https/cas/authserver/bfp/info":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case "/https/cas/authserver/reAuthCheck/reAuthSubmit.do":
			_ = r.ParseForm()
			w.Header().Set("Content-Type", "application/json;charset=UTF-8")
			if r.FormValue("dynamicCode") != "123456" {
				_, _ = w.Write([]byte(`{"res":"fail","msg":"验证码错误"}`))
				return
			}
			mfaVerified = true
			// 真实抓包中返回 200 JSON，不直接 Redirect
			_, _ = w.Write([]byte(`{"code":"reAuth_success"}`))
		case "/https/vpn/login":
			http.Redirect(w, r, "/https/vpn/wengine-vpn-token-login?token=mfaTok", http.StatusFound)
		case "/https/vpn/wengine-vpn-token-login":
			http.Redirect(w, r, "/token-login?token=mfaTok", http.StatusFound)
		case "/token-login":
			http.SetCookie(w, &http.Cookie{Name: "wengine_vpn_ticket", Value: "mfa_real_ticket", Path: "/"})
			http.Redirect(w, r, "/", http.StatusFound)
		case "/":
			c, err := r.Cookie("wengine_vpn_ticket")
			if err != nil || c.Value != "mfa_real_ticket" {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>GUET WebVPN Home</html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res, err := CasLoginStart(srv.URL+"/https/cas/authserver/login", "testuser01", "pass123", srv.URL, "", "")
	if err != nil {
		t.Fatalf("CasLoginStart failed: %v", err)
	}
	if res.Status != "NEED_MFA" {
		t.Fatalf("expected NEED_MFA, got %+v", res)
	}

	if _, err := CasLoginSubmitMfa(res.Execution, "000000", true, true); err == nil || !strings.Contains(err.Error(), "验证码错误") {
		t.Fatalf("expected error containing 验证码错误, got %v", err)
	}

	cookie, err := CasLoginSubmitMfa(res.Execution, "123456", true, true)
	if err != nil {
		t.Fatalf("CasLoginSubmitMfa failed: %v", err)
	}
	if !strings.Contains(cookie, "wengine_vpn_ticket=mfa_real_ticket") {
		t.Fatalf("expected mfa_real_ticket in cookie, got %q", cookie)
	}
}

func TestVerifySessionReusesExistingClientConnection(t *testing.T) {
	defer ResetSession()

	var newConnCount atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token-login":
			http.SetCookie(w, &http.Cookie{Name: "wengine_vpn_ticket", Value: "connReuseTicket", Path: "/"})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`ok`))
		case "/":
			c, err := r.Cookie("wengine_vpn_ticket")
			if err != nil || c.Value != "connReuseTicket" {
				http.Redirect(w, r, "/login?logoutByIpChange=true", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<script>var wengine_key = "reusekey12345678";</script>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConnCount.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar failed: %v", err)
	}
	loginClient := &http.Client{
		Transport: newFingerprintTransport(),
		Jar:       jar,
	}

	resp, err := loginClient.Get(srv.URL + "/token-login")
	if err != nil {
		t.Fatalf("initial request failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	verifiedCookie, err := verifySessionWithClient(loginClient, srv.URL, "wengine_vpn_ticket=connReuseTicket", "")
	if err != nil {
		t.Fatalf("verifySessionWithClient failed: %v", err)
	}
	if !strings.Contains(verifiedCookie, "wengine_vpn_ticket=connReuseTicket") {
		t.Fatalf("unexpected verified cookie: %q", verifiedCookie)
	}
	if got := newConnCount.Load(); got != 1 {
		t.Fatalf("expected verifySessionWithClient to reuse the single keep-alive TCP connection, got %d connections", got)
	}
	if enc := EncryptHost("127.0.0.1"); !strings.HasPrefix(enc, "72657573656b65793132333435363738") {
		t.Fatalf("expected extracted AES key prefix, got %s", enc[:32])
	}
}

func TestProcessForwardGetRequestTriggersSelfHeal(t *testing.T) {
	defer ResetSession()

	var healed atomic.Bool
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/http/"):
			c, err := r.Cookie("wengine_vpn_ticket")
			if err != nil || c.Value != "freshTicket" {
				http.Redirect(w, r, "/users/sign_in", http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("internal-ok"))
		case r.URL.Path == "/authserver/login":
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<input type="hidden" id="execution" value="execHeal" />`))
				return
			}
			healed.Store(true)
			http.SetCookie(w, &http.Cookie{Name: "wengine_vpn_ticket", Value: "freshTicket", Path: "/"})
			http.Redirect(w, r, "/", http.StatusFound)
		case r.URL.Path == "/authserver/bfp/info":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case r.URL.Path == "/":
			c, err := r.Cookie("wengine_vpn_ticket")
			if err != nil || c.Value != "freshTicket" {
				http.Redirect(w, r, "/users/sign_in", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>home</html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	InitProxy(srv.URL, "wengine_vpn_ticket=expiredTicket", "")
	stateMu.Lock()
	activeCasLoginURL = srv.URL + "/authserver/login"
	activeUsername = "healUser"
	activePassword = "healPass"
	stateMu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "http://10.1.2.3/data", nil)
	rec := httptest.NewRecorder()
	processForward(rec, req)

	res := rec.Result()
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if !healed.Load() {
		t.Fatalf("expected GET request to trigger silent reconnect")
	}
	if res.StatusCode != http.StatusOK || string(body) != "internal-ok" {
		t.Fatalf("expected 200 internal-ok after self-heal, got %d %q", res.StatusCode, string(body))
	}
}

func TestReconnectSessionDeduplicatesConcurrentCalls(t *testing.T) {
	defer ResetSession()

	var casPostCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/authserver/login":
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<input type="hidden" id="execution" value="execDedup" />`))
				return
			}
			casPostCount.Add(1)
			http.SetCookie(w, &http.Cookie{Name: "wengine_vpn_ticket", Value: "dedupTicket", Path: "/"})
			http.Redirect(w, r, "/", http.StatusFound)
		case "/authserver/bfp/info":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case "/":
			c, err := r.Cookie("wengine_vpn_ticket")
			if err != nil || c.Value != "dedupTicket" {
				http.Redirect(w, r, "/users/sign_in", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>ok</html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	InitProxy(srv.URL, "wengine_vpn_ticket=stale", "")
	stateMu.Lock()
	activeCasLoginURL = srv.URL + "/authserver/login"
	activeUsername = "dedupUser"
	activePassword = "dedupPass"
	stateMu.Unlock()

	const workers = 6
	var wg sync.WaitGroup
	results := make(chan bool, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- reconnectSession()
		}()
	}
	wg.Wait()
	close(results)

	for ok := range results {
		if !ok {
			t.Fatalf("expected all concurrent reconnectSession calls to succeed")
		}
	}
	if got := casPostCount.Load(); got != 1 {
		t.Fatalf("expected CAS login POST to run exactly once across concurrent reconnects, got %d", got)
	}
}

func TestProcessForwardBinaryStreamsAndForwardsAppSetCookie(t *testing.T) {
	defer ResetSession()

	binaryPayload := []byte{0x00, 0xFF, 0x10, 0x20, 'h', 't', 't', 'p', 's', ':', '/', '/'}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "wengine_vpn_ticket", Value: "newGwTicket", Path: "/", Secure: true})
		http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: "appSession123", Path: "/", Secure: true})
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", "12")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(binaryPayload)
	}))
	defer srv.Close()

	InitProxy(srv.URL, "wengine_vpn_ticket=initTicket", "")

	req := httptest.NewRequest(http.MethodGet, "http://10.1.2.3/file.bin", nil)
	rec := httptest.NewRecorder()
	processForward(rec, req)

	res := rec.Result()
	defer res.Body.Close()
	gotBody, _ := io.ReadAll(res.Body)
	if string(gotBody) != string(binaryPayload) {
		t.Fatalf("expected exact binary payload without text rewriting, got status=%d len=%d", res.StatusCode, len(gotBody))
	}

	setCookies := res.Header.Values("Set-Cookie")
	foundAppCookie := false
	for _, sc := range setCookies {
		if strings.Contains(sc, "wengine_vpn_ticket") {
			t.Fatalf("gateway cookie should not be forwarded to client: %s", sc)
		}
		if strings.Contains(sc, "JSESSIONID=appSession123") {
			foundAppCookie = true
			if strings.Contains(strings.ToLower(sc), "secure") {
				t.Fatalf("expected Secure attribute stripped for HTTP proxy: %s", sc)
			}
		}
	}
	if !foundAppCookie {
		t.Fatalf("expected inner app Set-Cookie JSESSIONID to be forwarded, got %v", setCookies)
	}
	if strings.Contains(GetCookie(), "JSESSIONID") {
		t.Fatalf("inner app cookie should not pollute global webvpnCookie: %s", GetCookie())
	}
}

func TestLocalSecureCryptoInvalidInput(t *testing.T) {
	key := []byte("mysecretkey12345")
	if _, err := LocalSecureDecrypt("not-valid-base64!!!", key); err == nil {
		t.Fatalf("expected base64 error")
	}
	if _, err := LocalSecureDecrypt("YWJjZA==", key); err == nil {
		t.Fatalf("expected short/non-block-aligned ciphertext error")
	}
	if _, err := PKCS7UnPadding([]byte{1, 2, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 99}); err == nil {
		t.Fatalf("expected invalid padding length error")
	}
	if _, err := PKCS7UnPadding([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 9, 2}); err == nil {
		t.Fatalf("expected inconsistent padding byte error")
	}
}

type failingReadCloser struct {
	err error
}

func (f *failingReadCloser) Read(_ []byte) (int, error) {
	return 0, f.err
}

func (f *failingReadCloser) Close() error {
	return nil
}

func TestProcessForwardContextCancelReadErrorAndStreamingLimits(t *testing.T) {
	defer ResetSession()

	origBodyLimit := retryBodyCacheLimit
	origTextLimit := textRewriteMaxSize
	retryBodyCacheLimit = 16
	textRewriteMaxSize = 32
	defer func() {
		retryBodyCacheLimit = origBodyLimit
		textRewriteMaxSize = origTextLimit
	}()

	var upstreamHits atomic.Int32
	var gotStreamContentLength atomic.Int64
	upstreamCancelled := make(chan struct{}, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch {
		case strings.HasSuffix(r.URL.Path, "/slow"):
			select {
			case <-r.Context().Done():
				select {
				case upstreamCancelled <- struct{}{}:
				default:
				}
			case <-time.After(3 * time.Second):
				w.WriteHeader(http.StatusOK)
			}
		case strings.HasSuffix(r.URL.Path, "/upload"):
			gotStreamContentLength.Store(r.ContentLength)
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		case strings.HasSuffix(r.URL.Path, "/bigtext"):
			w.Header().Set("Content-Type", "text/html")
			payload := strings.Repeat("https://example.com/", 4) // > 32 bytes
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(payload))
		case strings.HasSuffix(r.URL.Path, "/smalltext"):
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`https://cas.guet.edu.cn/ok`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	InitProxy(srv.URL, "wengine_vpn_ticket=test", "")

	t.Run("context_cancel_aborts_upstream", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		req := httptest.NewRequest(http.MethodGet, "http://10.1.2.3/slow", nil).WithContext(ctx)
		rec := httptest.NewRecorder()
		processForward(rec, req)

		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 on cancelled context, got %d", rec.Code)
		}
		select {
		case <-upstreamCancelled:
		case <-time.After(1 * time.Second):
			t.Fatalf("expected upstream request context to cancel promptly")
		}
	})

	t.Run("read_error_aborts_without_forwarding", func(t *testing.T) {
		beforeHits := upstreamHits.Load()
		req := httptest.NewRequest(http.MethodPost, "http://10.1.2.3/upload", nil)
		req.Body = &failingReadCloser{err: errors.New("read failed")}
		req.ContentLength = 10
		rec := httptest.NewRecorder()
		processForward(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on request body read error, got %d", rec.Code)
		}
		if upstreamHits.Load() != beforeHits {
			t.Fatalf("expected failing request body not to reach upstream")
		}
	})

	t.Run("large_upload_preserves_content_length", func(t *testing.T) {
		largeBody := bytes.Repeat([]byte("A"), 64) // > retryBodyCacheLimit (16)
		req := httptest.NewRequest(http.MethodPost, "http://10.1.2.3/upload", bytes.NewReader(largeBody))
		rec := httptest.NewRecorder()
		processForward(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if got := gotStreamContentLength.Load(); got != 64 {
			t.Fatalf("expected preserved Content-Length 64, got %d", got)
		}
		if rec.Body.Len() != 64 {
			t.Fatalf("expected echoed body length 64, got %d", rec.Body.Len())
		}
	})

	t.Run("large_text_streams_untouched_while_small_rewrites", func(t *testing.T) {
		bigReq := httptest.NewRequest(http.MethodGet, "http://10.1.2.3/bigtext", nil)
		bigRec := httptest.NewRecorder()
		processForward(bigRec, bigReq)
		expectedBig := strings.Repeat("https://example.com/", 4)
		if bigRec.Body.String() != expectedBig {
			t.Fatalf("expected large text untouched, got %q", bigRec.Body.String())
		}

		smallReq := httptest.NewRequest(http.MethodGet, "http://10.1.2.3/smalltext", nil)
		smallRec := httptest.NewRecorder()
		processForward(smallRec, smallReq)
		if smallRec.Body.String() != "http://cas.guet.edu.cn/ok" {
			t.Fatalf("expected small text rewritten to http, got %q", smallRec.Body.String())
		}
	})
}

func TestStartStopProxyRestartDoesNotKillNewHeartbeat(t *testing.T) {
	defer ResetSession()
	defer StopProxy()

	InitProxy("https://v.guet.edu.cn", "wengine_vpn_ticket=test", "")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()

	if err := StartProxy(addr); err != nil {
		t.Fatalf("first StartProxy failed: %v", err)
	}
	if err := StopProxy(); err != nil {
		t.Fatalf("first StopProxy failed: %v", err)
	}
	if err := StartProxy(addr); err != nil {
		t.Fatalf("second StartProxy failed: %v", err)
	}

	time.Sleep(50 * time.Millisecond)
	stateMu.RLock()
	ctx := proxyCtx
	stateMu.RUnlock()
	if ctx == nil {
		t.Fatalf("expected new proxyCtx to remain active after restart")
	}
	select {
	case <-ctx.Done():
		t.Fatalf("expected new proxyCtx not to be cancelled by old Serve goroutine")
	default:
	}

	if err := StopProxy(); err != nil {
		t.Fatalf("second StopProxy failed: %v", err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(1 * time.Second):
		t.Fatalf("expected proxyCtx to cancel after StopProxy")
	}
}

func TestReconnectSessionSkipsRedundantLoginAndGuardsSessionGen(t *testing.T) {
	defer ResetSession()
	defer SetSessionCallback(nil)

	var casGetCount atomic.Int32
	enterCas := make(chan struct{}, 1)
	releaseCas := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/authserver/login":
			casGetCount.Add(1)
			select {
			case enterCas <- struct{}{}:
			default:
			}
			<-releaseCas
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<input type="hidden" id="execution" value="exec1" />`))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "wengine_vpn_ticket", Value: "staleReconnectTicket", Path: "/"})
			http.Redirect(w, r, "/", http.StatusFound)
		case "/authserver/bfp/info":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case "/":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>ok</html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	InitProxy(srv.URL, "wengine_vpn_ticket=freshNow", "")
	stateMu.RLock()
	gen := sessionGen
	stateMu.RUnlock()

	// 当已知 cookie 已不同于传入的 failedCookie 时，应直接跳过重连
	if ok := reconnectSessionWithState("wengine_vpn_ticket=oldCookie", gen); !ok {
		t.Fatalf("expected reconnectSessionWithState to succeed without CAS request when cookie already rotated")
	}
	if casGetCount.Load() != 0 {
		t.Fatalf("expected 0 CAS calls when cookie already refreshed, got %d", casGetCount.Load())
	}

	// 验证后台重连期间若 ResetSession 切换了代际，旧重连结果不得污染新会话
	stateMu.Lock()
	activeCasLoginURL = srv.URL + "/authserver/login"
	activeUsername = "oldUser"
	activePassword = "oldPass"
	stateMu.Unlock()

	cb := &mockSessionCallback{}
	SetSessionCallback(cb)

	done := make(chan bool, 1)
	go func() {
		done <- reconnectSessionWithState("wengine_vpn_ticket=freshNow", gen)
	}()

	select {
	case <-enterCas:
	case <-time.After(2 * time.Second):
		close(releaseCas)
		t.Fatalf("timed out waiting for CAS login start")
	}

	// 在旧账号重连返回前重置会话
	ResetSession()
	close(releaseCas)

	if ok := <-done; ok {
		t.Fatalf("expected stale reconnect after ResetSession to return false")
	}
	if GetCookie() != "" {
		t.Fatalf("expected GetCookie to remain empty after ResetSession, got %q", GetCookie())
	}
	cb.mu.Lock()
	cookieUpdates := len(cb.cookies)
	cb.mu.Unlock()
	if cookieUpdates != 0 {
		t.Fatalf("expected 0 OnCookieUpdated callbacks for stale session, got %d", cookieUpdates)
	}
}

func TestConnectTunnelExternalHttpsHalfCloseLoopbackBlockAndStopClose(t *testing.T) {
	defer ResetSession()
	defer StopProxy()

	InitProxy("https://v.guet.edu.cn", "wengine_vpn_ticket=test", "")
	stateMu.Lock()
	activeCasLoginURL = "https://cas.guet.edu.cn/authserver/login"
	stateMu.Unlock()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	proxyAddr := ln.Addr().String()
	ln.Close()

	if err := StartProxy(proxyAddr); err != nil {
		t.Fatalf("StartProxy failed: %v", err)
	}

	sendConnect := func(target string) (net.Conn, *bufio.Reader, string) {
		conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy failed: %v", err)
		}
		_, err = conn.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"))
		if err != nil {
			t.Fatalf("write CONNECT failed: %v", err)
		}
		br := bufio.NewReader(conn)
		statusLine, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read CONNECT status failed: %v", err)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		return conn, br, statusLine
	}

	// 1. 网关及 CAS 域名（忽略大小写）返回 502
	for _, host := range []string{"v.guet.edu.cn:443", "CAS.GUET.EDU.CN:443"} {
		c, _, status := sendConnect(host)
		c.Close()
		if !strings.Contains(status, "502") {
			t.Fatalf("expected 502 for gateway/CAS %s, got %q", host, status)
		}
	}

	// 2. 默认拦截回环地址返回 403
	for _, host := range []string{"127.0.0.1:443", "localhost:443"} {
		c, _, status := sendConnect(host)
		c.Close()
		if !strings.Contains(status, "403") {
			t.Fatalf("expected 403 for loopback %s, got %q", host, status)
		}
	}

	// 3. 外部 HTTPS CONNECT 盲转发应支持 TCP 半关闭不截断响应
	allowLoopbackConnectForTest = true
	defer func() { allowLoopbackConnectForTest = false }()

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen failed: %v", err)
	}
	defer echoLn.Close()

	go func() {
		conn, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reqData, _ := io.ReadAll(conn)
		if string(reqData) == "ping" {
			time.Sleep(30 * time.Millisecond)
			_, _ = conn.Write([]byte("pong-complete"))
		}
	}()

	c, br, status := sendConnect(echoLn.Addr().String())
	if !strings.Contains(status, "200") {
		c.Close()
		t.Fatalf("expected 200 Connection Established, got %q", status)
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		c.Close()
		t.Fatalf("write tunnel payload failed: %v", err)
	}
	if tcpConn, ok := c.(*net.TCPConn); ok {
		_ = tcpConn.CloseWrite()
	}
	gotResp, err := io.ReadAll(br)
	c.Close()
	if err != nil || string(gotResp) != "pong-complete" {
		t.Fatalf("expected full pong-complete after half-close, got %q (err=%v)", string(gotResp), err)
	}

	// 4. StopProxy 应立即关闭活跃的 hijacked CONNECT 隧道
	idleLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("idle listen failed: %v", err)
	}
	defer idleLn.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := idleLn.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	idleClient, idleBr, idleStatus := sendConnect(idleLn.Addr().String())
	defer idleClient.Close()
	if !strings.Contains(idleStatus, "200") {
		t.Fatalf("expected 200 for idle tunnel, got %q", idleStatus)
	}
	serverPeer := <-accepted
	defer serverPeer.Close()

	readErrCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, err := idleBr.Read(buf)
		readErrCh <- err
	}()

	if err := StopProxy(); err != nil {
		t.Fatalf("StopProxy failed: %v", err)
	}
	select {
	case err := <-readErrCh:
		if err == nil {
			t.Fatalf("expected tunnel read to fail/EOF after StopProxy")
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("expected StopProxy to close active hijacked CONNECT tunnel promptly")
	}
}

func TestFingerprintTransportHandshakeRespectsContextCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	stopPeer := make(chan struct{})
	doneAccept := make(chan struct{})
	go func() {
		defer close(doneAccept)
		conn, err := ln.Accept()
		if err == nil {
			defer conn.Close()
			<-stopPeer
		}
	}()

	tr := newFingerprintTransport().(*http.Transport)
	defer tr.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err = tr.DialTLSContext(ctx, "tcp", ln.Addr().String())
	elapsed := time.Since(start)
	close(stopPeer)
	if err == nil {
		t.Fatalf("expected DialTLSContext to fail on stalled TLS handshake")
	}
	if elapsed > 1*time.Second {
		t.Fatalf("expected DialTLSContext to abort near 150ms, took %v", elapsed)
	}
	<-doneAccept
}

func TestReconnectSessionCrossAccountDoesNotKickNewAccount(t *testing.T) {
	defer ResetSession()
	defer SetSessionCallback(nil)

	enterUserA := make(chan struct{}, 1)
	releaseUserA := make(chan struct{})
	var userBReconnected atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/authserver/login":
			if r.Method == http.MethodGet {
				stateMu.RLock()
				u := activeUsername
				stateMu.RUnlock()
				if u == "userA" {
					select {
					case enterUserA <- struct{}{}:
					default:
					}
					<-releaseUserA
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<input type="hidden" id="execution" value="execCross" />`))
				return
			}
			_ = r.ParseForm()
			if r.FormValue("username") == "userB" {
				userBReconnected.Store(true)
				http.SetCookie(w, &http.Cookie{Name: "wengine_vpn_ticket", Value: "ticketB_fresh", Path: "/"})
			} else {
				http.SetCookie(w, &http.Cookie{Name: "wengine_vpn_ticket", Value: "ticketA_fresh", Path: "/"})
			}
			http.Redirect(w, r, "/", http.StatusFound)
		case "/authserver/bfp/info":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case "/":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>ok</html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 1. 账号 A 发起慢速重连
	InitProxy(srv.URL, "wengine_vpn_ticket=ticketA_expired", "")
	stateMu.Lock()
	activeCasLoginURL = srv.URL + "/authserver/login"
	activeUsername = "userA"
	activePassword = "passA"
	genA := sessionGen
	stateMu.Unlock()

	doneA := make(chan bool, 1)
	go func() {
		doneA <- reconnectSessionWithState("wengine_vpn_ticket=ticketA_expired", genA)
	}()

	select {
	case <-enterUserA:
	case <-time.After(2 * time.Second):
		close(releaseUserA)
		t.Fatalf("timed out waiting for userA CAS GET")
	}

	// 2. 在 A 重连尚未完成时切换到账号 B
	commitActiveSession(srv.URL, srv.URL+"/authserver/login", "userB", "passB", "wengine_vpn_ticket=ticketB_expired", "")
	stateMu.RLock()
	genB := sessionGen
	stateMu.RUnlock()

	// 3. 账号 B 并发触发重连，随后放行账号 A
	doneB := make(chan bool, 1)
	go func() {
		doneB <- reconnectSessionWithState("wengine_vpn_ticket=ticketB_expired", genB)
	}()

	time.Sleep(30 * time.Millisecond)
	close(releaseUserA)

	if okA := <-doneA; okA {
		t.Fatalf("expected stale userA reconnect to return false")
	}
	if okB := <-doneB; !okB {
		t.Fatalf("expected userB reconnect not to inherit userA failure and succeed")
	}
	if !userBReconnected.Load() {
		t.Fatalf("expected userB to execute its own CAS login")
	}
	if !strings.Contains(GetCookie(), "wengine_vpn_ticket=ticketB_fresh") {
		t.Fatalf("expected userB fresh ticket in cookie, got %q", GetCookie())
	}
}

func TestCasLoginStartStaleAttemptDoesNotOverwriteActiveSession(t *testing.T) {
	defer ResetSession()

	enterA := make(chan struct{}, 1)
	releaseA := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/authserver/login":
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<input type="hidden" id="execution" value="execStale" />`))
				return
			}
			_ = r.ParseForm()
			if r.FormValue("username") == "userA" {
				select {
				case enterA <- struct{}{}:
				default:
				}
				<-releaseA
				http.SetCookie(w, &http.Cookie{Name: "wengine_vpn_ticket", Value: "ticketA_stale", Path: "/"})
			} else {
				http.SetCookie(w, &http.Cookie{Name: "wengine_vpn_ticket", Value: "ticketB_active", Path: "/"})
			}
			http.Redirect(w, r, "/", http.StatusFound)
		case "/authserver/bfp/info":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case "/":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>ok</html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	errCh := make(chan error, 1)
	go func() {
		_, err := CasLoginStart(srv.URL+"/authserver/login", "userA", "passA", srv.URL, "", "")
		errCh <- err
	}()

	select {
	case <-enterA:
	case <-time.After(2 * time.Second):
		close(releaseA)
		t.Fatalf("timed out waiting for userA POST")
	}

	// 取消旧登录并切换到账号 B
	ResetSession()
	if _, err := CasLoginStart(srv.URL+"/authserver/login", "userB", "passB", srv.URL, "", ""); err != nil {
		close(releaseA)
		t.Fatalf("userB CasLoginStart failed: %v", err)
	}

	close(releaseA)
	if err := <-errCh; err == nil {
		t.Fatalf("expected stale userA CasLoginStart to return error")
	}
	if !strings.Contains(GetCookie(), "wengine_vpn_ticket=ticketB_active") {
		t.Fatalf("expected active cookie to stay ticketB_active, got %q", GetCookie())
	}
}

func TestConnectTunnelRejectsEmptyHostAndTrailingDotLocalhost(t *testing.T) {
	defer ResetSession()
	defer StopProxy()

	InitProxy("https://v.guet.edu.cn", "wengine_vpn_ticket=test", "")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	proxyAddr := ln.Addr().String()
	ln.Close()

	if err := StartProxy(proxyAddr); err != nil {
		t.Fatalf("StartProxy failed: %v", err)
	}

	sendRawConnect := func(target string) string {
		conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy failed: %v", err)
		}
		defer conn.Close()
		_, err = conn.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"))
		if err != nil {
			t.Fatalf("write CONNECT failed: %v", err)
		}
		br := bufio.NewReader(conn)
		statusLine, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read status failed: %v", err)
		}
		return statusLine
	}

	if status := sendRawConnect(":443"); !strings.Contains(status, "400") {
		t.Fatalf("expected 400 Bad Request for empty host CONNECT :443, got %q", status)
	}
	if status := sendRawConnect("localhost.:443"); !strings.Contains(status, "403") {
		t.Fatalf("expected 403 Forbidden for trailing-dot localhost.:443, got %q", status)
	}
	if status := sendRawConnect("sub.localhost:443"); !strings.Contains(status, "403") {
		t.Fatalf("expected 403 Forbidden for sub.localhost:443, got %q", status)
	}
}

func TestHeartbeatAbortsInFlightProbeOnStopProxy(t *testing.T) {
	defer ResetSession()
	defer SetSessionCallback(nil)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
			http.Redirect(w, r, "/users/sign_in", http.StatusFound)
		}
	}))
	defer srv.Close()

	InitProxy(srv.URL, "wengine_vpn_ticket=test", "")
	cb := &mockSessionCallback{}
	SetSessionCallback(cb)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(60 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	checkAndMaintainSessionWithContext(ctx)
	elapsed := time.Since(start)
	if elapsed > 1*time.Second {
		t.Fatalf("expected heartbeat probe to abort promptly on cancel, took %v", elapsed)
	}
	cb.mu.Lock()
	expiredCount := len(cb.expired)
	cb.mu.Unlock()
	if expiredCount != 0 {
		t.Fatalf("expected 0 OnSessionExpired callbacks when proxy stops, got %d", expiredCount)
	}
}

func TestProcessForwardTextReadErrorDoesNotLeakUpstreamHeaders(t *testing.T) {
	defer ResetSession()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		_, _ = http.ReadRequest(br)
		// 声明 Content-Length: 100 并发送敏感上游头，但只写 5 字节即强制断连触发读体失败
		_, _ = conn.Write([]byte(
			"HTTP/1.1 200 OK\r\n" +
				"Content-Type: text/html\r\n" +
				"Content-Length: 100\r\n" +
				"Set-Cookie: JSESSIONID=shouldNotLeak\r\n" +
				"Location: /secret\r\n" +
				"X-Upstream: leaked\r\n\r\n" +
				"hello",
		))
	}()

	InitProxy("http://"+ln.Addr().String(), "wengine_vpn_ticket=test", "")
	req := httptest.NewRequest(http.MethodGet, "http://10.1.2.3/page", nil)
	rec := httptest.NewRecorder()
	processForward(rec, req)

	res := rec.Result()
	defer res.Body.Close()
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway on truncated text body, got %d", res.StatusCode)
	}
	if len(res.Header.Values("Set-Cookie")) != 0 {
		t.Fatalf("expected no leaked Set-Cookie header on 502, got %v", res.Header.Values("Set-Cookie"))
	}
	if res.Header.Get("Location") != "" || res.Header.Get("X-Upstream") != "" {
		t.Fatalf("expected no leaked upstream headers on 502, got %v", res.Header)
	}
}

func TestProcessForwardLargeUploadExpiredTriggersBackgroundSelfHeal(t *testing.T) {
	defer ResetSession()

	origBodyLimit := retryBodyCacheLimit
	retryBodyCacheLimit = 16
	defer func() { retryBodyCacheLimit = origBodyLimit }()

	healedDone := make(chan struct{})
	var healOnce sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/http/"):
			_, _ = io.Copy(io.Discard, r.Body)
			http.Redirect(w, r, "/users/sign_in", http.StatusFound)
		case r.URL.Path == "/authserver/login":
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<input type="hidden" id="execution" value="execBig" />`))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "wengine_vpn_ticket", Value: "bigUploadFreshTicket", Path: "/"})
			http.Redirect(w, r, "/", http.StatusFound)
		case r.URL.Path == "/authserver/bfp/info":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case r.URL.Path == "/":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>ok</html>`))
			healOnce.Do(func() { close(healedDone) })
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	InitProxy(srv.URL, "wengine_vpn_ticket=expiredTicket", "")
	stateMu.Lock()
	activeCasLoginURL = srv.URL + "/authserver/login"
	activeUsername = "bigUser"
	activePassword = "bigPass"
	stateMu.Unlock()

	largeBody := bytes.Repeat([]byte("X"), 64) // > retryBodyCacheLimit (16)
	req := httptest.NewRequest(http.MethodPost, "http://10.1.2.3/upload", bytes.NewReader(largeBody))
	rec := httptest.NewRecorder()
	processForward(rec, req)

	select {
	case <-healedDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected oversized expired upload to trigger background self-heal")
	}

	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(GetCookie(), "wengine_vpn_ticket=bigUploadFreshTicket") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected GetCookie to refresh to bigUploadFreshTicket, got %q", GetCookie())
}

func TestDialConsistentIPv4FirstTransientDNSRetryAndErrorPreservation(t *testing.T) {
	origLookup := lookupIPAddrFunc
	origDial := dialRawContextFunc
	origDelay := dnsRetryBaseDelay
	dnsRetryBaseDelay = 10 * time.Millisecond
	defer func() {
		lookupIPAddrFunc = origLookup
		dialRawContextFunc = origDial
		dnsRetryBaseDelay = origDelay
	}()

	t.Run("dual_stack_prefers_ipv4_without_touching_ipv6", func(t *testing.T) {
		var dialed []string
		lookupIPAddrFunc = func(ctx context.Context, host string) ([]net.IPAddr, error) {
			return []net.IPAddr{
				{IP: net.ParseIP("2001:250:3402:1::75")},
				{IP: net.ParseIP("202.103.243.105")},
				{IP: net.ParseIP("202.103.243.105")},
			}, nil
		}
		dialRawContextFunc = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
			dialed = append(dialed, network+"|"+addr)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}

		conn, err := dialConsistent(context.Background(), "tcp", "v.guet.edu.cn:443")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		_ = conn.Close()

		if len(dialed) != 1 || dialed[0] != "tcp4|202.103.243.105:443" {
			t.Fatalf("expected single tcp4 dial first, got %v", dialed)
		}
	})

	t.Run("transient_dns_failure_retries_and_succeeds", func(t *testing.T) {
		var attempts atomic.Int32
		lookupIPAddrFunc = func(ctx context.Context, host string) ([]net.IPAddr, error) {
			if attempts.Add(1) == 1 {
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			}
			return []net.IPAddr{{IP: net.ParseIP("202.103.243.105")}}, nil
		}
		dialRawContextFunc = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}

		conn, err := dialConsistent(context.Background(), "tcp", "v.guet.edu.cn:443")
		if err != nil {
			t.Fatalf("expected transient DNS retry to succeed, got %v", err)
		}
		_ = conn.Close()
		if attempts.Load() != 2 {
			t.Fatalf("expected 2 DNS lookup attempts, got %d", attempts.Load())
		}
	})

	t.Run("ipv4_only_failure_preserves_tcp4_error_without_tcp6_masking", func(t *testing.T) {
		var dialed []string
		lookupIPAddrFunc = func(ctx context.Context, host string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("202.103.243.105")}}, nil
		}
		dialRawContextFunc = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
			dialed = append(dialed, network+"|"+addr)
			return nil, errors.New("tcp4 i/o timeout")
		}

		_, err := dialConsistent(context.Background(), "tcp", "v.guet.edu.cn:443")
		if err == nil || !strings.Contains(err.Error(), "tcp4 i/o timeout") {
			t.Fatalf("expected original tcp4 error, got %v", err)
		}
		if strings.Contains(err.Error(), "tcp6") || len(dialed) != 1 {
			t.Fatalf("expected no tcp6 dial when no v6 addr resolved, dialed=%v err=%v", dialed, err)
		}
	})

	t.Run("dual_stack_v4_fail_falls_back_to_v6_and_preserves_both_errors", func(t *testing.T) {
		var dialed []string
		lookupIPAddrFunc = func(ctx context.Context, host string) ([]net.IPAddr, error) {
			return []net.IPAddr{
				{IP: net.ParseIP("202.103.243.105")},
				{IP: net.ParseIP("2001:250:3402:1::75")},
			}, nil
		}
		dialRawContextFunc = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
			dialed = append(dialed, network+"|"+addr)
			if network == "tcp4" {
				return nil, errors.New("v4 refused")
			}
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}

		conn, err := dialConsistent(context.Background(), "tcp", "v.guet.edu.cn:443")
		if err != nil {
			t.Fatalf("expected fallback to tcp6 to succeed, got %v", err)
		}
		_ = conn.Close()
		if len(dialed) != 2 || dialed[1] != "tcp6|[2001:250:3402:1::75]:443" {
			t.Fatalf("expected v4 then v6 dial, got %v", dialed)
		}

		dialRawContextFunc = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
			if network == "tcp4" {
				return nil, errors.New("v4 timeout")
			}
			return nil, errors.New("v6 unreachable")
		}
		_, err = dialConsistent(context.Background(), "tcp", "v.guet.edu.cn:443")
		if err == nil || !strings.Contains(err.Error(), "v4 timeout") || !strings.Contains(err.Error(), "v6 unreachable") {
			t.Fatalf("expected combined tcp4/tcp6 error, got %v", err)
		}
	})

	t.Run("context_cancel_aborts_dns_retry_promptly", func(t *testing.T) {
		dnsRetryBaseDelay = 2 * time.Second
		defer func() { dnsRetryBaseDelay = 10 * time.Millisecond }()

		lookupIPAddrFunc = func(ctx context.Context, host string) ([]net.IPAddr, error) {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}

		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()

		start := time.Now()
		_, err := dialConsistent(ctx, "tcp", "v.guet.edu.cn:443")
		elapsed := time.Since(start)
		if err == nil {
			t.Fatalf("expected context cancel error")
		}
		if elapsed > 1*time.Second {
			t.Fatalf("expected DNS retry to abort promptly on cancel, took %v", elapsed)
		}
	})
}



