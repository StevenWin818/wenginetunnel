package webvpncore

import (
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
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



