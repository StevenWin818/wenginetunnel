package webvpncore

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

// 待确认的 MFA 会话管理状态（受 stateMu 保护，认证未完成前不会写入已激活会话）
var (
	mfaClient      *http.Client
	mfaCasLoginURL string
	mfaBaseURL     string
	mfaUsername    string
	mfaPassword    string
	mfaUserAgent   string
)

type inputRegexPair struct {
	fwd *regexp.Regexp
	rev *regexp.Regexp
}

var inputRegexCache sync.Map

// 快速从 HTML 输入标签中解析指定 ID 或 Name 的 value 属性（按 target 缓存编译后的正则）
func FindInputValueByID(html, target string) string {
	var pair inputRegexPair
	if cached, ok := inputRegexCache.Load(target); ok {
		pair = cached.(inputRegexPair)
	} else {
		q := regexp.QuoteMeta(target)
		pair = inputRegexPair{
			fwd: regexp.MustCompile(`(?i)<input[^>]*(?:id|name)=["']?` + q + `["']?[^>]*value=["']?([^"' >]+)["']?`),
			rev: regexp.MustCompile(`(?i)<input[^>]*value=["']?([^"' >]+)["']?[^>]*(?:id|name)=["']?` + q + `["']?`),
		}
		inputRegexCache.Store(target, pair)
	}
	if matches := pair.fwd.FindStringSubmatch(html); len(matches) > 1 {
		return matches[1]
	}
	if matchesRev := pair.rev.FindStringSubmatch(html); len(matchesRev) > 1 {
		return matchesRev[1]
	}
	return ""
}

func newCasHttpClient(jar http.CookieJar, timeout time.Duration) *http.Client {
	return &http.Client{
		Transport: newFingerprintTransport(),
		Jar:       jar,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return nil
		},
	}
}

func setBrowserHeaders(req *http.Request, ua string, isFormPost bool) {
	if ua == "" {
		ua = defaultUserAgent
	}
	if isFormPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req.Header.Set("Upgrade-Insecure-Requests", "1")
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
}

func drainAndClose(rc io.ReadCloser, limit int64) {
	if rc == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(rc, limit))
	_ = rc.Close()
}

// 可测的网络解析与拨号钩子（生产使用标准库默认实现，单元测试可临时替换）
var (
	lookupIPAddrFunc = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return net.DefaultResolver.LookupIPAddr(ctx, host)
	}
	dialRawContextFunc = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
		d := net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
		return d.DialContext(ctx, network, addr)
	}
	dnsRetryBaseDelay = 250 * time.Millisecond
)

func lookupIPAddrsWithRetry(ctx context.Context, host string) ([]net.IPAddr, error) {
	const maxAttempts = 3
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, ctx.Err()
		}
		if attempt > 0 {
			backoff := dnsRetryBaseDelay * time.Duration(attempt)
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				if lastErr != nil {
					return nil, lastErr
				}
				return nil, ctx.Err()
			}
		}

		lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addrs, err := lookupIPAddrFunc(lookupCtx, host)
		cancel()
		if err == nil {
			return addrs, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

func dialIPAddrs(ctx context.Context, network string, addrs []net.IPAddr, port string, timeout time.Duration) (net.Conn, error) {
	var lastErr error
	for _, ipAddr := range addrs {
		if ctx.Err() != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, ctx.Err()
		}
		target := net.JoinHostPort(ipAddr.String(), port)
		conn, err := dialRawContextFunc(ctx, network, target, timeout)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// dialConsistent 统一按固定协议族建立 TCP 连接。
// 对于双栈域名优先使用 IPv4（仅在存在真实 IPv6 记录且 IPv4 不可达时回退 IPv6），避免 Happy Eyeballs 竞速导致客户端 IP 在请求间切换，
// 从而触发 WebVPN 网关的 logoutByIpChange 风控；同时对 Android 偶发短暂 DNS 失败做重试并保留真实 IPv4 错误。
func dialConsistent(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return dialRawContextFunc(ctx, network, addr, 10*time.Second)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			return dialRawContextFunc(ctx, "tcp6", addr, 10*time.Second)
		}
		return dialRawContextFunc(ctx, "tcp4", addr, 10*time.Second)
	}

	addrs, err := lookupIPAddrsWithRetry(ctx, host)
	if err != nil {
		return nil, err
	}

	allowV4 := network != "tcp6"
	allowV6 := network != "tcp4"
	var v4Addrs, v6Addrs []net.IPAddr
	seen := make(map[string]struct{}, len(addrs))
	for _, a := range addrs {
		if a.IP == nil {
			continue
		}
		key := a.String()
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		if a.IP.To4() != nil {
			if allowV4 {
				v4Addrs = append(v4Addrs, a)
			}
		} else if allowV6 {
			v6Addrs = append(v6Addrs, a)
		}
	}

	if len(v4Addrs) == 0 && len(v6Addrs) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}

	var err4, err6 error
	if len(v4Addrs) > 0 {
		v4Timeout := 8 * time.Second
		if len(v6Addrs) > 0 {
			v4Timeout = 5 * time.Second
		}
		conn, err := dialIPAddrs(ctx, "tcp4", v4Addrs, port, v4Timeout)
		if err == nil {
			return conn, nil
		}
		err4 = err
	}

	if len(v6Addrs) > 0 && ctx.Err() == nil {
		conn, err := dialIPAddrs(ctx, "tcp6", v6Addrs, port, 8*time.Second)
		if err == nil {
			return conn, nil
		}
		err6 = err
	}

	if err4 != nil && err6 != nil {
		return nil, fmt.Errorf("dial %s: tcp4=%v; tcp6=%w", addr, err4, err6)
	}
	if err4 != nil {
		return nil, err4
	}
	return nil, err6
}

// 创建一个 HTTPTransport，模拟 Chrome 的 TLS 指纹并锁定连接协议族
func newFingerprintTransport() http.RoundTripper {
	tr := &http.Transport{
		DialContext:           dialConsistent,
		MaxIdleConns:          20,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}

	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		tcpConn, err := dialConsistent(ctx, network, addr)
		if err != nil {
			return nil, err
		}

		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}

		uTlsConn := utls.UClient(tcpConn, &utls.Config{ServerName: host}, utls.HelloChrome_Auto)

		// 保持 JA3 指纹不变
		if err := uTlsConn.BuildHandshakeState(); err == nil {
			for _, ext := range uTlsConn.Extensions {
				if alpn, ok := ext.(*utls.ALPNExtension); ok {
					alpn.AlpnProtocols = []string{"http/1.1"}
					break
				}
			}
		}

		err = uTlsConn.HandshakeContext(ctx)
		if err != nil {
			tcpConn.Close()
			return nil, fmt.Errorf("uTLS handshake failed: %w", err)
		}

		return uTlsConn, nil
	}

	return tr
}

func closeClientIdleConnections(client *http.Client) {
	if client != nil {
		client.CloseIdleConnections()
	}
}

// 根据用户名生成唯一的 32 位大写 MD5 浏览器设备指纹
func getBrowserFingerprint(username string) string {
	h := md5.New()
	h.Write([]byte(username + "_guet_device_fingerprint"))
	return strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
}

// 模拟网页 JS 异步向服务器发送并关联浏览器设备指纹（BFP）
func sendBrowserFingerprint(client *http.Client, loginURL string, username string, ua string) {
	if ua == "" {
		ua = defaultUserAgent
	}
	baseAuthPath := strings.Split(loginURL, "/login")[0]
	bfp := getBrowserFingerprint(username)
	timestamp := time.Now().UnixNano() / int64(time.Millisecond)

	// 从 loginURL 自动检测并提取 vpn-xxxx 网关代理参数
	var vpnParam string
	parsed, err := url.Parse(loginURL)
	if err == nil {
		for k := range parsed.Query() {
			if strings.HasPrefix(k, "vpn-") {
				vpnParam = k
				break
			}
		}
	}

	// 拼接并向 /bfp/info 投递指纹以绑定 session
	bfpURL := fmt.Sprintf("%s/bfp/info?bfp=%s&_=%d", baseAuthPath, bfp, timestamp)
	if vpnParam != "" {
		bfpURL = fmt.Sprintf("%s/bfp/info?%s&bfp=%s&_=%d", baseAuthPath, vpnParam, bfp, timestamp)
	}

	fmt.Printf("[BFP] 发送浏览器设备指纹关联请求: %s\n", bfpURL)

	req, err := http.NewRequest("GET", bfpURL, nil)
	if err != nil {
		return
	}

	// 配置与全量登录完全一致的 HTTP Header
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "application/json, text/javascript, */*; q=0.01")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Referer", loginURL)

	resp, err := client.Do(req)
	if err == nil {
		drainAndClose(resp.Body, 16*1024)
		fmt.Printf("[BFP] 浏览器设备指纹发送成功，状态码: %d\n", resp.StatusCode)
	} else {
		fmt.Printf("[BFP] 浏览器设备指纹发送失败: %v\n", err)
	}
}

// CAS 统一身份认证结果
type CasLoginResult struct {
	CookieString string // 登录成功后获取的所有会话 Cookie 字符串
	RedirectURL  string // 最终跳转页面 URL
}

// submitCasPasswordForm 执行 CAS 登录页拉取、指纹关联、密码加密及表单投递，供直连与双因子流程共用。
func submitCasPasswordForm(client *http.Client, loginURL, username, password, ua string) (*http.Response, string, error) {
	getReq, err := http.NewRequest("GET", loginURL, nil)
	if err != nil {
		return nil, "", fmt.Errorf("创建 GET 请求失败: %w", err)
	}
	setBrowserHeaders(getReq, ua, false)

	resp, err := client.Do(getReq)
	if err != nil {
		return nil, "", fmt.Errorf("访问登录页面失败: %w", err)
	}
	if resp.StatusCode >= 400 {
		drainAndClose(resp.Body, 64*1024)
		return nil, "", fmt.Errorf("访问登录页面返回异常状态码: %d", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, "", fmt.Errorf("读取登录页面失败: %w", err)
	}
	htmlContent := string(bodyBytes)

	// 注册浏览器设备指纹以将当前会话与设备指纹绑定，支持可信设备标记
	sendBrowserFingerprint(client, loginURL, username, ua)

	execution := FindInputValueByID(htmlContent, "execution")
	pwdEncryptSalt := FindInputValueByID(htmlContent, "pwdEncryptSalt")
	if pwdEncryptSalt == "" {
		pwdEncryptSalt = FindInputValueByID(htmlContent, "pwdDefaultEncryptSalt")
	}
	if execution == "" {
		return nil, "", fmt.Errorf("解析 CAS 关键参数 execution 失败")
	}

	encryptedPassword := password
	if pwdEncryptSalt != "" {
		encPass, err := CasEncryptPassword(password, pwdEncryptSalt)
		if err != nil {
			return nil, "", fmt.Errorf("密码 AES 加密失败: %w", err)
		}
		encryptedPassword = encPass
	}

	formData := url.Values{}
	formData.Set("username", username)
	formData.Set("password", encryptedPassword)
	formData.Set("rememberMe", "true")
	formData.Set("_eventId", "submit")
	formData.Set("cllt", "userNameLogin")
	formData.Set("dllt", "generalLogin")
	formData.Set("lt", "")
	formData.Set("execution", execution)
	formData.Set("captcha", "")

	req, err := http.NewRequest("POST", loginURL, strings.NewReader(formData.Encode()))
	if err != nil {
		return nil, "", fmt.Errorf("创建 POST 请求失败: %w", err)
	}
	setBrowserHeaders(req, ua, true)

	loginResp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("投递登录表单失败: %w", err)
	}
	if loginResp.StatusCode >= 400 {
		statusCode := loginResp.StatusCode
		drainAndClose(loginResp.Body, 64*1024)
		return nil, "", fmt.Errorf("统一身份认证 (CAS) 返回异常状态码: %d", statusCode)
	}
	return loginResp, execution, nil
}

// 纯原生实现的 CAS 统一身份认证引擎
func PerformCasLogin(loginURL string, username string, password string) (*CasLoginResult, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("创建 CookieJar 失败: %w", err)
	}

	client := newCasHttpClient(jar, 20*time.Second)
	defer closeClientIdleConnections(client)
	loginResp, _, err := submitCasPasswordForm(client, loginURL, username, password, defaultUserAgent)
	if err != nil {
		return nil, err
	}
	finalURL := loginResp.Request.URL.String()
	drainAndClose(loginResp.Body, 256*1024)

	cookieStr, hasTicket := collectJarCookies(client.Jar, loginURL)
	if cookieStr == "" {
		return nil, fmt.Errorf("认证失败：网关未下发任何会话 Cookie，请检查用户名或密码")
	}

	fmt.Printf("[Debug] CAS Login final URL: %s\n", finalURL)
	if !hasTicket || strings.Contains(finalURL, "authserver/login") {
		return nil, fmt.Errorf("统一身份认证 (CAS) 登录失败，请检查账号密码")
	}

	return &CasLoginResult{
		CookieString: cookieStr,
		RedirectURL:  finalURL,
	}, nil
}


func ensureCasServiceURL(loginURL, webvpnBaseURL string) string {
	trimmedLogin := strings.TrimSpace(loginURL)
	trimmedBase := strings.TrimSuffix(strings.TrimSpace(webvpnBaseURL), "/")
	if trimmedLogin == "" || trimmedBase == "" {
		return loginURL
	}
	parsed, err := url.Parse(trimmedLogin)
	if err != nil {
		return loginURL
	}
	q := parsed.Query()
	if q.Get("service") == "" {
		q.Set("service", trimmedBase+"/login?cas_login=true")
		parsed.RawQuery = q.Encode()
	}
	return parsed.String()
}

func tryFastPathCasLogin(effectiveLoginURL, webvpnBaseURL, ua, cookieWithSDUUID string) (string, string, bool) {
	fastJar, err := cookiejar.New(nil)
	if err != nil {
		return "", "", false
	}
	injectCookiesToJar(fastJar, effectiveLoginURL, cookieWithSDUUID)
	injectCookiesToJar(fastJar, webvpnBaseURL, cookieWithSDUUID)

	fastClient := newCasHttpClient(fastJar, 20*time.Second)
	defer closeClientIdleConnections(fastClient)

	fastReq, reqErr := http.NewRequest("GET", effectiveLoginURL, nil)
	if reqErr != nil {
		return "", "", false
	}
	setBrowserHeaders(fastReq, ua, false)

	resp, doErr := fastClient.Do(fastReq)
	if doErr != nil {
		return "", "", false
	}
	initialFinalURL := resp.Request.URL.String()
	statusCode := resp.StatusCode
	drainAndClose(resp.Body, 256*1024)

	if statusCode >= 200 && statusCode < 300 && !isGatewayAuthURL(initialFinalURL) {
		fastCookieStr, hasTicket := collectJarCookies(fastClient.Jar, effectiveLoginURL, webvpnBaseURL)
		if hasTicket {
			verifiedCookie, verifyErr := verifySessionWithClient(fastClient, webvpnBaseURL, fastCookieStr, ua)
			if verifyErr == nil {
				return verifiedCookie, initialFinalURL, true
			}
			fmt.Printf("[免密失效] 网关验活未通过 (%v)，回退到密码/MFA 登录流程...\n", verifyErr)
		}
	} else {
		fmt.Printf("[免密失效] Cookie 已过期或网关返回状态 %d (%s)，自动回退到密码/MFA 登录流程...\n", statusCode, initialFinalURL)
	}
	return "", "", false
}

// 双因子 CAS 认证第一阶段：密码认证与短信码触发
// 注意：在未确认进入 MFA 或未通过网关验活前，绝不污染全局活动会话或 MFA 状态。
func performCasLoginStart(loginURL string, username string, password string, webvpnBaseURL string, ua string, previousCookieStr string, allowStoreMfa bool, expectedLoginGen uint64) (status string, executionToken string, err error) {
	if ua == "" {
		ua = defaultUserAgent
	}
	effectiveLoginURL := ensureCasServiceURL(loginURL, webvpnBaseURL)

	// 补全 sduuid (WebVPN/WAF 设备指纹 Cookie) 以防被 CAS 认为是新设备或爬虫
	cookieWithSDUUID := previousCookieStr
	if !strings.Contains(cookieWithSDUUID, "sduuid=") {
		sduuid := generateSDUUID()
		if cookieWithSDUUID != "" && !strings.HasSuffix(cookieWithSDUUID, "; ") {
			cookieWithSDUUID += "; "
		}
		cookieWithSDUUID += fmt.Sprintf("sduuid=%s", sduuid)
	}

	// ==========================================
	// 尝试快速通道 (Fast-Path) 测试免密登录
	// 仅当历史 Cookie 中确实包含 wengine_vpn_ticket 时尝试，且必须通过网关真实验活
	// ==========================================
	if strings.Contains(previousCookieStr, "wengine_vpn_ticket") {
		if verifiedCookie, initialFinalURL, ok := tryFastPathCasLogin(effectiveLoginURL, webvpnBaseURL, ua, cookieWithSDUUID); ok {
			fmt.Printf("[免密直达] 本地持久化 Cookie 验活通过，跳过认证！目标 URL: %s\n", initialFinalURL)
			return "SUCCESS", verifiedCookie, nil
		}
	}

	// ==========================================
	// 完整登录流程 (Fallback)
	// ==========================================
	jar, err := cookiejar.New(nil)
	if err != nil {
		return "", "", fmt.Errorf("创建 CookieJar 失败: %w", err)
	}
	injectDeviceCookiesOnly(jar, effectiveLoginURL, cookieWithSDUUID)
	injectDeviceCookiesOnly(jar, webvpnBaseURL, cookieWithSDUUID)

	client := newCasHttpClient(jar, 20*time.Second)
	keepClientForMfa := false
	defer func() {
		if !keepClientForMfa {
			closeClientIdleConnections(client)
		}
	}()

	loginResp, execution, err := submitCasPasswordForm(client, effectiveLoginURL, username, password, ua)
	if err != nil {
		return "", "", err
	}

	finalURL := loginResp.Request.URL.String()
	fmt.Printf("[MFA-Phase1] Final URL reached: %s\n", finalURL)

	// 判断是否跳转至双因子多因子二次认证页面
	if strings.Contains(finalURL, "isMultifactor=true") || strings.Contains(finalURL, "reAuthLoginView.do") {
		parsedFinal, err := url.Parse(finalURL)
		var mfaExecution string
		if err == nil {
			mfaExecution = parsedFinal.Query().Get("execution")
		}
		if mfaExecution == "" {
			bodyBytesMfa, _ := io.ReadAll(io.LimitReader(loginResp.Body, 512*1024))
			mfaExecution = FindInputValueByID(string(bodyBytesMfa), "execution")
		}
		loginResp.Body.Close()

		if mfaExecution == "" {
			fmt.Printf("[MFA-Phase1] 页面未提供新 execution，将回退使用初次登录的 execution: %s\n", execution)
			mfaExecution = execution
		}

		if allowStoreMfa {
			// 仅在交互式登录、未过期且确认进入 MFA 阶段时记录待确认的 MFA 上下文
			stateMu.Lock()
			if expectedLoginGen != 0 && loginOpGen != expectedLoginGen {
				stateMu.Unlock()
				return "", "", fmt.Errorf("登录已取消或已被新登录覆盖")
			}
			oldMfaClient := mfaClient
			mfaClient = client
			mfaCasLoginURL = effectiveLoginURL
			mfaBaseURL = webvpnBaseURL
			mfaUsername = username
			mfaPassword = password
			mfaUserAgent = ua
			stateMu.Unlock()
			keepClientForMfa = true
			closeClientIdleConnections(oldMfaClient)
		}

		return "NEED_MFA", mfaExecution, nil
	}

	// 及时排空并关闭 loginResp.Body，确保底层 keep-alive TCP 连接可立即归还给连接池复用
	drainAndClose(loginResp.Body, 256*1024)

	// 若未进入 MFA 但仍停留在 CAS 站内（未触发 WebVPN 回调激活），主动走一次网关 /login 完成 SSO 票据交换
	if !isGatewayAuthURL(finalURL) && strings.Contains(finalURL, "/authserver/") && strings.TrimSpace(webvpnBaseURL) != "" {
		ssoURL := strings.TrimSuffix(strings.TrimSpace(webvpnBaseURL), "/") + "/login"
		if ssoReq, ssoReqErr := http.NewRequest("GET", ssoURL, nil); ssoReqErr == nil {
			ssoReq.Header.Set("User-Agent", ua)
			if ssoResp, ssoErr := client.Do(ssoReq); ssoErr == nil {
				drainAndClose(ssoResp.Body, 64*1024)
				if ssoResp.StatusCode >= 400 {
					return "", "", fmt.Errorf("CAS 登录后触发网关票据交换失败，状态码: %d", ssoResp.StatusCode)
				}
				if ssoResp.Request != nil && ssoResp.Request.URL != nil {
					finalURL = ssoResp.Request.URL.String()
				}
			}
		}
	}

	// 5. 如果没有跳转 MFA 页面，提取 Cookie 并通过网关验活
	cookieStr, hasTicket := collectJarCookies(client.Jar, effectiveLoginURL, webvpnBaseURL)
	if !hasTicket || isGatewayAuthURL(finalURL) {
		return "", "", fmt.Errorf("统一身份认证 (CAS) 登录失败，请核对账号密码")
	}

	verifiedCookie, err := verifySessionWithClient(client, webvpnBaseURL, cookieStr, ua)
	if err != nil {
		return "", "", fmt.Errorf("CAS 登录后网关会话验证失败: %w", err)
	}

	return "SUCCESS", verifiedCookie, nil
}

// 双因子 CAS 认证：主动触发下发短信验证码
func PerformCasSendSmsCode(username string) error {
	stateMu.RLock()
	client := mfaClient
	casURL := mfaCasLoginURL
	pendingUser := mfaUsername
	ua := mfaUserAgent
	stateMu.RUnlock()

	if client == nil || casURL == "" {
		return fmt.Errorf("MFA 登录会话未启动或已失效，请重新进行第一阶段登录")
	}
	if username == "" {
		username = pendingUser
	}
	if username == "" {
		return fmt.Errorf("MFA 用户名未初始化，请重新登录")
	}
	if ua == "" {
		ua = defaultUserAgent
	}

	baseAuthPath := strings.Split(casURL, "/login")[0]
	sendSmsURL := fmt.Sprintf("%s/dynamicCode/getDynamicCodeByReauth.do", baseAuthPath)
	fmt.Printf("[MFA-Phase1] 主动触发下发短信验证码: %s\n", sendSmsURL)

	smsFormData := url.Values{}
	smsFormData.Set("userName", username)
	smsFormData.Set("authCodeTypeName", "reAuthDynamicCodeType")

	smsReq, err := http.NewRequest("POST", sendSmsURL, strings.NewReader(smsFormData.Encode()))
	if err != nil {
		return fmt.Errorf("创建短信验证码发送请求失败: %w", err)
	}
	smsReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	smsReq.Header.Set("User-Agent", ua)

	smsResp, err := client.Do(smsReq)
	if err != nil {
		return fmt.Errorf("发送短信验证码请求失败: %w", err)
	}
	defer smsResp.Body.Close()

	smsBody, _ := io.ReadAll(io.LimitReader(smsResp.Body, 64*1024))
	fmt.Printf("[MFA-Phase1] 短信下发接口响应 (HTTP %d): %s\n", smsResp.StatusCode, string(smsBody))

	if smsResp.StatusCode < 200 || smsResp.StatusCode >= 300 {
		return fmt.Errorf("短信验证码接口返回异常状态码: %d", smsResp.StatusCode)
	}
	return checkCasJsonError(smsBody, false, "发送短信验证码失败")
}

func checkCasJsonError(body []byte, checkCode bool, errPrefix string) error {
	var payload map[string]any
	if json.Unmarshal(body, &payload) != nil {
		return nil
	}
	var errMsg string
	for _, key := range []string{"message", "msg", "errMsg", "error"} {
		if v, ok := payload[key].(string); ok && strings.TrimSpace(v) != "" {
			errMsg = strings.TrimSpace(v)
			break
		}
	}
	formatErr := func(fallback string) error {
		if errMsg != "" {
			return fmt.Errorf("%s: %s", errPrefix, errMsg)
		}
		if fallback != "" {
			return fmt.Errorf("%s: %s", errPrefix, fallback)
		}
		return fmt.Errorf("%s", errPrefix)
	}
	if resVal, ok := payload["res"].(string); ok && !strings.EqualFold(resVal, "success") {
		return formatErr(resVal)
	}
	if successVal, ok := payload["success"].(bool); ok && !successVal {
		return formatErr("")
	}
	if checkCode {
		if codeVal, ok := payload["code"].(string); ok {
			lowerCode := strings.ToLower(codeVal)
			if strings.Contains(lowerCode, "fail") || strings.Contains(lowerCode, "error") {
				return formatErr(codeVal)
			}
		}
	}
	return nil
}

// 双因子 CAS 认证第二阶段：提交验证码，勾选7天免密与添加可信设备
func PerformCasLoginSubmitMfa(execution string, smsCode string, trustDevice bool, rememberMe bool) (string, error) {
	cookie, _, _, _, _, _, err := performCasLoginSubmitMfaInternal(execution, smsCode, trustDevice, rememberMe)
	return cookie, err
}

func performCasLoginSubmitMfaInternal(execution string, smsCode string, trustDevice bool, rememberMe bool) (cookieStr, casURL, baseURL, user, pass, ua string, err error) {
	stateMu.RLock()
	client := mfaClient
	casURL = mfaCasLoginURL
	baseURL = mfaBaseURL
	user = mfaUsername
	pass = mfaPassword
	ua = mfaUserAgent
	stateMu.RUnlock()

	if client == nil || casURL == "" {
		return "", "", "", "", "", "", fmt.Errorf("MFA 登录会话未启动或已失效，请重新进行第一阶段登录")
	}
	if ua == "" {
		ua = defaultUserAgent
	}

	baseAuthPath := strings.Split(casURL, "/login")[0]
	// 构造金智教育 CAS 提交验证码的 API 端点 /authserver/reAuthCheck/reAuthSubmit.do
	submitURL := fmt.Sprintf("%s/reAuthCheck/reAuthSubmit.do", baseAuthPath)
	fmt.Printf("[MFA-Phase2] 正在投递二次认证短信码至: %s\n", submitURL)

	// 在提交 2FA 验证码前发送并重新绑定一次浏览器指纹，保证设备可信关系顺利写入服务器数据库
	if user != "" {
		sendBrowserFingerprint(client, casURL, user, ua)
	}

	serviceURL := "https://v.guet.edu.cn/login?cas_login=true"
	if strings.TrimSpace(baseURL) != "" {
		serviceURL = strings.TrimSuffix(strings.TrimSpace(baseURL), "/") + "/login?cas_login=true"
	}

	// 1. 构建表单参数，融入可信设备与 7 天免密勾选
	formData := url.Values{}
	formData.Set("service", serviceURL)
	formData.Set("reAuthType", "3") // 3 代表短信验证码
	formData.Set("isMultifactor", "true")
	formData.Set("password", "")
	formData.Set("dynamicCode", smsCode)
	formData.Set("uuid", "")
	formData.Set("answer1", "")
	formData.Set("answer2", "")
	formData.Set("otpCode", "")

	// 仅在开启 rememberMe(7天免密) 或 trustDevice(添加为可信设备) 时设置跳过后续验证
	if trustDevice || rememberMe {
		formData.Set("skipTmpReAuth", "true")
	}

	req, err := http.NewRequest("POST", submitURL, strings.NewReader(formData.Encode()))
	if err != nil {
		return "", "", "", "", "", "", fmt.Errorf("创建提交验证码请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", ua)

	// 2. 投递验证码
	resp, err := client.Do(req)
	if err != nil {
		return "", "", "", "", "", "", fmt.Errorf("投递验证码失败: %w", err)
	}
	submitBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	resp.Body.Close()

	if resp.StatusCode >= 400 {
		return "", "", "", "", "", "", fmt.Errorf("二次认证提交返回异常状态码: %d", resp.StatusCode)
	}
	if err := checkCasJsonError(submitBody, true, "二次认证校验失败"); err != nil {
		return "", "", "", "", "", "", err
	}

	finalURL := resp.Request.URL.String()
	fmt.Printf("[MFA-Phase2] 二次认证提交后最终跳转 URL: %s\n", finalURL)

	// 真实 GUET 场景中 reAuthSubmit.do 返回 200 JSON 后需主动再次 GET authserver/login?service=... 换取 ST 票据并激活 WebVPN 会话
	if strings.Contains(finalURL, "reAuthSubmit.do") || strings.Contains(finalURL, "/authserver/") {
		ssoURL := ensureCasServiceURL(casURL, baseURL)
		ssoReq, ssoReqErr := http.NewRequest("GET", ssoURL, nil)
		if ssoReqErr != nil {
			return "", "", "", "", "", "", fmt.Errorf("创建二次认证跳转请求失败: %w", ssoReqErr)
		}
		ssoReq.Header.Set("User-Agent", ua)
		ssoReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		ssoResp, ssoErr := client.Do(ssoReq)
		if ssoErr != nil {
			return "", "", "", "", "", "", fmt.Errorf("二次认证后交换 WebVPN 票据失败: %w", ssoErr)
		}
		drainAndClose(ssoResp.Body, 64*1024)
		if ssoResp.StatusCode >= 400 {
			return "", "", "", "", "", "", fmt.Errorf("二次认证票据交换返回异常状态码: %d", ssoResp.StatusCode)
		}
		if ssoResp.Request != nil && ssoResp.Request.URL != nil {
			finalURL = ssoResp.Request.URL.String()
			fmt.Printf("[MFA-Phase2] 票据交换后最终跳转 URL: %s\n", finalURL)
		}
	}

	// 3. 合并全路径下的票据与可信设备硬件 Cookie
	rawCookieStr, hasTicket := collectJarCookies(client.Jar, casURL, baseURL)
	if !hasTicket || strings.Contains(finalURL, "authserver/login") || strings.Contains(finalURL, "reAuthLoginView.do") {
		return "", "", "", "", "", "", fmt.Errorf("双因子短信二次认证校验失败，请核对短信码或设备可信环境")
	}

	verifiedCookie, err := verifySessionWithClient(client, baseURL, rawCookieStr, ua)
	if err != nil {
		return "", "", "", "", "", "", fmt.Errorf("二次认证后网关会话验证失败: %w", err)
	}

	return verifiedCookie, casURL, baseURL, user, pass, ua, nil
}

func parseCookieMap(cookieStr string) map[string]string {
	cookieMap := make(map[string]string)
	for _, part := range strings.Split(cookieStr, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 && kv[0] != "" {
			cookieMap[kv[0]] = kv[1]
		}
	}
	return cookieMap
}

func formatCookieMap(cookieMap map[string]string) string {
	if len(cookieMap) == 0 {
		return ""
	}
	keys := make([]string, 0, len(cookieMap))
	for k := range cookieMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]string, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, fmt.Sprintf("%s=%s", k, cookieMap[k]))
	}
	return strings.Join(pairs, "; ")
}

func collectJarCookies(jar http.CookieJar, rawURLs ...string) (string, bool) {
	if jar == nil {
		return "", false
	}
	cookieMap := make(map[string]string)
	for _, raw := range rawURLs {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		parsedURL, err := url.Parse(raw)
		if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
			continue
		}
		testPaths := []string{"/", "/portal", "/login", parsedURL.Path}
		for _, p := range testPaths {
			u := &url.URL{Scheme: parsedURL.Scheme, Host: parsedURL.Host, Path: p}
			for _, c := range jar.Cookies(u) {
				cookieMap[c.Name] = c.Value
			}
		}
	}
	if len(cookieMap) == 0 {
		return "", false
	}
	hasTicket := false
	for k := range cookieMap {
		if strings.Contains(k, "wengine_vpn_ticket") {
			hasTicket = true
			break
		}
	}
	return formatCookieMap(cookieMap), hasTicket
}

func mergeCookieStrings(baseCookieStr string, extraCookies ...[]*http.Cookie) string {
	cookieMap := parseCookieMap(baseCookieStr)
	for _, list := range extraCookies {
		for _, c := range list {
			if c != nil && c.Name != "" {
				cookieMap[c.Name] = c.Value
			}
		}
	}
	return formatCookieMap(cookieMap)
}

// 辅助函数：将字符串形式的 Cookie 解析并注入到 CookieJar
func injectCookiesToJar(jar http.CookieJar, targetURLStr string, cookieStr string) {
	parsedURL, err := url.Parse(targetURLStr)
	if err != nil || cookieStr == "" {
		return
	}
	header := http.Header{}
	header.Add("Cookie", cookieStr)
	req := http.Request{Header: header}
	cookies := req.Cookies()
	jar.SetCookies(parsedURL, cookies)
}

// 辅助函数：仅将表示设备授信/长效保持的 Cookie 解析并注入，主动丢弃会话相关的失效 Cookie
func injectDeviceCookiesOnly(jar http.CookieJar, targetURLStr string, cookieStr string) {
	parsedURL, err := url.Parse(targetURLStr)
	if err != nil || cookieStr == "" {
		return
	}
	header := http.Header{}
	header.Add("Cookie", cookieStr)
	req := http.Request{Header: header}
	
	var validCookies []*http.Cookie
	for _, c := range req.Cookies() {
		upperName := strings.ToUpper(c.Name)
		// 丢弃会导致报错的旧 Session Cookie 及负载均衡粘性标记
		if strings.Contains(upperName, "JSESSIONID") ||
			strings.Contains(upperName, "CASTGC") ||
			strings.Contains(upperName, "WENGINE_VPN_TICKET") ||
			upperName == "ROUTE" ||
			upperName == "REFRESH" {
			continue
		}
		// 保留其它的持久化 Cookie (如 _cas_device_...)
		validCookies = append(validCookies, c)
	}
	
	if len(validCookies) > 0 {
		jar.SetCookies(parsedURL, validCookies)
	}
}

// 生成 32 位随机十六进制字符串，模拟前端 JS 生成的 sduuid 设备指纹
func generateSDUUID() string {
	b := make([]byte, 16)
	_, err := rand.Read(b)
	if err != nil {
		// 如果随机数生成失败，回退到一个固定的假 UUID
		return "e47adc6b197dc580d0d61b0cb682a128"
	}
	return hex.EncodeToString(b)
}
