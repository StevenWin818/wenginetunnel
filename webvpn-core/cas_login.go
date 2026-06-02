package webvpncore

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

// 全局 MFA 会话管理状态
var (
	mfaClient      *http.Client
	mfaCasLoginURL string
	mfaBaseURL     string
	mfaUsername    string
)

// 快速从 HTML 输入标签中解析指定 ID 或 Name 的 value 属性
func FindInputValueByID(html, target string) string {
	// 情况 1: id 或 name 属性在前，value 属性在后
	re := regexp.MustCompile(`(?i)<input[^>]*(?:id|name)=["']?` + regexp.QuoteMeta(target) + `["']?[^>]*value=["']?([^"' >]+)["']?`)
	matches := re.FindStringSubmatch(html)
	if len(matches) > 1 {
		return matches[1]
	}
	// 情况 2: value 属性在前，id 或 name 属性在后
	reRev := regexp.MustCompile(`(?i)<input[^>]*value=["']?([^"' >]+)["']?[^>]*(?:id|name)=["']?` + regexp.QuoteMeta(target) + `["']?`)
	matchesRev := reRev.FindStringSubmatch(html)
	if len(matchesRev) > 1 {
		return matchesRev[1]
	}
	return ""
}

// 创建一个 HTTPTransport，模拟 Chrome 的 TLS 指纹
func newFingerprintTransport() http.RoundTripper {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2: true,
	}

	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialer := net.Dialer{}
		tcpConn, err := dialer.DialContext(ctx, network, addr)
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

		err = uTlsConn.Handshake()
		if err != nil {
			tcpConn.Close()
			return nil, fmt.Errorf("uTLS handshake failed: %w", err)
		}

		return uTlsConn, nil
	}

	return tr
}

// 根据用户名生成唯一的 32 位大写 MD5 浏览器设备指纹
func getBrowserFingerprint(username string) string {
	h := md5.New()
	h.Write([]byte(username + "_guet_device_fingerprint"))
	return strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
}

// 模拟网页 JS 异步向服务器发送并关联浏览器设备指纹（BFP）
func sendBrowserFingerprint(client *http.Client, loginURL string, username string) {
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
	req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Mobile Safari/537.36 EdgA/148.0.0.0")
	req.Header.Set("Accept", "application/json, text/javascript, */*; q=0.01")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Referer", loginURL)

	resp, err := client.Do(req)
	if err == nil {
		defer resp.Body.Close()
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

// 纯原生实现的 CAS 统一身份认证引擎
func PerformCasLogin(loginURL string, username string, password string) (*CasLoginResult, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("创建 CookieJar 失败: %w", err)
	}

	client := &http.Client{
		Transport: newFingerprintTransport(),
		Jar:       jar,
		Timeout:   20 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return nil
		},
	}

	// 1. 发起 GET 请求访问 CAS 登录页，提取必要隐藏表单参数
	getReq, err := http.NewRequest("GET", loginURL, nil)
	if err != nil {
		return nil, fmt.Errorf("创建 GET 请求失败: %w", err)
	}
	getReq.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Mobile Safari/537.36 EdgA/148.0.0.0")
	getReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8")
	getReq.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	getReq.Header.Set("Upgrade-Insecure-Requests", "1")

	resp, err := client.Do(getReq)
	if err != nil {
		return nil, fmt.Errorf("访问登录页面失败: %w", err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("读取登录页面失败: %w", err)
	}
	htmlContent := string(bodyBytes)

	// 注册浏览器设备指纹以将当前会话与设备指纹绑定，支持可信设备标记
	sendBrowserFingerprint(client, loginURL, username)

	execution := FindInputValueByID(htmlContent, "execution")
	pwdEncryptSalt := FindInputValueByID(htmlContent, "pwdEncryptSalt")
	if pwdEncryptSalt == "" {
		pwdEncryptSalt = FindInputValueByID(htmlContent, "pwdDefaultEncryptSalt")
	}

	if execution == "" {
		return nil, fmt.Errorf("解析 CAS 关键参数 execution 失败")
	}

	encryptedPassword := password
	if pwdEncryptSalt != "" {
		encPass, err := CasEncryptPassword(password, pwdEncryptSalt)
		if err != nil {
			return nil, fmt.Errorf("密码 AES 加密失败: %w", err)
		}
		encryptedPassword = encPass
	}

	// 2. 准备 POST 登录请求表单参数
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
		return nil, fmt.Errorf("创建 POST 请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Mobile Safari/537.36 EdgA/148.0.0.0")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")

	// 3. 执行 POST 登录表单投递
	loginResp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("投递登录表单失败: %w", err)
	}
	defer loginResp.Body.Close()

	// 4. 解析登录结果并提取 Cookie
	parsedURL, err := url.Parse(loginURL)
	if err != nil {
		return nil, fmt.Errorf("解析登录 URL 失败: %w", err)
	}

	cookieMap := make(map[string]*http.Cookie)
	testPaths := []string{"/", "/portal", "/login", parsedURL.Path}
	for _, p := range testPaths {
		u := &url.URL{
			Scheme: parsedURL.Scheme,
			Host:   parsedURL.Host,
			Path:   p,
		}
		for _, c := range client.Jar.Cookies(u) {
			cookieMap[c.Name] = c
		}
	}

	if len(cookieMap) == 0 {
		return nil, fmt.Errorf("认证失败：网关未下发任何会话 Cookie，请检查用户名或密码")
	}

	var cookiePairs []string
	hasTicket := false
	for _, c := range cookieMap {
		cookiePairs = append(cookiePairs, fmt.Sprintf("%s=%s", c.Name, c.Value))
		if strings.Contains(c.Name, "wengine_vpn_ticket") {
			hasTicket = true
		}
	}
	cookieStr := strings.Join(cookiePairs, "; ")

	finalURL := loginResp.Request.URL.String()
	fmt.Printf("[Debug] CAS Login final URL: %s\n", finalURL)
	fmt.Printf("[Debug] Cookies obtained: %s\n", cookieStr)

	if !hasTicket || strings.Contains(finalURL, "authserver/login") {
		return nil, fmt.Errorf("统一身份认证 (CAS) 登录失败，请检查账号密码")
	}

	return &CasLoginResult{
		CookieString: cookieStr,
		RedirectURL:  finalURL,
	}, nil
}


// 双因子 CAS 认证第一阶段：密码认证与短信码触发
// 维持设备信任状态
func performCasLoginStart(loginURL string, username string, password string, webvpnBaseURL string, previousCookieStr string) (status string, executionToken string, err error) {
	stateMu.Lock()
	mfaPassword = password
	stateMu.Unlock()

	// 补全 sduuid (WebVPN/WAF 设备指纹 Cookie) 以防被 CAS 认为是新设备或爬虫
	if !strings.Contains(previousCookieStr, "sduuid=") {
		sduuid := generateSDUUID()
		if previousCookieStr != "" && !strings.HasSuffix(previousCookieStr, "; ") {
			previousCookieStr += "; "
		}
		previousCookieStr += fmt.Sprintf("sduuid=%s", sduuid)
	}

	// ==========================================
	// 尝试快速通道 (Fast-Path) 测试免密登录
	// ==========================================
	if previousCookieStr != "" {
		fastJar, _ := cookiejar.New(nil)
		injectCookiesToJar(fastJar, loginURL, previousCookieStr)
		injectCookiesToJar(fastJar, webvpnBaseURL, previousCookieStr)

		fastClient := &http.Client{
			Transport: newFingerprintTransport(),
			Jar:       fastJar,
			Timeout:   20 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return nil
			},
		}

		fastReq, err := http.NewRequest("GET", loginURL, nil)
		if err == nil {
			fastReq.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Mobile Safari/537.36 EdgA/148.0.0.0")
			fastReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8")
			fastReq.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
			fastReq.Header.Set("Upgrade-Insecure-Requests", "1")

			if resp, err := fastClient.Do(fastReq); err == nil {
				defer resp.Body.Close()
				initialFinalURL := resp.Request.URL.String()

				// 如果带有 Cookie 的初始访问直接跳转出了登录页，说明免密生效
				if !strings.Contains(initialFinalURL, "authserver/login") && !strings.Contains(initialFinalURL, "/users/sign_in") && !strings.Contains(initialFinalURL, "/login") && !strings.Contains(initialFinalURL, "cas_login") {
					fmt.Printf("[免密直达] 本地持久化 Cookie 有效，直接跳过认证！目标 URL: %s\n", initialFinalURL)

					// 提取并更新 Cookie
					parsedURL, _ := url.Parse(loginURL)
					cookieMap := make(map[string]*http.Cookie)
					testPaths := []string{"/", "/portal", "/login", parsedURL.Path}
					for _, p := range testPaths {
						u := &url.URL{Scheme: parsedURL.Scheme, Host: parsedURL.Host, Path: p}
						for _, c := range fastClient.Jar.Cookies(u) {
							cookieMap[c.Name] = c
						}
					}
					var cookiePairs []string
					hasTicket := false
					for _, c := range cookieMap {
						cookiePairs = append(cookiePairs, fmt.Sprintf("%s=%s", c.Name, c.Value))
						if strings.Contains(c.Name, "wengine_vpn_ticket") {
							hasTicket = true
						}
					}
					// 只有提取到 WebVPN ticket 且未进入错误重定向页，才算是真正的 FAST-PATH 成功
					if hasTicket {
						return "SUCCESS", strings.Join(cookiePairs, "; "), nil
					}
				}
				fmt.Printf("[免密失效] Cookie 已过期或失效，自动回退到密码/MFA 登录流程...\n")
			}
		}
	}

	// ==========================================
	// 完整登录流程 (Fallback)
	// ==========================================
	// 创建全新的 CookieJar，避免将过期的 Session Cookie 发给 CAS 导致 "当前登录会话已失效" 拦截。
	// 同时，仅注入设备授信 Cookie 以避免 CAS 将其识别为新设备从而强制 2FA。
	jar, err := cookiejar.New(nil)
	if err != nil {
		return "", "", fmt.Errorf("创建 CookieJar 失败: %w", err)
	}
	if previousCookieStr != "" {
		injectDeviceCookiesOnly(jar, loginURL, previousCookieStr)
		injectDeviceCookiesOnly(jar, webvpnBaseURL, previousCookieStr)
	}

	mfaClient = &http.Client{
		Transport: newFingerprintTransport(),
		Jar:       jar,
		Timeout:   20 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return nil
		},
	}
	mfaCasLoginURL = loginURL
	mfaBaseURL = webvpnBaseURL
	mfaUsername = username

	// 1. 发起 GET 请求访问 CAS 登录页，提取必要隐藏表单参数
	getReq, err := http.NewRequest("GET", loginURL, nil)
	if err != nil {
		return "", "", fmt.Errorf("创建 GET 请求失败: %w", err)
	}
	getReq.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Mobile Safari/537.36 EdgA/148.0.0.0")
	getReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8")
	getReq.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	getReq.Header.Set("Upgrade-Insecure-Requests", "1")

	resp, err := mfaClient.Do(getReq)
	if err != nil {
		return "", "", fmt.Errorf("访问登录页面失败: %w", err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", fmt.Errorf("读取登录页面失败: %w", err)
	}
	htmlContent := string(bodyBytes)

	// 注册浏览器设备指纹以将当前会话与设备指纹绑定，支持可信设备标记
	sendBrowserFingerprint(mfaClient, loginURL, username)

	execution := FindInputValueByID(htmlContent, "execution")
	pwdEncryptSalt := FindInputValueByID(htmlContent, "pwdEncryptSalt")
	if pwdEncryptSalt == "" {
		pwdEncryptSalt = FindInputValueByID(htmlContent, "pwdDefaultEncryptSalt")
	}

	if execution == "" {
		return "", "", fmt.Errorf("解析 CAS 关键参数 execution 失败")
	}

	encryptedPassword := password
	if pwdEncryptSalt != "" {
		encPass, err := CasEncryptPassword(password, pwdEncryptSalt)
		if err != nil {
			return "", "", fmt.Errorf("密码 AES 加密失败: %w", err)
		}
		encryptedPassword = encPass
	}

	// 2. 准备 POST 密码登录参数
	formData := url.Values{}
	formData.Set("username", username)
	formData.Set("password", encryptedPassword)
	formData.Set("rememberMe", "true") // 在第一阶段密码认证时必须声称 rememberMe，后端才会信任设备
	formData.Set("_eventId", "submit")
	formData.Set("cllt", "userNameLogin")
	formData.Set("dllt", "generalLogin")
	formData.Set("lt", "")
	formData.Set("execution", execution)
	formData.Set("captcha", "")

	req, err := http.NewRequest("POST", loginURL, strings.NewReader(formData.Encode()))
	if err != nil {
		return "", "", fmt.Errorf("创建 POST 请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Mobile Safari/537.36 EdgA/148.0.0.0")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")

	// 3. 投递密码登录表单
	loginResp, err := mfaClient.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("投递登录表单失败: %w", err)
	}
	defer loginResp.Body.Close()

	finalURL := loginResp.Request.URL.String()
	fmt.Printf("[MFA-Phase1] Final URL reached: %s\n", finalURL)

	// 判断是否跳转至双因子多因子二次认证页面
	if strings.Contains(finalURL, "isMultifactor=true") || strings.Contains(finalURL, "reAuthLoginView.do") {
		// 从 finalURL 查询参数中提取新的 execution 流水号
		parsedFinal, err := url.Parse(finalURL)
		var mfaExecution string
		if err == nil {
			mfaExecution = parsedFinal.Query().Get("execution")
		}
		if mfaExecution == "" {
			// 如果没在 query 里，尝试直接读取页面 HTML 的新 execution
			bodyBytesMfa, _ := io.ReadAll(loginResp.Body)
			mfaExecution = FindInputValueByID(string(bodyBytesMfa), "execution")
		}

		// 新版 CAS 在进入 MFA 页面时不再下发新的 execution，而是复用第一阶段的 execution
		// 或将状态保存在 Session Cookie 中。如果获取不到，我们回退到原始 execution。
		if mfaExecution == "" {
			fmt.Printf("[MFA-Phase1] 页面未提供新 execution，将回退使用初次登录的 execution: %s\n", execution)
			mfaExecution = execution
		}

		// 4. 不再自动发验证码，直接返回 NEED_MFA。
		// Kotlin 端需调用 CasSendSmsCode 主动触发发送。
		return "NEED_MFA", mfaExecution, nil
	}

	// 5. 如果没有跳转 MFA 页面，直接提取 Cookie
	parsedURL, _ := url.Parse(loginURL)
	cookieMap := make(map[string]*http.Cookie)
	testPaths := []string{"/", "/portal", "/login", parsedURL.Path}
	for _, p := range testPaths {
		u := &url.URL{Scheme: parsedURL.Scheme, Host: parsedURL.Host, Path: p}
		for _, c := range mfaClient.Jar.Cookies(u) {
			cookieMap[c.Name] = c
		}
	}

	var cookiePairs []string
	hasTicket := false
	for _, c := range cookieMap {
		cookiePairs = append(cookiePairs, fmt.Sprintf("%s=%s", c.Name, c.Value))
		if strings.Contains(c.Name, "wengine_vpn_ticket") {
			hasTicket = true
		}
	}
	cookieStr := strings.Join(cookiePairs, "; ")

	if !hasTicket || strings.Contains(finalURL, "authserver/login") {
		return "", "", fmt.Errorf("统一身份认证 (CAS) 登录失败，请核对密码")
	}

	return "SUCCESS", cookieStr, nil
}

// 双因子 CAS 认证：主动触发下发短信验证码
func PerformCasSendSmsCode(username string) error {
	if mfaClient == nil || mfaCasLoginURL == "" {
		return fmt.Errorf("MFA 登录会话未启动或已失效，请重新进行第一阶段登录")
	}

	baseAuthPath := strings.Split(mfaCasLoginURL, "/login")[0]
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
	smsReq.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Mobile Safari/537.36 EdgA/148.0.0.0")

	smsResp, err := mfaClient.Do(smsReq)
	if err != nil {
		return fmt.Errorf("发送短信验证码请求失败: %w", err)
	}
	defer smsResp.Body.Close()
	
	smsBody, _ := io.ReadAll(smsResp.Body)
	fmt.Printf("[MFA-Phase1] 短信下发接口响应内容: %s\n", string(smsBody))

	return nil
}

// 双因子 CAS 认证第二阶段：提交验证码，勾选7天免密与添加可信设备
func PerformCasLoginSubmitMfa(execution string, smsCode string, trustDevice bool, rememberMe bool) (string, error) {
	if mfaClient == nil || mfaCasLoginURL == "" {
		return "", fmt.Errorf("MFA 登录会话未启动或已失效，请重新进行第一阶段登录")
	}

	baseAuthPath := strings.Split(mfaCasLoginURL, "/login")[0]
	// 构造金智教育 CAS 提交验证码 of API 端点 /authserver/reAuthCheck/reAuthSubmit.do
	submitURL := fmt.Sprintf("%s/reAuthCheck/reAuthSubmit.do", baseAuthPath)
	fmt.Printf("[MFA-Phase2] 正在投递二次认证短信码至: %s\n", submitURL)

	// 在提交 2FA 验证码前发送并重新绑定一次浏览器指纹，保证设备可信关系顺利写入服务器数据库
	if mfaUsername != "" {
		sendBrowserFingerprint(mfaClient, mfaCasLoginURL, mfaUsername)
	}

	// 1. 构建表单参数，融入可信设备与 7 天免密勾选
	formData := url.Values{}
	// CAS 登录成功所需的服务回跳地址
	formData.Set("service", "https://v.guet.edu.cn/login?cas_login=true")
	formData.Set("reAuthType", "3") // 3 代表短信验证码
	formData.Set("isMultifactor", "true")
	formData.Set("password", "")
	formData.Set("dynamicCode", smsCode)
	formData.Set("uuid", "")
	formData.Set("answer1", "")
	formData.Set("answer2", "")
	formData.Set("otpCode", "")
	formData.Set("skipTmpReAuth", "true")

	// 核心勾选：开启 rememberMe(7天免密) 与 trustDevice(添加为可信设备，下发 _cas_device_ 设备 Cookie)
	if trustDevice || rememberMe {
		formData.Set("skipTmpReAuth", "true") // 跳过以后的验证
	}

	req, err := http.NewRequest("POST", submitURL, strings.NewReader(formData.Encode()))
	if err != nil {
		return "", fmt.Errorf("创建提交验证码请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Mobile Safari/537.36 EdgA/148.0.0.0")

	// 2. 投递验证码
	resp, err := mfaClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("投递验证码失败: %w", err)
	}
	defer resp.Body.Close()

	finalURL := resp.Request.URL.String()
	fmt.Printf("[MFA-Phase2] 二次认证提交后最终跳转 URL: %s\n", finalURL)

	// 3. 合并全路径下的票据与可信设备硬件 Cookie
	parsedURL, _ := url.Parse(mfaCasLoginURL)
	cookieMap := make(map[string]*http.Cookie)
	testPaths := []string{"/", "/portal", "/login", parsedURL.Path}
	for _, p := range testPaths {
		u := &url.URL{Scheme: parsedURL.Scheme, Host: parsedURL.Host, Path: p}
		for _, c := range mfaClient.Jar.Cookies(u) {
			cookieMap[c.Name] = c
		}
	}

	var cookiePairs []string
	hasTicket := false
	for _, c := range cookieMap {
		cookiePairs = append(cookiePairs, fmt.Sprintf("%s=%s", c.Name, c.Value))
		if strings.Contains(c.Name, "wengine_vpn_ticket") {
			hasTicket = true
		}
	}
	cookieStr := strings.Join(cookiePairs, "; ")

	if !hasTicket || strings.Contains(finalURL, "authserver/login") || strings.Contains(finalURL, "reAuthLoginView.do") {
		return "", fmt.Errorf("双因子短信二次认证校验失败，请核对短信码或设备可信环境")
	}

	return cookieStr, nil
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
		// 丢弃会导致报错的旧 Session Cookie
		if strings.Contains(upperName, "JSESSIONID") || 
		   strings.Contains(upperName, "CASTGC") || 
		   strings.Contains(upperName, "WENGINE_VPN_TICKET") {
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
