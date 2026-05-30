package webvpncore

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// 全局状态，由读写锁（RWMutex）提供并发安全保护
var (
	stateMu        sync.RWMutex
	webvpnBase     string
	webvpnCookie   string
	userAgent      string
	serverInstance *http.Server
	httpClient     *http.Client

	// WEngine URL 加密秘钥配置（默认为 wrdvpnisthebest!，支持在登录时动态提取更新）
	aesKeyBytes = []byte("wrdvpnisthebest!")
	aesIVBytes  = []byte("wrdvpnisthebest!")
	aesPrefix   = "77726476706e69737468656265737421"
)

// InitProxy 初始化全局代理配置。可由 Kotlin 侧调用。
func InitProxy(base, cookie, ua string) {
	stateMu.Lock()
	defer stateMu.Unlock()
	webvpnBase = strings.TrimSuffix(base, "/")
	webvpnCookie = cookie
	userAgent = ua

	// 创建带有自定义传输配置的优化版 HTTP 客户端
	httpClient = &http.Client{
		Transport: &http.Transport{
			MaxIdleConns:        100,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // 保持响应状态不变，不进行自动重定向
		},
		Timeout: 20 * time.Second,
	}
}

// GetCookie 获取当前有效的 Cookie（线程安全）。供 Kotlin 侧调用以实现 Cookie 持久化。
func GetCookie() string {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return webvpnCookie
}

// UpdateCookie 动态更新当前的有效 Cookie。
func UpdateCookie(newCookie string) {
	stateMu.Lock()
	defer stateMu.Unlock()
	webvpnCookie = newCookie
}

// SetAesKey 动态更新 WEngine URL 加密秘钥，并同步重构 IV 与十六进制前缀
func SetAesKey(key string) {
	stateMu.Lock()
	defer stateMu.Unlock()
	if len(key) != 16 {
		return
	}
	aesKeyBytes = []byte(key)
	aesIVBytes = []byte(key)
	aesPrefix = hex.EncodeToString(aesKeyBytes)
}

// ExtractWebVpnAesKey 自动从网关页面 HTML/JS 中提取 AES 密钥（WEngine 默认使用 wrdvpnisthebest!）
func ExtractWebVpnAesKey(html string) string {
	// 正则 1: 匹配 CryptoJS.enc.Utf8.parse("...") 中 16 位字符
	re1 := regexp.MustCompile(`(?i)CryptoJS\.enc\.Utf8\.parse\(\s*["']([^"']{16})["']\s*\)`)
	if m := re1.FindStringSubmatch(html); len(m) > 1 {
		return m[1]
	}
	// 正则 2: 匹配 var key = "..." 或者是 key: "..." 等 16 位秘钥定义
	re2 := regexp.MustCompile(`(?i)(?:key|wengine_key|aes_key)\s*[:=]\s*["']([^"']{16})["']`)
	if m := re2.FindStringSubmatch(html); len(m) > 1 {
		return m[1]
	}
	return "wrdvpnisthebest!"
}

// textRightAppend 将主机名使用 '0' 字符填充为 16 字节的倍数
func textRightAppend(text string) string {
	segmentByteSize := 16
	if len(text)%segmentByteSize == 0 {
		return text
	}
	appendLength := segmentByteSize - (len(text) % segmentByteSize)
	return text + strings.Repeat("0", appendLength)
}

// EncryptHost 使用 AES CFB 模式和动态配置的秘钥加密目标主机名
func EncryptHost(internalHost string) string {
	stateMu.RLock()
	keyBytes := aesKeyBytes
	ivBytes := aesIVBytes
	prefix := aesPrefix
	stateMu.RUnlock()

	textLength := len(internalHost)
	paddedHost := textRightAppend(internalHost)
	textBytes := []byte(paddedHost)

	block, err := aes.NewCipher(keyBytes)
	if err != nil {
		return ""
	}

	encryptedBytes := make([]byte, len(textBytes))
	stream := cipher.NewCFBEncrypter(block, ivBytes)
	stream.XORKeyStream(encryptedBytes, textBytes)

	encryptedHex := hex.EncodeToString(encryptedBytes[:textLength])
	return prefix + encryptedHex
}

// StartProxy 在指定的本地地址（例如 "127.0.0.1:9999"）启动代理服务器
func StartProxy(listenAddr string) error {
	stateMu.Lock()
	if serverInstance != nil {
		stateMu.Unlock()
		return fmt.Errorf("proxy is already running")
	}

	serverInstance = &http.Server{
		Addr:    listenAddr,
		Handler: http.HandlerFunc(handleProxyRequest),
	}
	stateMu.Unlock()

	return serverInstance.ListenAndServe()
}

// StopProxy 优雅地关闭正在运行的代理服务器
func StopProxy() error {
	stateMu.Lock()
	defer stateMu.Unlock()
	if serverInstance == nil {
		return nil
	}
	err := serverInstance.Close()
	serverInstance = nil
	return err
}

// handleProxyRequest 路由普通的 HTTP 代理请求 and CONNECT 隧道
func handleProxyRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		handleConnectTunnel(w, r)
		return
	}

	// 处理标准的 HTTP 代理请求
	processForward(w, r)
}

// handleConnectTunnel 劫持 TCP 连接，为 HTTPS/TLS 等流量建立双向透明的 TCP 盲转发通道
func handleConnectTunnel(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "webserver doesn't support hijacking", http.StatusInternalServerError)
		return
	}
	clientConn, bufrw, err := hj.Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()

	netloc := r.URL.Host
	if !strings.Contains(netloc, ":") {
		netloc = netloc + ":80" // 默认端口，不过 CONNECT 绝大多数都是 :443
	}

	// 连接外部真正的目标服务器
	targetConn, err := net.DialTimeout("tcp", netloc, 8*time.Second)
	if err != nil {
		bufrw.WriteString("HTTP/1.1 502 Bad Gateway\r\n\r\n")
		bufrw.Flush()
		return
	}
	defer targetConn.Close()

	// 返回 200 Connection Established 建立隧道成功
	_, err = bufrw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	if err != nil {
		return
	}
	bufrw.Flush()

	// 双向复制 TCP 流量。因为 bufrw 包含已经缓冲的数据，所以在读取客户端数据时必须使用 bufrw.Reader。
	errChan := make(chan error, 2)
	go func() {
		_, err := io.Copy(targetConn, bufrw.Reader)
		errChan <- err
	}()
	go func() {
		_, err := io.Copy(clientConn, targetConn)
		errChan <- err
	}()

	// 等待任意一端完成/出错
	<-errChan
}

// processForward 处理标准的 HTTP 代理转发
func processForward(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Host
	if host == "" {
		host = r.Host
	}
	internalIP, internalPort, err := net.SplitHostPort(host)
	if err != nil {
		internalIP = host
		internalPort = "80"
	}

	// 局域网过滤，拦截本地无关流量
	if strings.HasPrefix(internalIP, "192.168.") || internalIP == "127.0.0.1" || internalIP == "localhost" {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	// 准备 WebVPN 目标请求配置
	stateMu.RLock()
	base := webvpnBase
	cookie := webvpnCookie
	ua := userAgent
	client := httpClient
	stateMu.RUnlock()

	actualPath := r.URL.Path
	if r.URL.RawQuery != "" {
		actualPath += "?" + r.URL.RawQuery
	}

	var targetURL string
	baseParsed, _ := url.Parse(base)
	
	// 判断是否为直接访问 WebVPN 网关自身（例如网关首页或登录页）
	if baseParsed != nil && internalIP == baseParsed.Hostname() {
		targetURL = base + actualPath
	} else if strings.HasPrefix(actualPath, "/http/") || strings.HasPrefix(actualPath, "/http-") || strings.HasPrefix(actualPath, "/wengine-vpn/") {
		targetURL = base + actualPath
	} else {
		encryptedStr := EncryptHost(internalIP)
		portSuffix := ""
		if internalPort != "80" && internalPort != "443" {
			portSuffix = "-" + internalPort
		}
		targetURL = fmt.Sprintf("%s/http%s/%s%s", base, portSuffix, encryptedStr, actualPath)
	}

	fmt.Printf("[Forward] %s:%s%s -> %s\n", internalIP, internalPort, actualPath, targetURL)

	// 创建新的请求以发送至 WebVPN
	req, err := http.NewRequest(r.Method, targetURL, r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}

	// 复制并过滤请求头
	req.Header.Set("Cookie", cookie)
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Referer", base+"/")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")

	for k, vv := range r.Header {
		lowerK := strings.ToLower(k)
		if lowerK == "content-type" || lowerK == "authorization" || lowerK == "x-requested-with" || lowerK == "accept" {
			req.Header[k] = vv
		}
	}

	// 剔除可能导致 POST /Token 报 400 错误的冲突代理头
	for _, conflictKey := range []string{"content-length", "host", "connection", "proxy-connection"} {
		req.Header.Del(conflictKey)
	}

	fmt.Printf("[Debug Forward Req] Cookie passed: %s\n", req.Header.Get("Cookie"))

	// 执行转发请求
	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("[!] Forward exception: %v\n", err)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	fmt.Printf("[Debug Forward Resp] Status: %d, Set-Cookie: %v\n", resp.StatusCode, resp.Header["Set-Cookie"])

	// 自动轮转合并最新的 Cookie Ticket
	rotateCookies(resp.Cookies())

	// 写回响应头至客户端
	for k, vv := range resp.Header {
		lowerK := strings.ToLower(k)
		
		// 拦截并重写 WebVPN 自身的重定向（例如 Cookie 失效时重定向到 /users/sign_in）
		if lowerK == "location" {
			for _, v := range vv {
				// 如果重定向是根路径且不带 /http/ 或 /wengine-vpn/ 前缀，说明是网关系统自身的重定向（如登录页）
				if strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "/http") && !strings.HasPrefix(v, "/wengine-vpn") {
					baseParsed, _ := url.Parse(base)
					// 将其重写为绝对地址，让浏览器直接请求 WebVPN 网关
					v = fmt.Sprintf("http://%s%s", baseParsed.Hostname(), v)
				} else if strings.HasPrefix(v, "https://") {
					// 降级所有的 HTTPS 绝对重定向为 HTTP，强制手机浏览器留在纯 HTTP 代理闭环中
					v = strings.Replace(v, "https://", "http://", 1)
				}
				w.Header().Add(k, v)
			}
			continue
		}

		if lowerK != "content-length" && lowerK != "transfer-encoding" && lowerK != "content-encoding" && lowerK != "set-cookie" {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}

	// 对文本类的响应体进行 HTTPS 降级替换
	contentType := resp.Header.Get("Content-Type")
	lowerContentType := strings.ToLower(contentType)
	if strings.Contains(lowerContentType, "text/") || strings.Contains(lowerContentType, "javascript") || strings.Contains(lowerContentType, "json") {
		bodyStr := string(bodyBytes)
		baseParsed, _ := url.Parse(base)
		httpBase := fmt.Sprintf("http://%s", baseParsed.Hostname())
		
		// 替换常规 URL
		bodyStr = strings.ReplaceAll(bodyStr, base, httpBase)
		// 替换 JSON 转义 URL
		bodyStr = strings.ReplaceAll(bodyStr, strings.ReplaceAll(base, "/", "\\/"), strings.ReplaceAll(httpBase, "/", "\\/"))
		
		// 兼容可能硬编码的 CAS 登录 HTTPS 地址
		bodyStr = strings.ReplaceAll(bodyStr, "https://cas.guet.edu.cn", "http://cas.guet.edu.cn")
		
		bodyBytes = []byte(bodyStr)
	}

	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(bodyBytes)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(bodyBytes)
}

// 处理从 CONNECT 隧道中解密提取的请求并写入响应
func processTunnelForward(r *http.Request, writer *bufio.Writer, internalIP, internalPort string) {
	// 局域网过滤，拦截本地流量
	if strings.HasPrefix(internalIP, "192.168.") || internalIP == "127.0.0.1" || internalIP == "localhost" {
		_, _ = writer.WriteString("HTTP/1.1 404 Not Found\r\n\r\n")
		_ = writer.Flush()
		return
	}

	stateMu.RLock()
	base := webvpnBase
	cookie := webvpnCookie
	ua := userAgent
	client := httpClient
	stateMu.RUnlock()

	actualPath := r.URL.Path
	if r.URL.RawQuery != "" {
		actualPath += "?" + r.URL.RawQuery
	}

	var targetURL string
	baseParsed, _ := url.Parse(base)
	
	// 判断是否为直接访问 WebVPN 网关自身（例如网关首页或登录页）
	if baseParsed != nil && internalIP == baseParsed.Hostname() {
		targetURL = base + actualPath
	} else if strings.HasPrefix(actualPath, "/http/") || strings.HasPrefix(actualPath, "/http-") || strings.HasPrefix(actualPath, "/wengine-vpn/") {
		targetURL = base + actualPath
	} else {
		encryptedStr := EncryptHost(internalIP)
		portSuffix := ""
		if internalPort != "80" && internalPort != "443" {
			portSuffix = "-" + internalPort
		}
		targetURL = fmt.Sprintf("%s/http%s/%s%s", base, portSuffix, encryptedStr, actualPath)
	}

	fmt.Printf("[Tunnel Forward] %s:%s%s -> %s\n", internalIP, internalPort, actualPath, targetURL)

	req, err := http.NewRequest(r.Method, targetURL, r.Body)
	if err != nil {
		_, _ = writer.WriteString("HTTP/1.1 502 Bad Gateway\r\n\r\n")
		_ = writer.Flush()
		return
	}

	req.Header.Set("Cookie", cookie)
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Referer", base+"/")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")

	for k, vv := range r.Header {
		lowerK := strings.ToLower(k)
		if lowerK == "content-type" || lowerK == "authorization" || lowerK == "x-requested-with" || lowerK == "accept" {
			req.Header[k] = vv
		}
	}

	for _, conflictKey := range []string{"content-length", "host", "connection", "proxy-connection"} {
		req.Header.Del(conflictKey)
	}

	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("[!] Tunnel Forward exception: %v\n", err)
		_, _ = writer.WriteString("HTTP/1.1 502 Bad Gateway\r\n\r\n")
		_ = writer.Flush()
		return
	}
	defer resp.Body.Close()

	rotateCookies(resp.Cookies())

	_, _ = writer.WriteString(fmt.Sprintf("HTTP/1.1 %d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode)))

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return
	}

	// 对文本类的响应体进行 HTTPS 降级替换
	contentType := resp.Header.Get("Content-Type")
	lowerContentType := strings.ToLower(contentType)
	if strings.Contains(lowerContentType, "text/") || strings.Contains(lowerContentType, "javascript") || strings.Contains(lowerContentType, "json") {
		bodyStr := string(bodyBytes)
		baseParsed, _ := url.Parse(base)
		httpBase := fmt.Sprintf("http://%s", baseParsed.Hostname())
		
		bodyStr = strings.ReplaceAll(bodyStr, base, httpBase)
		bodyStr = strings.ReplaceAll(bodyStr, strings.ReplaceAll(base, "/", "\\/"), strings.ReplaceAll(httpBase, "/", "\\/"))
		bodyStr = strings.ReplaceAll(bodyStr, "https://cas.guet.edu.cn", "http://cas.guet.edu.cn")
		
		bodyBytes = []byte(bodyStr)
	}

	for k, vv := range resp.Header {
		lowerK := strings.ToLower(k)
		
		// 拦截并重写 WebVPN 自身的重定向
		if lowerK == "location" {
			for _, v := range vv {
				if strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "/http") && !strings.HasPrefix(v, "/wengine-vpn") {
					baseParsed, _ := url.Parse(base)
					v = fmt.Sprintf("http://%s%s", baseParsed.Hostname(), v)
				} else if strings.HasPrefix(v, "https://") {
					// 降级所有的 HTTPS 重定向为 HTTP
					v = strings.Replace(v, "https://", "http://", 1)
				}
				_, _ = writer.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
			}
			continue
		}

		if lowerK != "content-length" && lowerK != "transfer-encoding" && lowerK != "content-encoding" && lowerK != "set-cookie" {
			for _, v := range vv {
				_, _ = writer.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
			}
		}
	}
	_, _ = writer.WriteString(fmt.Sprintf("Content-Length: %d\r\n\r\n", len(bodyBytes)))
	_, _ = writer.Write(bodyBytes)
	_ = writer.Flush()
}

// 解析并合并响应中的 Set-Cookie 票据
func rotateCookies(cookies []*http.Cookie) {
	if len(cookies) == 0 {
		return
	}

	stateMu.Lock()
	defer stateMu.Unlock()

	// 解析当前的全局 Cookie 字段
	cookieMap := make(map[string]string)
	pairs := strings.Split(webvpnCookie, ";")
	for _, pair := range pairs {
		parts := strings.SplitN(strings.TrimSpace(pair), "=", 2)
		if len(parts) == 2 {
			cookieMap[parts[0]] = parts[1]
		}
	}

	// 合并网关下发的新 Cookie 字段
	changed := false
	for _, c := range cookies {
		if val, exists := cookieMap[c.Name]; !exists || val != c.Value {
			cookieMap[c.Name] = c.Value
			changed = true
		}
	}

	if changed {
		var newPairs []string
		for k, v := range cookieMap {
			newPairs = append(newPairs, fmt.Sprintf("%s=%s", k, v))
		}
		webvpnCookie = strings.Join(newPairs, "; ")
		fmt.Println("[Cookie dynamic rotation] WebVPN Cookie successfully updated with new tickets")
	}
}

// 供移动端（Android Kotlin）直接调用的一键登录、自适应 AES 秘钥提取与代理配置初始化接口
func CasLoginAndInit(casLoginURL string, username string, password string, webvpnBaseURL string, userAgentStr string) (string, error) {
	// 1. 发起 CAS 统一认证
	result, err := PerformCasLogin(casLoginURL, username, password)
	if err != nil {
		return "", err
	}

	// 初始化代理底座参数
	InitProxy(webvpnBaseURL, result.CookieString, userAgentStr)

	// 2. 网关秘钥自适应提取：请求网关 Portal 首页并检测是否存在非默认 AES 秘钥
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	parsedURL, _ := url.Parse(webvpnBaseURL)
	client.Jar.SetCookies(parsedURL, jar.Cookies(parsedURL))

	req, _ := http.NewRequest("GET", webvpnBaseURL+"/portal", nil)
	req.Header.Set("Cookie", result.CookieString)
	req.Header.Set("User-Agent", userAgentStr)

	resp, err := client.Do(req)
	if err == nil {
		defer resp.Body.Close()
		bodyBytes, err := io.ReadAll(resp.Body)
		if err == nil {
			htmlContent := string(bodyBytes)
			extractedKey := ExtractWebVpnAesKey(htmlContent)
			if extractedKey != "wrdvpnisthebest!" {
				SetAesKey(extractedKey)
				fmt.Printf("[Auto Extract Key] 已成功从网关 Portal 动态提取非默认密钥: %s\n", extractedKey)
			}
		}
	}

	return result.CookieString, nil
}

// LoginResult 用于封装给 Android 端的鉴权结果
type LoginResult struct {
	Status    string // 状态: SUCCESS 或 NEED_MFA
	Execution string // CAS 认证流水号或 Cookie 凭证
}

// 供移动端（Android Kotlin）一键调用的双因子 CAS 认证第一阶段接口
// 若返回状态为 "NEED_MFA"，则说明需要进行多因子认证，Kotlin 端应调用 CasSendSmsCode 触发短信，并弹出输入框。
// 此时第二个返回值即为用于第二阶段提交校验的 execution 流水号。
func CasLoginStart(casLoginURL string, username string, password string, webvpnBaseURL string, userAgentStr string, previousCookieStr string) (*LoginResult, error) {
	status, exec, err := performCasLoginStart(casLoginURL, username, password, webvpnBaseURL, previousCookieStr)
	if err != nil {
		return nil, err
	}
	if status == "SUCCESS" {
		// 如果无需二次验证直接登录成功，直接初始化本地代理状态
		InitProxy(webvpnBaseURL, exec, userAgentStr)

		// 必须拉取网关首页以激活 WebVPN 会话，并提取动态 AES 密钥
		jar, _ := cookiejar.New(nil)
		client := &http.Client{Jar: jar, Timeout: 10 * time.Second}
		parsedURL, _ := url.Parse(webvpnBaseURL)
		client.Jar.SetCookies(parsedURL, jar.Cookies(parsedURL))

		req, _ := http.NewRequest("GET", webvpnBaseURL+"/portal", nil)
		req.Header.Set("Cookie", exec)
		req.Header.Set("User-Agent", userAgentStr)

		resp, err := client.Do(req)
		if err == nil {
			defer resp.Body.Close()
			bodyBytes, err := io.ReadAll(resp.Body)
			if err == nil {
				htmlContent := string(bodyBytes)
				extractedKey := ExtractWebVpnAesKey(htmlContent)
				if extractedKey != "wrdvpnisthebest!" {
					SetAesKey(extractedKey)
					fmt.Printf("[Auto Extract Key] 已成功从网关 Portal 动态提取非默认密钥: %s\n", extractedKey)
				}
			}
		}
	}
	return &LoginResult{
		Status:    status,
		Execution: exec,
	}, nil
}

// 供移动端（Android Kotlin）调用的发短信接口
// 在收到 NEED_MFA 后，用户点击“发送验证码”时调用此函数。
func CasSendSmsCode(username string) error {
	return PerformCasSendSmsCode(username)
}

// 供移动端（Android Kotlin）一键调用的双因子 CAS 认证第二阶段接口
// 输入第一阶段返回的 execution 流水号与手机收到的短信验证码，支持是否勾选 rememberMe (7天免密) 与 trustDevice (添加为可信设备)
func CasLoginSubmitMfa(execution string, smsCode string, trustDevice bool, rememberMe bool) (string, error) {
	cookie, err := PerformCasLoginSubmitMfa(execution, smsCode, trustDevice, rememberMe)
	if err != nil {
		return "", err
	}

	// 更新全局 Cookie 配置
	stateMu.Lock()
	webvpnCookie = cookie
	stateMu.Unlock()

	// 同步拉取网关首页解析动态秘钥，同时激活 WebVPN Session
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	parsedURL, _ := url.Parse(mfaBaseURL)
	client.Jar.SetCookies(parsedURL, jar.Cookies(parsedURL))

	req, _ := http.NewRequest("GET", mfaBaseURL+"/portal", nil)
	req.Header.Set("Cookie", cookie)
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err == nil {
		defer resp.Body.Close()
		bodyBytes, err := io.ReadAll(resp.Body)
		if err == nil {
			htmlContent := string(bodyBytes)
			extractedKey := ExtractWebVpnAesKey(htmlContent)
			if extractedKey != "wrdvpnisthebest!" {
				SetAesKey(extractedKey)
				fmt.Printf("[MFA Auto Extract Key] 已成功从网关 Portal 动态提取非默认密钥: %s\n", extractedKey)
			}
		}
	}

	return cookie, nil
}

