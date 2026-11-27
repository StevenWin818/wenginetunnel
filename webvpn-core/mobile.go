package webvpncore

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const defaultUserAgent = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Mobile Safari/537.36 EdgA/148.0.0.0"

var (
	reAesKeyCryptoJS = regexp.MustCompile(`(?i)CryptoJS\.enc\.Utf8\.parse\(\s*["']([^"']{16})["']\s*\)`)
	reAesKeyAssign   = regexp.MustCompile(`(?i)(?:key|wengine_key|aes_key)\s*[:=]\s*["']([^"']{16})["']`)
)

// SessionCallback 用于 Go 核心向 Android 端异步推送会话与代理状态变更
type SessionCallback interface {
	OnCookieUpdated(newCookie string)
	OnSessionExpired(reason string)
	OnProxyError(errMsg string)
}

// 全局状态，由读写锁（RWMutex）提供并发安全保护
var (
	stateMu           sync.RWMutex
	webvpnBase        string
	webvpnHost        string
	webvpnCookie      string
	userAgent         string
	activeCasLoginURL string
	activeUsername    string
	activePassword    string
	serverInstance    *http.Server
	httpClient        *http.Client
	sessionCallback   SessionCallback

	// WEngine URL 加密秘钥配置（默认为 wrdvpnisthebest!，支持在登录时动态提取更新）
	aesKeyBytes = []byte("wrdvpnisthebest!")
	aesIVBytes  = []byte("wrdvpnisthebest!")
	aesPrefix   = "77726476706e69737468656265737421"

	// 会话保活与持久化文件路径
	cookieFilePath string        // 持久化保存最新 webvpnCookie 的物理文件路径
	heartbeatStop  chan struct{} // 用于停止后台心跳协程的信号通道

	// 并发重连去重保护（防惊群）
	reconnectMu      sync.Mutex
	reconnectRunning bool
	reconnectDone    chan struct{}
	reconnectSuccess bool
)

// SetSessionCallback 注册/清除 Go 到 Android 的状态回调接口。
func SetSessionCallback(cb SessionCallback) {
	stateMu.Lock()
	sessionCallback = cb
	stateMu.Unlock()
}

func getSessionCallback() SessionCallback {
	stateMu.RLock()
	cb := sessionCallback
	stateMu.RUnlock()
	return cb
}

func notifyCookieUpdated(cookie string) {
	if cb := getSessionCallback(); cb != nil {
		cb.OnCookieUpdated(cookie)
	}
}

func notifySessionExpired(reason string) {
	if cb := getSessionCallback(); cb != nil {
		cb.OnSessionExpired(reason)
	}
}

func notifyProxyError(errMsg string) {
	if cb := getSessionCallback(); cb != nil {
		cb.OnProxyError(errMsg)
	}
}

func clearMfaStateLocked() {
	mfaClient = nil
	mfaCasLoginURL = ""
	mfaBaseURL = ""
	mfaUsername = ""
	mfaPassword = ""
	mfaUserAgent = ""
}

func commitActiveSession(baseURL, casURL, username, password, cookie, ua string) {
	InitProxy(baseURL, cookie, ua)
	stateMu.Lock()
	activeCasLoginURL = casURL
	activeUsername = username
	activePassword = password
	clearMfaStateLocked()
	stateMu.Unlock()
	saveCookieToFile()
	notifyCookieUpdated(cookie)
}

// ResetSession 彻底清理当前内存和磁盘中的会话及 MFA 状态，防止切换账号时串联旧账号凭证。
func ResetSession() {
	stateMu.Lock()
	webvpnCookie = ""
	activeCasLoginURL = ""
	activeUsername = ""
	activePassword = ""
	clearMfaStateLocked()
	aesKeyBytes = []byte("wrdvpnisthebest!")
	aesIVBytes = []byte("wrdvpnisthebest!")
	aesPrefix = "77726476706e69737468656265737421"
	path := cookieFilePath
	stateMu.Unlock()

	if path != "" {
		_ = os.Remove(path)
	}
}

// InitProxy 初始化全局代理配置。可由 Kotlin 侧调用。
func InitProxy(base, cookie, ua string) {
	stateMu.Lock()
	defer stateMu.Unlock()
	webvpnBase = strings.TrimSuffix(strings.TrimSpace(base), "/")
	if parsed, err := url.Parse(webvpnBase); err == nil {
		webvpnHost = parsed.Hostname()
	} else {
		webvpnHost = ""
	}
	webvpnCookie = cookie
	if ua != "" {
		userAgent = ua
	} else if userAgent == "" {
		userAgent = defaultUserAgent
	}

	// 创建带有自定义传输配置的优化版 HTTP 客户端（固定优先 IPv4 拨号，仅限制响应头超时以支持大文件流式传输）
	httpClient = &http.Client{
		Transport: &http.Transport{
			DialContext:           dialConsistent,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // 保持响应状态不变，不进行自动重定向
		},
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
	webvpnCookie = newCookie
	stateMu.Unlock()
	saveCookieToFile()
}

// SetCookieFilePath 设置用于持久化保存 Cookie 的物理文件路径。可由 Kotlin 侧或 PC 调试时调用。
func SetCookieFilePath(path string) {
	stateMu.Lock()
	cookieFilePath = path
	cookie := webvpnCookie
	stateMu.Unlock()
	if cookie != "" && path != "" {
		_ = os.WriteFile(path, []byte(cookie), 0644)
	}
}

// saveCookieToFile 内部辅助函数：将内存中最新的 webvpnCookie 写入持久化文件。
func saveCookieToFile() {
	stateMu.RLock()
	cookie := webvpnCookie
	path := cookieFilePath
	stateMu.RUnlock()

	if path != "" {
		_ = os.WriteFile(path, []byte(cookie), 0644)
	}
	if _, err := os.Stat("webvpn_cookie.txt"); err == nil {
		_ = os.WriteFile("webvpn_cookie.txt", []byte(cookie), 0644)
	}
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
	if m := reAesKeyCryptoJS.FindStringSubmatch(html); len(m) > 1 {
		return m[1]
	}
	if m := reAesKeyAssign.FindStringSubmatch(html); len(m) > 1 {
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

// StartProxy 在指定的本地地址（例如 "127.0.0.1:9999"）同步绑定端口并启动代理服务器
func StartProxy(listenAddr string) error {
	stateMu.Lock()
	if serverInstance != nil {
		stateMu.Unlock()
		return fmt.Errorf("proxy is already running")
	}
	if httpClient == nil || webvpnBase == "" || webvpnCookie == "" {
		stateMu.Unlock()
		return fmt.Errorf("proxy session is not initialized")
	}

	// 同步绑定监听端口，确保端口冲突或无权限时立即向调用方报错
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		stateMu.Unlock()
		return fmt.Errorf("failed to listen on %s: %w", listenAddr, err)
	}

	srv := &http.Server{
		Addr:    listenAddr,
		Handler: http.HandlerFunc(handleProxyRequest),
	}
	serverInstance = srv
	stateMu.Unlock()

	// 启动后台随机 5-8 分钟心跳保活协程
	startHeartbeat()

	go func(s *http.Server, listener net.Listener) {
		serveErr := s.Serve(listener)

		stateMu.Lock()
		if serverInstance == s {
			serverInstance = nil
		}
		stateMu.Unlock()

		stopHeartbeat()

		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			fmt.Printf("[Proxy] ❌ 代理服务异常退出: %v\n", serveErr)
			notifyProxyError(serveErr.Error())
		}
	}(srv, ln)

	return nil
}

// StopProxy 优雅地关闭正在运行的代理服务器
func StopProxy() error {
	// 停止并销毁后台心跳协程
	stopHeartbeat()

	stateMu.Lock()
	srv := serverInstance
	serverInstance = nil
	stateMu.Unlock()

	if srv == nil {
		return nil
	}
	return srv.Close()
}

// startHeartbeat 启动后台保活心跳协程（并发安全，使用 stateMu 与 heartbeatStop 判重）
func startHeartbeat() {
	stateMu.Lock()
	if heartbeatStop != nil {
		stateMu.Unlock()
		return
	}
	stopChan := make(chan struct{})
	heartbeatStop = stopChan
	stateMu.Unlock()

	go func(stop chan struct{}) {
		r := rand.New(rand.NewSource(time.Now().UnixNano()))
		fmt.Println("[Heartbeat] 💓 后台会话保活协程启动成功！")
		for {
			// 随机休眠 5 至 8 分钟 (300 至 480 秒)
			seconds := 300 + r.Intn(180)
			fmt.Printf("[Heartbeat] 💤 随机保活睡眠时长: %d 秒\n", seconds)

			select {
			case <-time.After(time.Duration(seconds) * time.Second):
				checkAndMaintainSession()
			case <-stop:
				fmt.Println("[Heartbeat] 🛑 后台保活心跳协程已优雅停止。")
				return
			}
		}
	}(stopChan)
}

// stopHeartbeat 停止后台保活心跳协程
func stopHeartbeat() {
	stateMu.Lock()
	stopChan := heartbeatStop
	heartbeatStop = nil
	stateMu.Unlock()

	if stopChan != nil {
		close(stopChan)
	}
}

// isSessionExpiredRedirect 判断响应是否为网关会话失效的重定向
func isSessionExpiredRedirect(resp *http.Response) bool {
	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusTemporaryRedirect {
		location := resp.Header.Get("Location")
		if strings.Contains(location, "/login") || strings.Contains(location, "/users/sign_in") || strings.Contains(location, "reAuthLoginView.do") || strings.Contains(location, "authserver") {
			if !strings.Contains(location, "/http") && !strings.Contains(location, "/wengine-vpn") {
				return true
			}
		}
	}
	return false
}

// checkAndMaintainSession 由心跳机制调用，主动探测 WebVPN 的 Session 有效性并自愈
func checkAndMaintainSession() {
	stateMu.RLock()
	base := webvpnBase
	cookie := webvpnCookie
	ua := userAgent
	client := httpClient
	stateMu.RUnlock()

	if base == "" || client == nil {
		return
	}

	// 主动探测目标 URL 直接指向网关根地址，相当于触发全站刷新
	checkURL := base + "/"
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", checkURL, nil)
	if err != nil {
		return
	}

	req.Header.Set("Cookie", cookie)
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Referer", base+"/")
	req.Header.Set("Upgrade-Insecure-Requests", "0")

	fmt.Printf("[Heartbeat] 💓 正在向网关 %s 发起定时保活探测...\n", checkURL)
	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("[Heartbeat] ❌ 保活请求探测异常: %v\n", err)
		return
	}
	defer resp.Body.Close()

	// 如果返回 302 重定向到登录页，说明 Session 已过期，触发自动重连自愈
	if isSessionExpiredRedirect(resp) {
		fmt.Println("[Heartbeat] ⚠️ 检测到会话超时失效，正在发起静默自动重连自愈...")
		if !reconnectSession() {
			notifySessionExpired("WebVPN 会话已过期且自动重连失败，请重新登录")
		}
	} else {
		// 自动轮转最新的 Cookie Ticket
		rotateCookies(resp.Cookies())
		fmt.Printf("[Heartbeat] 🟢 会话状态健康，网关返回状态码: %d\n", resp.StatusCode)
	}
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
	host, _, err := net.SplitHostPort(netloc)
	if err != nil {
		host = netloc
	}

	// 核心拦截：如果目标域名是 WebVPN 或者是 CAS 认证中心，我们主动拒绝建立 HTTPS 隧道！
	// 这样可以强制现代浏览器（Chrome/Edge/Firefox）的 HTTPS 升级特性失败，从而自动回退到纯 HTTP 代理流中
	stateMu.RLock()
	baseHost := webvpnHost
	casURL := activeCasLoginURL
	stateMu.RUnlock()

	casParsed, _ := url.Parse(casURL)
	isGatewayOrCas := (baseHost != "" && host == baseHost) ||
		(casParsed != nil && host == casParsed.Hostname()) ||
		host == "cas.guet.edu.cn"

	if isGatewayOrCas {
		fmt.Printf("[CONNECT Hijack] 拒绝建立指向 %s 的 HTTPS 隧道，以强制浏览器回退至 HTTP\n", host)
		bufrw.WriteString("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		bufrw.Flush()
		return
	}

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

// reconnectSession 执行静默后台会话重连自愈（并发去重，同时间只执行一次实际重连）。
func reconnectSession() bool {
	reconnectMu.Lock()
	if reconnectRunning {
		ch := reconnectDone
		reconnectMu.Unlock()
		<-ch
		reconnectMu.Lock()
		ok := reconnectSuccess
		reconnectMu.Unlock()
		return ok
	}
	reconnectRunning = true
	reconnectDone = make(chan struct{})
	reconnectMu.Unlock()

	ok := doReconnectSession()

	reconnectMu.Lock()
	reconnectSuccess = ok
	close(reconnectDone)
	reconnectRunning = false
	reconnectMu.Unlock()
	return ok
}

func doReconnectSession() bool {
	stateMu.RLock()
	base := webvpnBase
	cookie := webvpnCookie
	casURL := activeCasLoginURL
	user := activeUsername
	pass := activePassword
	ua := userAgent
	stateMu.RUnlock()

	if casURL == "" || user == "" || base == "" {
		fmt.Println("[Silent Reconnect] ❌ 会话参数未初始化，无法自动重连")
		return false
	}

	fmt.Printf("[Silent Reconnect] 🔄 检测到会话失效，正在尝试静默重新认证 (用户名: %s)...\n", user)

	// 使用 performCasLoginStart 发起静默认证 (注入当前的 cookie 以实现快速免密直达)
	status, exec, err := performCasLoginStart(casURL, user, pass, base, ua, cookie)
	if err != nil {
		fmt.Printf("[Silent Reconnect] ❌ 静默重连失败: %v\n", err)
		return false
	}

	if status == "SUCCESS" {
		stateMu.Lock()
		webvpnCookie = exec
		stateMu.Unlock()
		saveCookieToFile()
		notifyCookieUpdated(exec)
		fmt.Println("[Silent Reconnect] 🟢 静默重连成功！会话已完全恢复。")
		return true
	}

	stateMu.Lock()
	clearMfaStateLocked()
	stateMu.Unlock()

	fmt.Printf("[Silent Reconnect] ❌ 静默重连未成功，状态为: %s (可能需要新验证码或授信已过期)\n", status)
	return false
}

func mergeRequestCookies(browserCookie, proxyCookie string) string {
	if browserCookie == "" {
		return proxyCookie
	}
	proxyKeys := parseCookieMap(proxyCookie)
	var finalCookies []string
	for _, part := range strings.Split(browserCookie, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if kv := strings.SplitN(part, "=", 2); len(kv) > 0 {
			if _, exists := proxyKeys[kv[0]]; !exists {
				finalCookies = append(finalCookies, part)
			}
		}
	}
	if proxyCookie != "" {
		finalCookies = append(finalCookies, proxyCookie)
	}
	return strings.Join(finalCookies, "; ")
}

func buildForwardRequest(r *http.Request, targetURL, base, cookie, ua string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequest(r.Method, targetURL, body)
	if err != nil {
		return nil, err
	}
	// 复制客户端原始请求头，剔除可能引发冲突的 hop-by-hop、压缩编码和 HTTPS 升级头
	for k, vv := range r.Header {
		switch strings.ToLower(k) {
		case "content-length", "host", "connection", "proxy-connection", "accept-encoding", "upgrade-insecure-requests":
			continue
		default:
			req.Header[k] = vv
		}
	}
	req.Header.Set("Cookie", mergeRequestCookies(r.Header.Get("Cookie"), cookie))
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Referer", base+"/")
	return req, nil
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
	baseHost := webvpnHost
	cookie := webvpnCookie
	ua := userAgent
	client := httpClient
	stateMu.RUnlock()

	if client == nil || base == "" {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	actualPath := r.URL.Path
	if r.URL.RawQuery != "" {
		actualPath += "?" + r.URL.RawQuery
	}

	var targetURL string
	// 判断是否为直接访问 WebVPN 网关自身（例如网关首页或登录页）
	if baseHost != "" && internalIP == baseHost {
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

	// 缓存请求 Body 以便在失效重试时可以重复读取（最大限制 200MB，请求转发完成后立即置空释放）
	var reqBodyBytes []byte
	var bodyReader io.Reader = r.Body
	canRetryBody := false
	if r.Body == nil || r.Body == http.NoBody {
		canRetryBody = true
	} else {
		contentLength := r.ContentLength
		maxCacheSize := int64(200 * 1024 * 1024) // 200MB
		if contentLength >= 0 && contentLength <= maxCacheSize {
			var readErr error
			reqBodyBytes, readErr = io.ReadAll(r.Body)
			if readErr == nil {
				canRetryBody = true
			}
			bodyReader = bytes.NewReader(reqBodyBytes)
		} else if contentLength > maxCacheSize {
			bodyReader = r.Body
		} else {
			// Chunked 编码或未知长度，最多读取 200MB + 1 字节以探测大小
			limitReader := io.LimitReader(r.Body, maxCacheSize+1)
			tempBytes, readErr := io.ReadAll(limitReader)
			if readErr == nil && int64(len(tempBytes)) <= maxCacheSize {
				reqBodyBytes = tempBytes
				canRetryBody = true
				bodyReader = bytes.NewReader(reqBodyBytes)
			} else {
				bodyReader = io.MultiReader(bytes.NewReader(tempBytes), r.Body)
			}
		}
	}

	// 创建新的请求以发送至 WebVPN
	req, err := buildForwardRequest(r, targetURL, base, cookie, ua, bodyReader)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}

	fmt.Printf("[Debug Forward Req] Cookie keys count: %d\n", len(parseCookieMap(req.Header.Get("Cookie"))))

	// 执行转发请求
	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("[!] Forward exception: %v\n", err)
		w.WriteHeader(http.StatusBadGateway)
		return
	}

	// 核心拦截：检测当前会话是否在运行时失效，并在后台触发静默自愈重连
	if isSessionExpiredRedirect(resp) && canRetryBody {
		fmt.Println("[processForward] ⚠️ 检测到运行时会话失效，启动后台自愈重连...")
		if reconnectSession() {
			stateMu.RLock()
			newCookie := webvpnCookie
			stateMu.RUnlock()

			var retryBody io.Reader = http.NoBody
			if len(reqBodyBytes) > 0 {
				retryBody = bytes.NewReader(reqBodyBytes)
			}
			if retryReq, err := buildForwardRequest(r, targetURL, base, newCookie, ua, retryBody); err == nil {
				fmt.Println("[processForward] 🔄 重新投递自愈重试请求...")
				if retryResp, err := client.Do(retryReq); err == nil {
					drainAndClose(resp.Body, 64*1024)
					resp = retryResp
				} else {
					fmt.Printf("[!] 重试请求失败: %v\n", err)
				}
			}
		} else {
			notifySessionExpired("WebVPN 会话已过期且自动重连失败，请重新登录")
		}
	}
	// 及时释放 200MB 以内的请求体缓存引用
	reqBodyBytes = nil
	defer resp.Body.Close()

	fmt.Printf("[Debug Forward Resp] Status: %d, Set-Cookie count: %d\n", resp.StatusCode, len(resp.Header["Set-Cookie"]))

	// 自动轮转合并最新的网关 Cookie Ticket
	if !isSessionExpiredRedirect(resp) {
		rotateCookies(resp.Cookies())
	}

	// 写回响应头至客户端
	for k, vv := range resp.Header {
		lowerK := strings.ToLower(k)

		// 拦截并重写 WebVPN 自身的重定向（例如 Cookie 失效时重定向到 /users/sign_in）
		if lowerK == "location" {
			for _, v := range vv {
				// 如果重定向是根路径且不带 /http/ 或 /wengine-vpn/ 前缀，说明是网关系统自身的重定向（如登录页）
				if strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "/http") && !strings.HasPrefix(v, "/wengine-vpn") {
					v = fmt.Sprintf("http://%s%s", baseHost, v)
				} else if strings.HasPrefix(v, "https://") {
					// 降级所有的 HTTPS 绝对重定向为 HTTP，强制手机浏览器留在纯 HTTP 代理闭环中
					v = strings.ReplaceAll(v, "https://", "http://")
				}
				w.Header().Add(k, v)
			}
			continue
		}

		// 仅放行被代理内网业务站点的 Set-Cookie（剥离 Secure 以适配本地 HTTP 代理），网关自身 Cookie 由 Go 托管
		if lowerK == "set-cookie" {
			for _, v := range vv {
				cookieName := strings.SplitN(strings.TrimSpace(v), "=", 2)[0]
				if cookieName != "" && !isGatewayCookieName(cookieName) {
					w.Header().Add(k, stripSecureCookieAttr(v))
				}
			}
			continue
		}

		// 强行阻断 HSTS 以及 CSP 响应头，阻止现代浏览器缓存并自动升级至 HTTPS 协议
		if lowerK != "content-length" && lowerK != "transfer-encoding" && lowerK != "content-encoding" &&
			lowerK != "strict-transport-security" && lowerK != "content-security-policy" && lowerK != "x-webkit-csp" {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
	}

	// 非文本/脚本/JSON 响应直接流式透传，避免大文件/媒体整包读入内存
	contentType := resp.Header.Get("Content-Type")
	lowerContentType := strings.ToLower(contentType)
	isTextResponse := strings.Contains(lowerContentType, "text/") ||
		strings.Contains(lowerContentType, "javascript") ||
		strings.Contains(lowerContentType, "json")

	if !isTextResponse {
		if cl := resp.Header.Get("Content-Length"); cl != "" {
			w.Header().Set("Content-Length", cl)
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
		return
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}

	// 对文本类的响应体进行 HTTPS 降级替换
	bodyStr := string(bodyBytes)
	httpBase := "http://" + baseHost
	bodyStr = strings.ReplaceAll(bodyStr, base, httpBase)
	bodyStr = strings.ReplaceAll(bodyStr, strings.ReplaceAll(base, "/", "\\/"), strings.ReplaceAll(httpBase, "/", "\\/"))
	bodyStr = strings.ReplaceAll(bodyStr, "https://cas.guet.edu.cn", "http://cas.guet.edu.cn")
	bodyBytes = []byte(bodyStr)

	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(bodyBytes)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(bodyBytes)
}

func isGatewayCookieName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(lower, "wengine_vpn_ticket") {
		return true
	}
	switch lower {
	case "route", "refresh", "show_vpn", "heartbeat", "show_faq":
		return true
	default:
		return false
	}
}

func stripSecureCookieAttr(setCookieVal string) string {
	parts := strings.Split(setCookieVal, ";")
	kept := make([]string, 0, len(parts))
	for _, p := range parts {
		if strings.EqualFold(strings.TrimSpace(p), "secure") {
			continue
		}
		kept = append(kept, p)
	}
	return strings.Join(kept, ";")
}

// 解析并合并响应中的网关 Set-Cookie 票据
func rotateCookies(cookies []*http.Cookie) {
	if len(cookies) == 0 {
		return
	}

	stateMu.Lock()
	cookieMap := parseCookieMap(webvpnCookie)
	changed := false
	for _, c := range cookies {
		if c.Name == "" || !isGatewayCookieName(c.Name) {
			continue
		}
		if val, exists := cookieMap[c.Name]; !exists || val != c.Value {
			cookieMap[c.Name] = c.Value
			changed = true
		}
	}

	var updatedCookie string
	if changed {
		webvpnCookie = formatCookieMap(cookieMap)
		updatedCookie = webvpnCookie
		fmt.Println("[Cookie dynamic rotation] WebVPN Cookie successfully updated with new tickets")
	}
	stateMu.Unlock()

	if changed {
		saveCookieToFile()
		notifyCookieUpdated(updatedCookie)
	}
}

func isGatewayAuthURL(rawURL string) bool {
	if rawURL == "" {
		return false
	}
	if strings.Contains(rawURL, "authserver/login") ||
		strings.Contains(rawURL, "reAuthLoginView.do") ||
		strings.Contains(rawURL, "isMultifactor=true") ||
		strings.Contains(rawURL, "cas_login") {
		return true
	}
	if (strings.Contains(rawURL, "/login") || strings.Contains(rawURL, "/users/sign_in") || strings.Contains(rawURL, "authserver")) &&
		!strings.Contains(rawURL, "/http") && !strings.Contains(rawURL, "/wengine-vpn") {
		return true
	}
	return false
}

// verifySessionAndExtractKey 严格验证 WebVPN 会话真实有效并动态提取网关 AES 密钥。
// 不允许直接信任客户端自注入的 Cookie，必须通过网关真实 HTTP 响应验活。
func verifySessionAndExtractKey(webvpnBaseURL, cookieStr, ua string) (string, error) {
	return verifySessionWithClient(nil, webvpnBaseURL, cookieStr, ua)
}

// verifySessionWithClient 优先复用登录阶段已建立的 Transport 连接池和 CookieJar 执行网关验活，
// 避免新建连接切换出口 IP 触发网关 logoutByIpChange 风控。
func verifySessionWithClient(existingClient *http.Client, webvpnBaseURL, cookieStr, ua string) (string, error) {
	base := strings.TrimSuffix(strings.TrimSpace(webvpnBaseURL), "/")
	if base == "" {
		return "", fmt.Errorf("WebVPN 网关地址为空")
	}
	if strings.TrimSpace(cookieStr) == "" {
		return "", fmt.Errorf("会话 Cookie 为空")
	}
	parsedBase, err := url.Parse(base)
	if err != nil || parsedBase.Scheme == "" || parsedBase.Host == "" {
		return "", fmt.Errorf("WebVPN 网关地址格式无效: %s", webvpnBaseURL)
	}
	if ua == "" {
		ua = defaultUserAgent
	}

	var jar http.CookieJar
	var transport http.RoundTripper
	if existingClient != nil && existingClient.Transport != nil && existingClient.Jar != nil {
		jar = existingClient.Jar
		transport = existingClient.Transport
	} else {
		newJar, jarErr := cookiejar.New(nil)
		if jarErr != nil {
			return "", fmt.Errorf("创建 CookieJar 失败: %w", jarErr)
		}
		injectCookiesToJar(newJar, base, cookieStr)
		jar = newJar
		transport = newFingerprintTransport()
	}

	client := &http.Client{
		Transport: transport,
		Jar:       jar,
		Timeout:   10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			if isGatewayAuthURL(req.URL.String()) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	probe := func(target string) (*http.Response, error) {
		req, err := http.NewRequest("GET", target, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		return client.Do(req)
	}

	resp, err := probe(base + "/")
	if err != nil {
		return "", fmt.Errorf("请求网关首页验证会话失败: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		resp, err = probe(base + "/portal")
		if err != nil {
			return "", fmt.Errorf("请求网关验证会话失败: %w", err)
		}
	}
	defer resp.Body.Close()

	if isSessionExpiredRedirect(resp) || isGatewayAuthURL(resp.Header.Get("Location")) {
		return "", fmt.Errorf("网关会话未生效或已过期（重定向至: %s）", resp.Header.Get("Location"))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("网关会话校验失败，返回状态码: %d", resp.StatusCode)
	}

	finalURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	if isGatewayAuthURL(finalURL) {
		return "", fmt.Errorf("网关会话校验失败，当前位于认证页面: %s", finalURL)
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return "", fmt.Errorf("读取网关响应失败: %w", err)
	}
	htmlContent := string(bodyBytes)

	if FindInputValueByID(htmlContent, "execution") != "" &&
		(FindInputValueByID(htmlContent, "pwdEncryptSalt") != "" || FindInputValueByID(htmlContent, "pwdDefaultEncryptSalt") != "") {
		return "", fmt.Errorf("网关返回 CAS 登录表单，会话未生效")
	}
	if strings.Contains(htmlContent, "/users/sign_in") && strings.Contains(htmlContent, "password") {
		return "", fmt.Errorf("网关返回登录表单，会话未生效")
	}

	extractedKey := ExtractWebVpnAesKey(htmlContent)
	SetAesKey(extractedKey)
	if extractedKey != "wrdvpnisthebest!" {
		fmt.Printf("[Auto Extract Key] 已成功从网关 Portal 动态提取非默认密钥: %s\n", extractedKey)
	}

	mergedCookie := mergeCookieStrings(cookieStr, jar.Cookies(parsedBase), resp.Cookies())
	return mergedCookie, nil
}

// 供移动端（Android Kotlin）直接调用的一键登录、自适应 AES 秘钥提取与代理配置初始化接口
func CasLoginAndInit(casLoginURL string, username string, password string, webvpnBaseURL string, userAgentStr string) (string, error) {
	ua := userAgentStr
	if ua == "" {
		ua = defaultUserAgent
	}

	// 1. 发起 CAS 统一认证
	effectiveCasURL := ensureCasServiceURL(casLoginURL, webvpnBaseURL)
	result, err := PerformCasLogin(effectiveCasURL, username, password)
	if err != nil {
		return "", err
	}

	verifiedCookie, err := verifySessionAndExtractKey(webvpnBaseURL, result.CookieString, ua)
	if err != nil {
		return "", err
	}

	commitActiveSession(webvpnBaseURL, casLoginURL, username, password, verifiedCookie, ua)
	return verifiedCookie, nil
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
	ua := userAgentStr
	if ua == "" {
		ua = defaultUserAgent
	}

	status, exec, err := performCasLoginStart(casLoginURL, username, password, webvpnBaseURL, ua, previousCookieStr)
	if err != nil {
		return nil, err
	}
	if status == "SUCCESS" {
		commitActiveSession(webvpnBaseURL, casLoginURL, username, password, exec, ua)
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
	cookie, casURL, baseURL, user, pass, ua, err := performCasLoginSubmitMfaInternal(execution, smsCode, trustDevice, rememberMe)
	if err != nil {
		return "", err
	}

	commitActiveSession(baseURL, casURL, user, pass, cookie, ua)
	return cookie, nil
}
