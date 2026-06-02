package webvpncore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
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

	// 新增：用于会话保活与自愈重连的全局变量
	mfaPassword    string        // 密码凭证（用于会话失效后静默重连的密码登录 fallback）
	cookieFilePath string        // 持久化保存最新 webvpnCookie 的物理文件路径
	heartbeatStop  chan struct{} // 用于停止后台心跳协程的信号通道
	heartbeatOnce  sync.Once     // 确保保活心跳协程在整个生命周期中仅被启动一次
)

// InitProxy 初始化全局代理配置。可由 Kotlin 侧调用。
func InitProxy(base, cookie, ua string) {
	stateMu.Lock()
	defer stateMu.Unlock()
	webvpnBase = strings.TrimSuffix(base, "/")
	webvpnCookie = cookie
	if ua != "" {
		userAgent = ua
	} else if userAgent == "" {
		userAgent = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Mobile Safari/537.36 EdgA/148.0.0.0"
	}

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

	// 启动后台随机 5-8 分钟心跳保活协程
	startHeartbeat()

	return serverInstance.ListenAndServe()
}

// StopProxy 优雅地关闭正在运行的代理服务器
func StopProxy() error {
	// 停止并销毁后台心跳协程
	stopHeartbeat()

	stateMu.Lock()
	defer stateMu.Unlock()
	if serverInstance == nil {
		return nil
	}
	err := serverInstance.Close()
	serverInstance = nil
	return err
}

// startHeartbeat 启动后台保活心跳协程
func startHeartbeat() {
	heartbeatOnce.Do(func() {
		stateMu.Lock()
		heartbeatStop = make(chan struct{})
		stopChan := heartbeatStop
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
	})
}

// stopHeartbeat 停止后台保活心跳协程
func stopHeartbeat() {
	stateMu.Lock()
	defer stateMu.Unlock()
	if heartbeatStop != nil {
		close(heartbeatStop)
		heartbeatStop = nil
		// 允许在下一次连接重新生成
		heartbeatOnce = sync.Once{}
	}
}

// checkAndMaintainSession 由心跳机制调用，主动探测 WebVPN 的 Session 有效性并自愈
func checkAndMaintainSession() {
	stateMu.RLock()
	base := webvpnBase
	cookie := webvpnCookie
	ua := userAgent
	client := httpClient
	stateMu.RUnlock()

	if base == "" {
		return
	}

	// 主动探测目标 URL 直接指向网关根地址，相当于触发全站刷新
	checkURL := base + "/"
	req, err := http.NewRequest("GET", checkURL, nil)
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

	// 自动轮转最新的 Cookie Ticket
	rotateCookies(resp.Cookies())

	// 如果返回 302 重定向到登录页，说明 Session 已过期，触发自动重连自愈
	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusTemporaryRedirect {
		location := resp.Header.Get("Location")
		if strings.Contains(location, "/login") || strings.Contains(location, "/users/sign_in") || strings.Contains(location, "reAuthLoginView.do") {
			if !strings.Contains(location, "/http") && !strings.Contains(location, "/wengine-vpn") {
				fmt.Println("[Heartbeat] ⚠️ 检测到会话超时失效，正在发起静默自动重连自愈...")
				reconnectSession()
			}
		}
	} else {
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
	base := webvpnBase
	casURL := mfaCasLoginURL
	stateMu.RUnlock()
	
	baseParsed, _ := url.Parse(base)
	casParsed, _ := url.Parse(casURL)

	isGatewayOrCas := false
	if baseParsed != nil && host == baseParsed.Hostname() {
		isGatewayOrCas = true
	}
	if casParsed != nil && host == casParsed.Hostname() {
		isGatewayOrCas = true
	}
	if host == "cas.guet.edu.cn" {
		isGatewayOrCas = true
	}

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

// reconnectSession 执行静默后台会话重连自愈。
// 返回重连是否成功。
func reconnectSession() bool {
	stateMu.RLock()
	base := webvpnBase
	cookie := webvpnCookie
	pass := mfaPassword
	stateMu.RUnlock()

	if mfaCasLoginURL == "" || mfaUsername == "" {
		fmt.Println("[Silent Reconnect] ❌ MFA 登录会话参数未初始化，无法自动重连")
		return false
	}

	fmt.Printf("[Silent Reconnect] 🔄 检测到会话失效，正在尝试静默重新认证 (用户名: %s)...\n", mfaUsername)

	// 使用 performCasLoginStart 发起静默认证 (注入当前的 cookie 以实现快速免密直达)
	status, exec, err := performCasLoginStart(mfaCasLoginURL, mfaUsername, pass, base, cookie)
	if err != nil {
		fmt.Printf("[Silent Reconnect] ❌ 静默重连失败: %v\n", err)
		return false
	}

	if status == "SUCCESS" {
		stateMu.Lock()
		webvpnCookie = exec
		stateMu.Unlock()
		saveCookieToFile()
		fmt.Println("[Silent Reconnect] 🟢 静默重连成功！会话已完全恢复。")
		return true
	}

	fmt.Printf("[Silent Reconnect] ❌ 静默重连未成功，状态为: %s (可能需要新验证码或授信已过期)\n", status)
	return false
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

	// 缓存请求 Body 以便在失效重试时可以重复读取（最大限制 200MB 防止 OOM）
	var reqBodyBytes []byte
	var bodyReader io.Reader = r.Body
	if r.Body != nil {
		contentLength := r.ContentLength
		maxCacheSize := int64(200 * 1024 * 1024) // 200MB
		if contentLength >= 0 && contentLength <= maxCacheSize {
			reqBodyBytes, _ = io.ReadAll(r.Body)
			bodyReader = bytes.NewReader(reqBodyBytes)
		} else if contentLength > maxCacheSize {
			bodyReader = r.Body
		} else {
			// Chunked 编码或未知长度，最多读取 200MB + 1 字节以探测大小
			limitReader := io.LimitReader(r.Body, maxCacheSize+1)
			tempBytes, _ := io.ReadAll(limitReader)
			if int64(len(tempBytes)) <= maxCacheSize {
				reqBodyBytes = tempBytes
				bodyReader = bytes.NewReader(reqBodyBytes)
			} else {
				bodyReader = io.MultiReader(bytes.NewReader(tempBytes), r.Body)
			}
		}
	}

	// 创建新的请求以发送至 WebVPN
	req, err := http.NewRequest(r.Method, targetURL, bodyReader)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}

	// 复制客户端所有的原始请求头，保留 Token、X-Requested-With 等各种 API 认证必需的头
	for k, vv := range r.Header {
		lowerK := strings.ToLower(k)
		// 剔除可能导致 POST 异常或冲突的 hop-by-hop 和特殊请求头
		// 强制剔除 accept-encoding，防止后端返回 gzip/br 压缩数据导致我们在替换字符串时破坏二进制数据（从而出现乱码）
		// 强制剔除 upgrade-insecure-requests，防止服务器识别到并强推 HTTPS 重定向
		if lowerK != "content-length" && lowerK != "host" && lowerK != "connection" && lowerK != "proxy-connection" && lowerK != "accept-encoding" && lowerK != "upgrade-insecure-requests" {
			req.Header[k] = vv
		}
	}

	// 合并 Cookie：保留浏览器自身的 Cookie（如前端 JS 写入的 JWTUser 等），并追加 WebVPN 的认证 Cookie
	browserCookie := r.Header.Get("Cookie")
	if browserCookie != "" {
		// 为了防止浏览器发送的过期 wengine_vpn_ticket 或冲突 Cookie 导致后端认证失败，我们需要去重
		// 解析代理内部的 WebVPN Cookie 键名
		proxyKeys := make(map[string]bool)
		for _, part := range strings.Split(cookie, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			kv := strings.SplitN(part, "=", 2)
			if len(kv) > 0 {
				proxyKeys[kv[0]] = true
			}
		}

		// 遍历浏览器的 Cookie，仅保留代理中没有的 Cookie
		var finalCookies []string
		for _, part := range strings.Split(browserCookie, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			kv := strings.SplitN(part, "=", 2)
			if len(kv) > 0 && !proxyKeys[kv[0]] {
				finalCookies = append(finalCookies, part)
			}
		}

		// 追加代理的最新有效 Cookie
		finalCookies = append(finalCookies, cookie)
		req.Header.Set("Cookie", strings.Join(finalCookies, "; "))
	} else {
		req.Header.Set("Cookie", cookie)
	}

	// 覆写少部分强制要求的请求头
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Referer", base+"/")

	fmt.Printf("[Debug Forward Req] Cookie passed: %s\n", req.Header.Get("Cookie"))

	// 执行转发请求
	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("[!] Forward exception: %v\n", err)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// 核心拦截：检测当前会话是否在运行时失效，并在后台触发静默自愈重连
	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusTemporaryRedirect {
		location := resp.Header.Get("Location")
		if strings.Contains(location, "/login") || strings.Contains(location, "/users/sign_in") || strings.Contains(location, "reAuthLoginView.do") {
			if !strings.Contains(location, "/http") && !strings.Contains(location, "/wengine-vpn") {
				// 仅在无 Body 或 Body 成功缓存在内存中时进行自愈重试，防止破坏大文件流式上传
				if r.Body == nil || len(reqBodyBytes) > 0 {
					fmt.Println("[processForward] ⚠️ 检测到运行时会话失效，启动后台自愈重连...")
					if reconnectSession() {
						stateMu.RLock()
						newCookie := webvpnCookie
						stateMu.RUnlock()

						// 创建重试请求
						retryReq, err := http.NewRequest(r.Method, targetURL, bytes.NewReader(reqBodyBytes))
						if err == nil {
							for k, vv := range r.Header {
								lowerK := strings.ToLower(k)
								if lowerK != "content-length" && lowerK != "host" && lowerK != "connection" && lowerK != "proxy-connection" && lowerK != "accept-encoding" && lowerK != "upgrade-insecure-requests" {
									retryReq.Header[k] = vv
								}
							}

							browserCookie := r.Header.Get("Cookie")
							if browserCookie != "" {
								proxyKeys := make(map[string]bool)
								for _, part := range strings.Split(newCookie, ";") {
									part = strings.TrimSpace(part)
									if part != "" {
										kv := strings.SplitN(part, "=", 2)
										if len(kv) > 0 {
											proxyKeys[kv[0]] = true
										}
									}
								}
								var finalCookies []string
								for _, part := range strings.Split(browserCookie, ";") {
									part = strings.TrimSpace(part)
									if part != "" {
										kv := strings.SplitN(part, "=", 2)
										if len(kv) > 0 && !proxyKeys[kv[0]] {
											finalCookies = append(finalCookies, part)
										}
									}
								}
								finalCookies = append(finalCookies, newCookie)
								retryReq.Header.Set("Cookie", strings.Join(finalCookies, "; "))
							} else {
								retryReq.Header.Set("Cookie", newCookie)
							}

							retryReq.Header.Set("User-Agent", ua)
							retryReq.Header.Set("Referer", base+"/")

							fmt.Println("[processForward] 🔄 重新投递自愈重试请求...")
							retryResp, err := client.Do(retryReq)
							if err == nil {
								// 核心：在覆写前，必须关闭原始已弃用的旧响应 Body，防止连接泄露！
								resp.Body.Close()
								
								resp = retryResp
								// 再次自动轮转最新 Cookie
								rotateCookies(resp.Cookies())
							} else {
								fmt.Printf("[!] 重试请求失败: %v\n", err)
							}
						}
					}
				}
			}
		}
	}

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
					v = strings.ReplaceAll(v, "https://", "http://")
				}
				w.Header().Add(k, v)
			}
			continue
		}

		// 强行阻断 HSTS 以及 CSP 响应头，阻止现代浏览器缓存并自动升级至 HTTPS 协议
		if lowerK != "content-length" && lowerK != "transfer-encoding" && lowerK != "content-encoding" && lowerK != "set-cookie" &&
			lowerK != "strict-transport-security" && lowerK != "content-security-policy" && lowerK != "x-webkit-csp" {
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


// 解析并合并响应中的 Set-Cookie 票据
func rotateCookies(cookies []*http.Cookie) {
	if len(cookies) == 0 {
		return
	}

	stateMu.Lock()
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
	stateMu.Unlock()

	if changed {
		saveCookieToFile()
	}
}

// 供移动端（Android Kotlin）直接调用的一键登录、自适应 AES 秘钥提取与代理配置初始化接口
func CasLoginAndInit(casLoginURL string, username string, password string, webvpnBaseURL string, userAgentStr string) (string, error) {
	// 1. 发起 CAS 统一认证
	result, err := PerformCasLogin(casLoginURL, username, password)
	if err != nil {
		return "", err
	}

	stateMu.Lock()
	mfaPassword = password
	stateMu.Unlock()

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

