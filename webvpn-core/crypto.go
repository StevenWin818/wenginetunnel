package webvpncore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
)

// RandomNString 生成指定长度的随机混淆字符串
func RandomNString(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	result := make([]byte, n)
	for i := range result {
		num, err := rand.Int(rand.Reader, big.NewInt(int64(len(letters))))
		if err != nil {
			result[i] = letters[0]
		} else {
			result[i] = letters[num.Int64()]
		}
	}
	return string(result)
}

// 进行 PKCS7 格式对齐填充
func PKCS7Padding(text []byte, blockSize int) []byte {
	padding := blockSize - len(text)%blockSize
	paddingText := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(text, paddingText...)
}

// 去除解密后明文的 PKCS7 填充
func PKCS7UnPadding(origData []byte) ([]byte, error) {
	length := len(origData)
	if length == 0 {
		return nil, errors.New("解密原始数据为空")
	}
	unPadding := int(origData[length-1])
	if unPadding == 0 || unPadding > length || unPadding > aes.BlockSize {
		return nil, errors.New("去除填充长度校验失败")
	}
	for i := length - unPadding; i < length; i++ {
		if origData[i] != byte(unPadding) {
			return nil, errors.New("去除填充字节校验失败")
		}
	}
	return origData[:(length - unPadding)], nil
}

// 学校金智 CAS 统一身份认证密码加密机制
// 使用 pwdEncryptSalt 作为密钥，加密 RandomNString(64) + Password
func CasEncryptPassword(password string, salt string) (string, error) {
	keyBytes := []byte(salt)
	// 确保密钥长度为 16 字节（AES-128）
	if len(keyBytes) > 16 {
		keyBytes = keyBytes[:16]
	} else if len(keyBytes) < 16 {
		// 不足则用 '0' 补齐
		paddedKey := make([]byte, 16)
		copy(paddedKey, keyBytes)
		keyBytes = paddedKey
	}

	// 64 字节随机混淆盐 + 密码明文
	mixedText := RandomNString(64) + password
	textBytes := []byte(mixedText)

	// 随机 16 字节 IV
	ivBytes := []byte(RandomNString(16))

	block, err := aes.NewCipher(keyBytes)
	if err != nil {
		return "", err
	}

	paddedText := PKCS7Padding(textBytes, block.BlockSize())
	blockMode := cipher.NewCBCEncrypter(block, ivBytes)
	result := make([]byte, len(paddedText))
	blockMode.CryptBlocks(result, paddedText)

	return base64.StdEncoding.EncodeToString(result), nil
}

// 本地安全凭证加密（附带随机首块 IV，利用第一分组解密损毁机制防还原）
func LocalSecureEncrypt(plaintext string, key []byte) (string, error) {
	iv := []byte(RandomNString(aes.BlockSize))
	mixedText := RandomNString(64) + plaintext

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	paddedText := PKCS7Padding([]byte(mixedText), block.BlockSize())
	blockMode := cipher.NewCBCEncrypter(block, iv)
	ciphertext := make([]byte, len(paddedText))
	blockMode.CryptBlocks(ciphertext, paddedText)

	// 将 IV 附加在密文头部一并 Base64 编码，解密时第一分组会因为 IV 错位自然损毁
	finalResult := append(iv, ciphertext...)
	return base64.StdEncoding.EncodeToString(finalResult), nil
}

// 本地安全凭证解密
func LocalSecureDecrypt(cryptoText string, key []byte) (string, error) {
	ciphertext, err := base64.StdEncoding.DecodeString(cryptoText)
	if err != nil {
		return "", err
	}
	if len(ciphertext) < aes.BlockSize*2 || len(ciphertext)%aes.BlockSize != 0 {
		return "", errors.New("密文数据长度不合法")
	}

	// 提取头部 16 字节作为 IV
	iv := ciphertext[:aes.BlockSize]
	ciphertext = ciphertext[aes.BlockSize:]

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	blockMode := cipher.NewCBCDecrypter(block, iv)
	decrypted := make([]byte, len(ciphertext))
	blockMode.CryptBlocks(decrypted, ciphertext)

	unpadded, err := PKCS7UnPadding(decrypted)
	if err != nil {
		return "", err
	}

	if len(unpadded) < 64 {
		return "", errors.New("解密数据长度损坏")
	}
	return string(unpadded[64:]), nil
}

// 针对 WebVPN 目标 IP/域名进行 AES-CFB 加密并转为 16 进制
func WebvpnUrlEncrypt(targetHost string, key []byte, iv []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	// CFB 模式不需要 PKCS7 填充，因为它是流密码模式
	ciphertext := make([]byte, len(targetHost))
	stream := cipher.NewCFBEncrypter(block, iv)
	stream.XORKeyStream(ciphertext, []byte(targetHost))

	return hex.EncodeToString(ciphertext), nil
}

// 解密 WebVPN 的 16 进制目标路由
func WebvpnUrlDecrypt(hexCiphertext string, key []byte, iv []byte) (string, error) {
	ciphertext, err := hex.DecodeString(hexCiphertext)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	plaintext := make([]byte, len(ciphertext))
	stream := cipher.NewCFBDecrypter(block, iv)
	stream.XORKeyStream(plaintext, ciphertext)

	return string(plaintext), nil
}
