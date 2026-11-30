# Add project specific ProGuard rules here.
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# If your project uses WebView with JS, uncomment the following
# and specify the fully qualified class name to the JavaScript interface
# class:
#-keepclassmembers class fqcn.of.javascript.interface.for.webview {
#   public *;
#}

# Uncomment this to preserve the line number information for
# debugging stack traces.
#-keepattributes SourceFile,LineNumberTable

# If you keep the line number information, uncomment this to
# hide the original source file name.
#-renamesourcefileattribute SourceFile

# 解决 Tink 库在 R8/混淆时缺失 javax.annotation 相关的编译警告
-dontwarn javax.annotation.**
# 移除传统 Material 依赖后，抑制 Tink 库引用的编译期 ErrorProne 注解在 R8 中的缺失告警
-dontwarn com.google.errorprone.annotations.**

# 保留 Go 核心 AAR 库的所有类和内部成员，防止混淆导致 JNI 找不到方法 (UnsatisfiedLinkError)
-keep class webvpncore.** { *; }
-keep interface webvpncore.** { *; }

# 保留泛型签名与注解，防止 R8 混淆破坏 Gson 序列化/反序列化
-keepattributes Signature
-keepattributes *Annotation*
-keep class com.google.gson.reflect.TypeToken { *; }
-keep class * extends com.google.gson.reflect.TypeToken
-keepclassmembers enum io.github.stevenwin818.wenginetunnel.ProxyMode {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

# 保留 Gson 序列化模型与枚举，防止 Release R8 混淆破坏配置与账号持久化
-keep class io.github.stevenwin818.wenginetunnel.ProxyConfig { *; }
-keep class io.github.stevenwin818.wenginetunnel.ProxyMode { *; }
-keep class io.github.stevenwin818.wenginetunnel.SavedAccount { *; }