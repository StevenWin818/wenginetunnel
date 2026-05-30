gomobile bind -target=android/arm64  -androidapi 31 -v -ldflags="-s -w" -trimpath -o webvpncore.aar .
move *.aar ..\app\libs\
move *.jar ..\app\libs\

