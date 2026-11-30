gomobile bind -target=android/arm64,android/amd64 -androidapi 31 -v -ldflags="-s -w" -trimpath -o webvpncore.aar .
move /Y *.aar ..\app\libs\
move /Y *.jar ..\app\libs\

