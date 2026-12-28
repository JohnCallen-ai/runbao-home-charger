#!/bin/bash
# 编译 Linux 可执行文件并打成 fnOS FPK
set -e
ROOT="$(cd "$(dirname "$0")" && pwd)"
PROJ="$(cd "$ROOT/.." && pwd)"
APP="$ROOT/runbao-home-charger"
export PATH="$HOME/.cargo/bin:$HOME/bin:$PATH"

FNPACK="$ROOT/tools/fnpack"
if [ ! -x "$FNPACK" ]; then
  echo ">> 下载 fnpack 1.2.1..."
  mkdir -p "$ROOT/tools"
  curl -fsSL --retry 6 --retry-delay 3 --retry-all-errors -o "$FNPACK" "https://static2.fnnas.com/fnpack/fnpack-1.2.1-linux-amd64"
  chmod +x "$FNPACK"
fi

fetch_icon() {
  local dest="$1" url="$2"
  if [ ! -s "$dest" ]; then
    echo ">> 下载图标 $(basename "$dest")..."
    mkdir -p "$(dirname "$dest")"
    curl -fsSL --retry 6 --retry-delay 3 --retry-all-errors -o "$dest" "$url"
  fi
}
fetch_icon "$APP/ICON.PNG" "https://aka.doubaocdn.com/s/XGwVeQApxL"
fetch_icon "$APP/ICON_256.PNG" "https://aka.doubaocdn.com/s/fFVK4QshIj"
fetch_icon "$APP/app/ui/images/icon_256.png" "https://aka.doubaocdn.com/s/xQTa9oU0jN"
fetch_icon "$APP/app/ui/images/icon_64.png" "https://aka.doubaocdn.com/s/S3EMszEVqW"

cd "$PROJ/rust-runbao"
cargo build --release
mkdir -p "$APP/app/server"
cp target/release/runbao-console "$APP/app/server/runbao-console"
chmod 755 "$APP/app/server/runbao-console"

cd "$ROOT"
rm -f runbao-home-charger.fpk
"$FNPACK" build --directory runbao-home-charger
VER=$(awk -F= '/^version/{gsub(/ /,"",$2);print $2}' "$APP/manifest")
cp runbao-home-charger.fpk "润宝快充控制台-fnos-x86_64-${VER}.fpk"
ls -lh "润宝快充控制台-fnos-x86_64-${VER}.fpk"
