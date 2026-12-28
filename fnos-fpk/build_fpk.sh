#!/bin/bash
# 编译 Linux 可执行文件并打成 fnOS FPK
set -e
ROOT="$(cd "$(dirname "$0")" && pwd)"
PROJ="$(cd "$ROOT/.." && pwd)"
export PATH="$HOME/.cargo/bin:$HOME/bin:$PATH"

FNPACK="$ROOT/tools/fnpack"
if [ ! -x "$FNPACK" ]; then
  echo ">> 下载 fnpack 1.2.1..."
  mkdir -p "$ROOT/tools"
  curl -fsSL -o "$FNPACK" "https://static2.fnnas.com/fnpack/fnpack-1.2.1-linux-amd64"
  chmod +x "$FNPACK"
fi

cd "$PROJ/rust-runbao"
cargo build --release
cp target/release/runbao-console "$ROOT/runbao-home-charger/app/server/runbao-console"
chmod 755 "$ROOT/runbao-home-charger/app/server/runbao-console"

cd "$ROOT"
rm -f runbao-home-charger.fpk
"$FNPACK" build --directory runbao-home-charger
VER=$(awk -F= '/^version/{gsub(/ /,"",$2);print $2}' runbao-home-charger/manifest)
cp runbao-home-charger.fpk "润宝快充控制台-fnos-x86_64-${VER}.fpk"
ls -lh "润宝快充控制台-fnos-x86_64-${VER}.fpk"
