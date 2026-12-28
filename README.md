# 润宝快充控制台

润宝 4G 家充桩的非官方网页控制台：用 Rust 写的单文件无头服务，内嵌自适应手机端的 H5 页面，可运行在 Windows、Linux 或飞牛 fnOS（FPK 应用包）上。

> 本项目为个人自用的第三方客户端，与润宝官方无关；仅用于控制自己账号下的家庭充电桩。接口来自官方 Android APP 的公开网络请求，请自行评估使用风险并遵守相关协议与当地法规。

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-brightgreen.svg)](LICENSE)

## 功能

- **立即启动 / 结束充电**：登录后读取家充桩与枪状态，一键下发启动充电。
- **定时启动**：支持每天重复或单次，到点自动重试；支持 1 分钟后 / 5 分钟后快捷测试。
- **充电数据**：按年月查看充电次数、累计时长、总电量与每日电量柱状图。
- **充电记录**：分页查看历史订单的充电编号、枪号、起止时间、电量、时长与结束原因。
- **NAS 常驻**：可作为飞牛 fnOS 应用安装，后台 24 小时运行，不依赖电脑或手机亮屏。
- **手机 H5 适配**：针对 360px / 390px 手机屏优化，无横向滚动，按钮和选择器适配触控。
- **本地存储**：账号令牌、桩选择、定时任务只保存在本机数据目录，不内置任何账号信息。

## 目录结构

```
.
├── rust-runbao/                 # Rust 服务端与内嵌前端
│   ├── Cargo.toml
│   ├── src/main.rs              # HTTP 服务、润宝接口、定时任务
│   └── static/index.html        # 单文件 H5 控制台
└── fnos-fpk/
    ├── build_fpk.sh             # 编译 Linux 版并打包 .fpk
    ├── README.md                # 飞牛安装说明
    └── runbao-home-charger/     # fnOS 应用源码目录（manifest / cmd / config / app）
```

## 直接运行

需要 Rust 工具链。

```bash
cd rust-runbao
cargo build --release

# Windows 直接双击 target/release/runbao-console.exe
# Linux / NAS：
./target/release/runbao-console --host 0.0.0.0 --port 8765 --data-dir ./data --no-browser
```

启动后浏览器打开 `http://127.0.0.1:8765/`，首次使用手机号 + 短信验证码登录。

常用参数：

| 参数 | 说明 |
| --- | --- |
| `--host <ip>` | 监听地址，默认 `127.0.0.1`；NAS 使用 `0.0.0.0` |
| `--port <port>` | 监听端口，默认 `8765` |
| `--data-dir <dir>` | 配置与日志目录，默认程序所在目录 |
| `--no-browser` | 启动后不自动打开浏览器 |
| `--managed` | 托管模式：隐藏退出/开机自启按钮，拒绝远程退出（fnOS 使用） |

也支持环境变量 `RUNBAO_HOST`、`RUNBAO_PORT`、`RUNBAO_DATA_DIR`、`RUNBAO_NO_BROWSER`、`RUNBAO_MANAGED`。

## 飞牛 fnOS 打包

```bash
bash fnos-fpk/build_fpk.sh
```

脚本会编译 Linux x86_64 可执行文件、自动下载官方 `fnpack 1.2.1` 并生成：

```
润宝快充控制台-fnos-x86_64-<版本>.fpk
```

安装方法见 [fnos-fpk/README.md](fnos-fpk/README.md)。当前 FPK 为 x86_64 架构，服务端口 `8765`，由飞牛应用中心管理启停与开机自启。

## 安全说明

- 默认监听 `127.0.0.1`，只有使用 `--host 0.0.0.0` 时才会对局域网开放。
- 写操作接口要求 `Content-Type: application/json`，并带有 CSP 等基础安全响应头，降低跨站请求风险。
- 请只在可信的家中局域网使用，不要把 `8765` 端口直接映射到公网。
- 配置文件 `runbao_web_config.json` 含登录令牌，已加入 `.gitignore`，请勿提交或分享。

## 免责声明

本项目不对充电结果的可靠性、接口稳定性或账号安全作任何保证；因使用本工具产生的任何直接或间接损失由使用者自行承担。

## 开源协议

[GNU Affero General Public License v3.0](LICENSE)（`AGPL-3.0-only`）。

你可以自由使用、修改和分发本软件；如果修改后通过网络向他人提供服务，需要按 AGPL-3.0 的要求公开对应源代码。
