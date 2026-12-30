# DBX Capture（DBX 网络抓包）

仿 Fiddler / Charles 的 DBX 网络抓包插件：通过 Rust sidecar 内置 MITM 代理，实时查看并操作
桌面与 Android 移动端的 HTTP / HTTPS / HTTP2 / WebSocket 流量，支持重放、Map Local 与 HAR 导出。

> 插件开发指南（manifest 字段 / Host API / sidecar / 打包 / 发布）见
> [GETTING_STARTED.zh-CN.md](../../../GETTING_STARTED.zh-CN.md)。

## 功能

| 功能 | 说明 |
|---|---|
| HTTPS 解密 | 插件自动生成 CA 并按域名动态签发证书；客户端需信任该 CA（见下文安装步骤） |
| HTTP/2 | ALPN 协商 h2，流级记录（上游降级 HTTP/1.1，功能无损） |
| WebSocket | 升级识别 + 帧方向透传记录（opcode / 长度 / 前 1KB 预览） |
| 会话管理 | 环形缓冲默认 2000 条，大报文「元信息 + 惰性拉取」（JSON 消息上限 8MiB） |
| 重放 | 选中记录一键重放，产生带 replay 标记的新记录 |
| Map Local | 按 host / 路径前缀匹配，用本地文件替换响应体 |
| HAR 导出 | HAR 1.2 结构，含 dbx 扩展字段（协议 / 标记 / 失败原因） |
| SSL Pinning 标注 | 客户端拒绝握手时记录 `tlsFailed`，不猜测原因 |
| Android 一键接入 | adb reverse + 全局代理设置/还原；断开自动还原 |

## 安装

1. 在 DBX 插件市场安装 `io.github.yimeng5686.capture`（或用未签名包安装：`设置 → 插件 → 从文件安装`，选择 `dist/io.github.yimeng5686.capture-<版本>-windows-x64.dbxp`）。
2. 打开「DBX 网络抓包」工作台，点击 **▶ 开始抓包**，记下监听地址（默认 `127.0.0.1:<随机端口>`）。

## 导出并信任 CA

点击工作台 **CA** 按钮导出 `dbx-capture-ca.pem`：

- **Windows / macOS（桌面流量）**：双击导入「受信任的根证书颁发机构」（macOS 需在钥匙串中手动设为信任）。
- **Android（用户凭据）**：设备面板选「安装 CA（用户凭据）」→ 设备上确认安装。仅对声明信任用户 CA 的应用生效（Android 7+ 默认不信任，浏览器和 debuggable 应用可用）。
- **Android（系统凭据，root/Magisk）**：选「安装 CA（系统 / root）」→ 需 root 授权，失败时明确报错。
- **无法解密的应用**：列表中以 `✗TLS` 记录展示（SSL Pinning 或未信任 CA）。

## Android 接入

- **一键接入（需 adb）**：安装 Android platform-tools（或设置 `ADB` 环境变量）→ 点击 **▶ 开始抓包** → 设备面板选中设备点「连接」。插件执行 `adb reverse` 并设置全局代理，断开时自动还原。
- **手动指定 adb 路径**：在「设备与规则」面板的 **ADB 路径（可选）** 中点击 **浏览…**（拉起系统文件选择对话框选中 `adb.exe`，选中后自动保存），或直接填写完整路径后点保存（如 `C:\platform-tools\adb.exe`）；留空则回退自动探测（`ADB` 环境变量 → Android SDK platform-tools → PATH）。路径在宿主存储中持久化，重启后仍生效；填写的路径不存在时操作会明确报错，不会静默回退。
- **手动接入（无 adb）**：手机 Wi-Fi 代理指向「本机 IP + 抓包端口」，再按上文安装 CA。

## 隐私与安全

- CA 私钥仅保存在本机 `%LOCALAPPDATA%\dbx-capture\ca\`（可用 `DBX_CAPTURE_CA_DIR` 环境变量重定向）。
- 抓包数据仅保存在内存环形缓冲中，进程退出即清空；导出 HAR 时请自行注意敏感信息。
- 抓包主路径与 UI 事件流分离，事件背压时丢弃事件并计数，UI 可通过列表重新同步。

## 开发

```bash
cd backend
cargo test              # 单元 + 集成测试（47+）
cd ..
node smoke.mjs          # 端到端冒烟：起 sidecar、造流量、断言方法集与事件流
npx --yes @dbx-app/plugin-cli package .   # 产出 dist/*.dbxp
dbx-plugin dev --path . --port 5190       # 浏览器开发宿主（无需 DBX）
```

## 已知限制（MVP）

- Windows x64 起步；上游 HTTPS 强制降级 HTTP/1.1（客户端侧完整支持 h2）。
- WebSocket 重放不支持；HTTP/2 下的 WebSocket（RFC 8441）不支持。
- 用户凭据 CA 仅对 opt-in 应用生效（Android 系统策略，非插件限制）。
