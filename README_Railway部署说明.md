# 星律晶选 · 轻量化前后端（GitHub + Railway 部署说明）

零外部依赖的 Node.js 轻量后端（无需安装第三方 npm 包），上线后你在 `/admin` 后台修改公告、标题、商品、价格、Logo、客服名片并保存，**所有访客刷新首页就会立即同步**。

## 目录结构
- `server.js`：轻量后端服务（静态页面托管 + 配置与卡密库接口 + Token 鉴权）
- `package.json`：Railway 自动识别启动入口（`node server.js`）
- `public/index.html`：前台官网首页（启动时自动从 `/api/config` 拉取最新配置）
- `public/admin.html`：独立管理后台（登录后自动读写服务器配置与隔离卡密库）
- `data/`：运行时自动生成的 JSON 数据目录（`store_config.json`、`cardkeys_vault.json`）

## 本地启动（自定义端口）
要求：已安装 Node.js 18+。
```bash
# Windows PowerShell
$env:PORT="8080"; $env:ADMIN_PASSWORD="123"; node server.js

# macOS / Linux
PORT=8080 ADMIN_PASSWORD=123 node server.js
```
启动后访问：
- 前台官网：`http://localhost:8080/`
- 独立后台：`http://localhost:8080/admin`（默认临时密码：`123`）

## 部署到 Railway（推荐步骤）
1. 将本压缩包解压后的**全部文件**上传到你的 GitHub 仓库（**建议把仓库设为 Private**，防止暴露配置结构）。
2. 打开 Railway → 你的项目 → **Settings** / **Source** 连接该 GitHub 仓库，Railway 会自动识别 `package.json` 并运行 `npm start`。
3. 在 Railway 的 **Variables** 中添加环境变量：
   - `ADMIN_PASSWORD`：改成你自己的强密码（例如 `XingLv#2026!Qx`），**不要继续用 `123`**。
   - `TOKEN_SECRET`：任意一长串随机字符（可选，建议填写）。
   - `DATA_DIR`：`/data`（配合下一步挂载 Volume）。
   - `PORT`：**不用手动填**，Railway 会自动注入。
4. **持久化数据（重要）**：在 Railway 服务里添加一个 **Volume**，挂载路径填 `/data`。这样以后重新部署或重启服务时，你在后台改过的公告、商品、图片和卡密库都不会丢失。
5. 部署完成后点击生成的域名：
   - 首页：`https://你的域名/`
   - 后台：`https://你的域名/admin`

## 安全提醒
- 正式接收真实款项前，卡密库和支付签名回调仍建议升级为正式数据库（如 PostgreSQL）+ 微信/支付宝官方回调接口。
- 后台所有写操作与 `/api/vault` 读取均受 `ADMIN_PASSWORD` 登录后的 Bearer Token 保护，前台访客无法读取卡密库。
