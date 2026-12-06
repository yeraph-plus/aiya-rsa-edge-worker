# rsa-edge — resource-search-agent 的 Cloudflare Worker 边缘通道

单 Worker、一条已上线路由（原 `/ai` Workers AI 渠道已于 2026-12-06 取消：Workers AI 走公开 REST API 直连即可，无需 worker 内部转发）：

| 路由 | 状态 | 用途 |
| --- | --- | --- |
| `/proxy/{sig}/{b64host}/{path}?<query>` | 已上线 | WAF 站点搜索中继：HMAC 绑定主机名的 fetch 转发，SearXNG xpath 引擎经此取回源站 HTML |

## 路由契约

- 请求形状由主应用（resource-search-agent）的受管块生成器产出：
  `https://<worker>/proxy/{hmac24(host)}/{base64url(host)}/{origin path}?{origin query}`
- **签名只覆盖主机名**：有效签名不能转向其他主机；查询串不签名（最坏情况是攻击者用有效签名搜索已签名的公共站点，不越过安全边界）。
- HMAC 深度防御之外，Worker 永不访问内网名/内网段（`privateHost` 检查）与 workers.dev 自身。
- 响应只透传 `content-type` 与 body，剥离源站 cookie/CSP/缓存头。

## 部署

前置：Cloudflare 账号 + `wrangler`（本仓库 devDependency）。

```bash
npm install
npx wrangler deploy                 # 首次部署
npx wrangler secret put PROXY_KEY   # 必填：openssl rand -hex 24 之类的随机值
npx wrangler secret put UA_MAP      # 可选：JSON {"host": "user agent"}，缺省用内置浏览器 UA
npx wrangler tail                   # 观察线上日志
```

## 与主应用的对接

在主应用部署环境（VPS compose 的 `.env`）设置：

```
CF_PROXY_HOST=rsa-edge.<你的子域>.workers.dev   # 或自定义域名
CF_PROXY_KEY=<与上面 PROXY_KEY 完全相同的值>
```

来源绑定勾选"经 CF Worker 代理"后，主应用生成 settings.yml 时会把该源
search_url 改写为中继形状并把超时降到 10s；`CF_PROXY_KEY` 缺失时生成
fail-closed（不产出半成品配置）。

## 中国大陆注意

`*.workers.dev` 在中国大陆不可达。主应用容器若部署在国内，必须给本
Worker 绑定自定义域名，并把该域名填入 `CF_PROXY_HOST`。

## 相关文档

主仓库（resource-search-agent）`docs/22-cf-worker-proxy.md`：完整契约、
封锁面分析与实施记录；`docs/18-deployment.md`：主应用容器部署。
