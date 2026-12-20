# 公开自写脚本

脚本和模块独立于分流规则审查与发布。

## 防火墙自动加白（po0 / guguyun）

在 [Surge 模块](../Modules/Surge/firewall-whitelist.sgmodule) 或 [Egern 模块](../Modules/Egern/firewall-whitelist.yaml) 的参数里填写任意一项，也可以同时填写两项。

- `po0_tokens` 填 po0 防火墙令牌。多个用逗号分隔，可用 `@0` 等后缀指定槽位。
- `guguyun_links` 填 HTTPS 加白分享链接。多个用分号分隔。URL 中的 `&` 原样填写，分号写成 `%3B`。

切换网络后，脚本先等 1 秒，再直连各服务加白。每个首轮成功的服务会在 15 秒后单独确认。每 10 分钟补跑一轮，状态变化时通知。Surge 还支持启动时加白和面板手动刷新，启动事件需要 iOS 5.22+ 或 Mac 6.9+。

po0 优先使用新接口。遇到超时、HTTP 5xx 或返回 `error` 的 HTTP 400 时，按新、旧、新的顺序最多请求 3 次。收到 HTTP 403 或 429 时停止重试。两个接口均直连，切换接口无法保证与 VPS 使用相同的公网出口。

两端共用 `firewall-whitelist/core.js`。修改共享逻辑或客户端入口后，运行 `python3 Scripts/firewall-whitelist/build.py` 更新两个独立的客户端脚本，可加 `--check` 核对产物。

## Automatic firewall whitelisting (po0 / guguyun)

Set either or both parameters in the [Surge module](../Modules/Surge/firewall-whitelist.sgmodule) or [Egern module](../Modules/Egern/firewall-whitelist.yaml).

- `po0_tokens` accepts comma-separated po0 firewall tokens. Append a suffix such as `@0` to select a slot.
- `guguyun_links` accepts semicolon-separated HTTPS whitelist links. Keep `&` intact and encode literal semicolons as `%3B`.

After a network change, the script waits one second and contacts each service directly. Each successful service is checked again after 15 seconds. Scheduled checks run every 10 minutes. Notifications are sent on state changes. Surge also supports manual panel refresh and startup checks (iOS 5.22+ or Mac 6.9+ for startup).

For timeouts, HTTP 5xx or HTTP 400 with an `error` body, po0 tries up to three times in order (new, old, new). HTTP 403 or 429 stops retries. Both endpoints use DIRECT. Switching endpoints cannot guarantee the same public egress as traffic to the VPS.

Both clients share `firewall-whitelist/core.js`. After editing the core or a client entry, run `python3 Scripts/firewall-whitelist/build.py` to rebuild both standalone scripts. Use `--check` to verify them.
