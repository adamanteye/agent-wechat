# agent-wechat

无状态微信通知服务。通过 HTTP 扫码登录、发送文本和文件。PostgreSQL 保存会话、队列和事件，S3 保存媒体。

## 启动

设置 `DATABASE_URL`、`S3_BUCKET`、`AWS_REGION` 和 AWS 凭据。使用 S3 兼容存储时指定 `AWS_ENDPOINT`。服务启动时自动建表。

首次部署生成以下密钥并妥善保存，所有副本和后续重启都复用原值。

```sh
export STATE_KEY="$(openssl rand -base64 32)"
export API_TOKEN="$(openssl rand -hex 32)"
cargo run --locked -p agent-wechat
```

默认监听 `[::]:8080`，可用 `LISTEN` 修改。微信出口代理可用 `WECHAT_PROXY` 指定。请限制服务访问，令牌可操作所有账号。

## 扫码发送

```sh
base=http://127.0.0.1:8080/v1
auth="Authorization: Bearer $API_TOKEN"
login=$(curl -fsS -H "$auth" -X POST "$base/logins" | jq -r .id)
umask 077
curl -fsS -H "$auth" "$base/logins/$login/qr" -o login.png
```

用微信扫描 `login.png` 并确认登录。将下方收件人替换为微信用户名或群 ID。

```sh
account=$(curl -fsS -H "$auth" "$base/logins/$login" | jq -er '.account_id // empty') &&
curl -fsS -H "$auth" -H 'Idempotency-Key: alert-123' \
  --json '{"type":"text","to":"<username>","text":"服务已恢复"}' \
  "$base/accounts/$account/messages"
```

发送文件时，先用 `POST /v1/media` 上传原始字节（最多 16 MiB），再用返回的 `id` 发送 `{"type":"file","to":"<username>","media_id":"<id>","filename":"report.pdf"}`。

同一账号按入队顺序发送。每条新消息使用独立的幂等键，重试时复用原键和内容。用 `GET /v1/messages/{id}` 查询结果。`unknown` 表示无法确认是否送达，服务不会自动重发。

## 会话续期

有续期凭据的账号从登录或上次续期成功算起，默认每 24 小时自动续期。`SESSION_RENEWAL_SECONDS` 最小为 300，设为 0 关闭定时续期。定时续期失败时保留原会话，重试间隔从 10 分钟逐次加倍，最长 6 小时。

微信明确拒绝当前会话时，服务暂停该账号的发送并尝试续期，即使定时续期已关闭。续期成功后继续处理队列，不重发已拒绝的消息。`GET /v1/accounts` 显示 `login_required` 时需重新扫码。

## 设备信息

每次 `POST /v1/logins` 都会[随机生成设备 ID](wechat-protocol/src/auth.rs#L24-L35)。登录成功后，所有副本随会话复用该 ID。[扫码登录请求](wechat-protocol/src/wire.rs#L14-L32)还会发送固定的客户端版本号、设备类型 `UnifiedPCLinux x86_64` 和设备名称 `computerName`。本服务将[设备名称](agent-wechat/src/login.rs#L22)固定为 `deepin`，不读取主机名或 Pod 名。

当前登录流程不调用 `lsblk`，也不采集或上报 BIOS、主板、磁盘序列号、CPU、内存或 PCI 设备信息。[无头模式](wechat-client/src/native_transport.rs#L47-L66)禁用局域网验证。若微信要求验证，登录会失败，服务不会上传本机 IPv4 地址列表和监听端口。微信仍能看到连接的出口 IP。
