# inferdiff-bot

[![CI](https://github.com/ApacheWang/inferdiff-bot/actions/workflows/ci.yml/badge.svg)](https://github.com/ApacheWang/inferdiff-bot/actions/workflows/ci.yml)

Run live relay checks from Telegram or Feishu/Lark. Python 3.11+ and `inferdiff>=0.1.1` are the only runtime requirements. Pro Watchdog repeats checks around the clock and sends alerts back to the DM that created the monitor.

在 Telegram 或飞书／Lark 中检测模型中转服务。运行只需 Python 3.11+ 和 `inferdiff>=0.1.1`。Pro 定时监控全天运行，故障和恢复通知会发回创建监控的私聊。

## English setup

Install the runtime dependency from the repository directory.

```sh
python -m pip install --no-deps "inferdiff>=0.1.1"
```

### Telegram

1. Open BotFather, send `/newbot`, and follow the prompts for a name and username. Set `TELEGRAM_BOT_TOKEN` to the token BotFather gives you. Optionally set `TELEGRAM_BOT_USERNAME` for commands addressed to your bot by name. [BotFather guide](https://core.telegram.org/bots/features#botfather)
2. Run `python -m app.main`. The bot uses long polling. If the token previously used a Telegram webhook, clear it with Telegram's `deleteWebhook` method before starting. [Telegram Bot API](https://core.telegram.org/bots/api#deletewebhook)
3. Open a private chat with the bot and send `/start`. In a group, use `/help@YourBotName` to address it explicitly.

### Feishu / Lark

1. Create a self-built app in the developer console and enable its **Bot** feature. Add `im:message.p2p_msg:readonly` and `im:message:send_as_bot`. For group commands addressed to the bot, also add `im:message.group_at_msg:readonly`. [Feishu bot permissions](https://open.feishu.cn/document/uAjLw4CM/ukzMukzMukzM/feishu-cards/quick-start)
2. Set `FEISHU_APP_ID`, `FEISHU_APP_SECRET`, and `FEISHU_VERIFICATION_TOKEN`, then run `python -m app.main`. Expose `/feishu` through a public HTTPS reverse proxy to the local listener at `127.0.0.1:8080`. Keep callback bodies out of proxy logs.
3. Under **Events & Callbacks**, select delivery to your server, enter `https://your-bot.example/feishu`, and subscribe to **Receive message** (`im.message.receive_v1`). Leave the Encrypt Key empty. The bot verifies the callback token and answers URL verification. Release the app version and send `/start` in the bot DM. [Feishu callback guide](https://open.feishu.cn/document/server-docs/event-subscription-guide/event-subscription-configure-/encrypt-key-encryption-configuration-case)
4. For Lark, set `FEISHU_API_BASE=https://open.larksuite.com`. To send replies in one group through a custom bot, configure `FEISHU_WEBHOOK_URL` and its exact `FEISHU_WEBHOOK_CHAT_ID`, plus `FEISHU_WEBHOOK_SECRET` if signing is enabled. DMs and Watchdog alerts use the app bot and the owning chat ID. [Feishu custom bot guide](https://open.feishu.cn/document/client-docs/bot-v3/add-custom-bot)

## 中文配置

在项目目录执行 `python -m pip install --no-deps "inferdiff>=0.1.1"` 安装唯一的运行依赖。

### Telegram

1. 私聊 BotFather，发送 `/newbot` 并按提示填写机器人名称和用户名。将获取的令牌设为 `TELEGRAM_BOT_TOKEN`，也可设置 `TELEGRAM_BOT_USERNAME`。 [BotFather 指南](https://core.telegram.org/bots/features#botfather)
2. 运行 `python -m app.main`。机器人通过长轮询接收消息。如果之前为同一令牌设置过 Telegram Webhook，请先调用 `deleteWebhook` 清除。 [Telegram Bot API](https://core.telegram.org/bots/api#deletewebhook)
3. 在机器人私聊中发送 `/start`，再发送 `/lang zh` 切换到中文。群内可用 `/help@YourBotName` 指定机器人。

### 飞书／Lark

1. 在开发者后台创建企业自建应用，启用「机器人」能力。开通 `im:message.p2p_msg:readonly` 和 `im:message:send_as_bot`，如需接收群内 @ 机器人的命令，再开通 `im:message.group_at_msg:readonly`。 [飞书机器人权限说明](https://open.feishu.cn/document/uAjLw4CM/ukzMukzMukzM/feishu-cards/quick-start)
2. 设置 `FEISHU_APP_ID`、`FEISHU_APP_SECRET` 和 `FEISHU_VERIFICATION_TOKEN`，运行 `python -m app.main`。通过公网 HTTPS 反向代理将 `/feishu` 转发到本机 `127.0.0.1:8080`，代理日志中应关闭请求体记录。
3. 在「事件与回调」中选择将事件发送至开发者服务器，填入 `https://your-bot.example/feishu`，添加「接收消息」事件 `im.message.receive_v1`。Encrypt Key 留空，由机器人校验 Verification Token 并响应地址验证。发布应用后，在私聊中发送 `/start`。 [飞书事件回调指南](https://open.feishu.cn/document/server-docs/event-subscription-guide/event-subscription-configure-/encrypt-key-encryption-configuration-case)
4. Lark 用户设置 `FEISHU_API_BASE=https://open.larksuite.com`。如需将某个群的回复发至自定义机器人，配置 `FEISHU_WEBHOOK_URL` 和对应的 `FEISHU_WEBHOOK_CHAT_ID`。若开启签名校验，再设置 `FEISHU_WEBHOOK_SECRET`。私聊回复和监控告警通过应用机器人发回原会话。 [飞书自定义机器人指南](https://open.feishu.cn/document/client-docs/bot-v3/add-custom-bot)

## Commands / 命令

| Command / 命令 | What it does / 用途 |
| --- | --- |
| `/start`, `/help` | Show the command guide and privacy pledge / 查看命令与隐私说明 |
| `/check <base_url> <model> [api_key] [--protocol openai\|anthropic\|gemini]` | Run a live protocol check with grade, median TTFT, and P0 count / 即时检测，返回评级、首 token 延迟中位数和 P0 故障数 |
| `/audit <raw_sse_snippet>` | Check pasted SSE offline in a DM or group / 在私聊或群聊中离线审计粘贴的 SSE 片段 |
| `/compare` | Compare two relays side by side / 并排对比两个中转 |
| `/activate <pro_code>` or `/redeem <pro_code>` | Activate Pro in this DM until the signed expiration / 在当前私聊激活 Pro，有效期由代码签名确定 |
| `/watch <label> <base_url> <model> <api_key> [interval_min]` | Add a Pro monitor and run a baseline check. The default interval is 15 minutes, with a range of 1–1440 and a quota of 10 monitors per chat. Labels with spaces can be quoted. / 添加监控并立即检测。默认 15 分钟，可选 1–1440 分钟，每个会话最多 10 个。带空格的名称可用引号。 |
| `/monitors`, `/unwatch <id>` | View or remove monitors in this DM / 查看或删除当前私聊中的监控 |
| `/status`, `/export` | View this DM’s Pro plan and watch health, or copy the summary as JSON / 查看当前私聊的 Pro 套餐及监控状态，或复制 JSON 摘要 |
| `/lang zh` or `/lang en` | Set language for this chat / 设置当前会话语言 |

`/check` defaults to OpenAI (C1–C8). Choose `--protocol anthropic` for the native Anthropic Messages probe (C9) or `--protocol gemini` for the native Gemini Generate Content probe (C10). Both require `inferdiff>=0.2`. With an older version, the bot returns a bilingual upgrade message before contacting the relay.

`/check` 默认使用 OpenAI 协议（C1–C8）。`--protocol anthropic` 运行 Anthropic Messages 原生探针（C9），`--protocol gemini` 运行 Gemini Generate Content 原生探针（C10）。两者均需要 `inferdiff>=0.2`，旧版会在连接中转前返回双语升级提示。

Paste the SSE lines in the same message as `/audit`. The bot redacts recognized credentials in memory and returns a grade and findings. It checks for truncated tool JSON reported as complete (D1), the Unicode replacement character U+FFFD (D2), colliding tool indices (D3), and missing usage (D4). The audit runs locally without relay or other HTTP requests. The chat platform still delivers the command and reply, so remove credentials before pasting.

将 SSE 数据和 `/audit` 放在同一条消息内。机器人会在内存中遮盖识别到的凭据，并返回评级与发现项。审计检查工具 JSON 被截断却报告完成（D1）、Unicode 替换字符 U+FFFD（D2）、工具索引冲突（D3）和缺少用量信息（D4）。审计在本地完成，不发起 HTTP 请求。聊天平台仍会传递原消息和回复，粘贴前请先移除凭据。

`/status` shows the Pro expiry and each configured watch's latest grade, pass/fail status, consecutive failures, uptime, and last check in UTC. Uptime is the percentage of saved checks that passed. Watches with no saved checks show a dash, and watches on expired plans are paused. `/export` returns the same watch metrics as copyable JSON. Both summaries use sanitized labels.

`/status` 显示 Pro 到期时间，以及各监控的最新评级、通过或失败状态、连续失败次数、可用率和上次检查时间（UTC）。可用率按已保存的检查通过比例计算。没有检查记录时显示短横线，Pro 到期后监控暂停。`/export` 提供可复制的 JSON 摘要。两种摘要均会遮盖监控名称中的凭据。

```text
/compare <urlA> <modelA> [keyA] | <urlB> <modelB> [keyB]
```

Put spaces around `|` and quote model names that contain spaces. Omit both keys to compare public relays in a group. The report shows each relay's grade, number of passed probes out of eight, median effective TTFT in milliseconds, and P0/P1 probe IDs. The winner is decided by higher grade, then more passes, then fewer P0 breaches and P1 warnings. Equal scores tie.

请在 `|` 两侧留空格，带空格的模型名用引号括起。群聊中可省略两个密钥来对比公开中转。结果包含评级、八项检测中的通过数、有效首 token 延迟中位数（毫秒）和 P0/P1 检测编号。先比较评级，再比较通过数、P0 故障数和 P1 警告数。各项相同则为平局。

The live Grade Card uses inferdiff's native grade. Watchdog treats `F` as failed, including upstream I/O errors. It sends `FAIL` alerts, suppresses repeats during the cooldown, and sends `RECOVERED` on the next passing check. Monitoring pauses when the Pro license expires. Send keys only in DMs. `/check` and `/compare` keep keys in memory for the request. `/watch` stores the key as authenticated `enc:v1` ciphertext in SQLite. Telegram attempts to delete key-bearing live commands when platform permissions permit. Feishu retains the original user message in the chat unless the sender recalls it.

即时检测评级采用 inferdiff 的原始结果。`F` 代表检测失败，也包括上游连接或请求错误。定时监控会发送 `FAIL` 通知，冷却期间合并重复故障，恢复通过后发送 `RECOVERED` 通知。Pro 到期后暂停监控。请仅在私聊中发送密钥。`/check` 和 `/compare` 只在请求处理期间使用密钥，`/watch` 将密钥作为 `enc:v1` 认证密文保存到 SQLite。Telegram 会在平台权限允许时尝试删除含密钥的即时检测等在线命令。飞书中的原始命令由发送者自行撤回。

## Configuration / 配置项

| Variable / 变量 | Default and behavior / 默认值与作用 |
| --- | --- |
| `INFERDIFF_DATA_DIR` | `data`. Persist this folder for `bot.sqlite3` and `app.secret`. / 持久化 SQLite 和主密钥文件。 |
| `INFERDIFF_APP_SECRET` | Optional 64-character hex key. Without it, the bot creates `app.secret`. Back up the key with the database. / 可选的 64 位十六进制主密钥。未设置时自动生成文件，请与数据库一起备份。 |
| `INFERDIFF_LICENSE_SECRET` | Raw 64-character hex signing secret. Set it to the Cloud license secret to accept that deployment's codes. Otherwise the bot uses its master secret. / 与 Cloud 的签名密钥配置一致，即可使用该 Cloud 实例签发的激活码。默认使用主密钥。 |
| `WATCHDOG_COOLDOWN_SECONDS` | `1800`. Interval between repeated failure notifications. / 重复故障通知的冷却时间。 |
| `ALLOW_PRIVATE_URLS` | `0`. Set to `1` only for a trusted deployment that needs private relay access. / 仅在可信部署需要访问内网中转时设置为 `1`。 |
| `TELEGRAM_API_BASE` | `https://api.telegram.org`. Override for offline mock testing. / 可用于离线模拟 API 测试。 |
| `FEISHU_HOST`, `FEISHU_PORT` | `127.0.0.1`, `8080`. Docker binds to `0.0.0.0` inside the container. / 回调监听地址与端口。 |

Relay URLs require HTTP(S) with a host and optional path. Put credentials in the command's API key argument. The bot blocks private, loopback, link-local, CGNAT, and IPv4-mapped IPv6 targets by default, pins validated DNS addresses per check, and rejects redirects. Prefer HTTPS for keyed relays.

中转地址须为 HTTP(S)，可包含路径。密钥请填在命令的密钥参数中。默认拦截内网、回环、链路本地、CGNAT 及 IPv4 映射 IPv6 地址，每次检测固定已校验的 DNS 地址并拒绝重定向。携带密钥时建议使用 HTTPS。

On the operator machine, issue a 30-day code using the same configured signing key or `app.secret` as the running bot. Send the resulting `IDPRO-…` code to the bot in `/activate`. Keep the signing key on the operator machine or server.

在管理端使用与运行实例相同的签名密钥或 `app.secret` 签发 30 天激活码，然后在私聊执行 `/activate <pro_code>`。签名密钥仅保存在管理端或服务器。

```sh
python -m app.crypto issue --days 30
```

## Docker and tests / 容器与测试

Put the selected platform's environment variables in a private `.env` file. Use a named volume for the SQLite data and master key. For Feishu, route public HTTPS to the published local port.

将所用平台的环境变量写入私有 `.env` 文件，使用命名卷保存数据库与主密钥。飞书的公网 HTTPS 通过反向代理转发至本机映射端口。

```sh
docker build -t inferdiff-bot .
docker run -d --name inferdiff-bot --restart unless-stopped --env-file .env \
  -v inferdiff-bot-data:/data -p 127.0.0.1:8080:8080 inferdiff-bot
```

The test suite uses local mock Telegram, Feishu, and inference servers (install `inferdiff>=0.1.1` first).

测试通过本地模拟服务覆盖 Telegram、飞书及中转检测（请先安装 `inferdiff>=0.1.1`）。

```sh
python -W error -m unittest discover -s tests -v
```
