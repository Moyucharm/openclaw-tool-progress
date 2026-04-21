# Tool Progress Notifier

一个 [OpenClaw](https://github.com/anomalyco/openclaw) 插件，将工具调用的进度通知发送到 Telegram，让用户实时了解 AI 智能体的执行动态。

## 功能特性

- **调用前通知** — 工具开始执行时发送 Telegram 消息，附带关键参数的精简预览（文件路径、命令、URL 等）
- **调用后通知** — 工具执行完成后，将"调用前"消息编辑为完成/失败状态，减少消息刷屏
- **敏感数据脱敏** — 自动将 token、API Key、密码等敏感信息替换为 `<redacted>`
- **精简预览** — 绝对路径只保留尾部片段（`.../src/index.ts`），命令只显示可执行文件与前几个参数
- **去重机制** — 通过 ID 追踪和内容指纹防止重复通知
- **灵活配置** — 所有功能均可通过插件配置独立开关

## 安装

将此插件目录放入 OpenClaw 的插件文件夹中，确保 `openclaw.plugin.json` 清单文件可被发现即可。

## 配置项

| 配置项 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `enabled` | `boolean` | `true` | 启用或禁用插件 |
| `showBefore` | `boolean` | `true` | 工具调用前发送通知 |
| `showAfter` | `boolean` | `true` | 工具调用后发送通知 |
| `redactSensitive` | `boolean` | `true` | 脱敏预览中的密钥/Token |
| `compactPathPreview` | `boolean` | `true` | 绝对路径仅显示尾部片段 |
| `compactCommandPreview` | `boolean` | `true` | 命令预览仅显示可执行文件 + 首几个参数 |
| `allowDirectTelegramFallback` | `boolean` | `false` | 当 channel messageActions 失败时，允许回退到 Telegram SDK 直接编辑消息 |

## 工作原理

1. **`before_tool_call` 钩子** — 工具即将执行时，插件发送一条 Telegram 消息，展示工具名称及关键参数（如 `🔧 正在调用工具: exec • command: npm test`）。

2. **`tool_result_persist` 钩子** — 工具执行完成后，插件将之前的"调用前"消息编辑为成功（`✅`）或失败（`❌`）状态，失败时附带错误摘要。

3. **会话路由** — 插件解析 session key 提取 Telegram 聊天 ID 和可选的 thread/topic ID，将通知路由到正确的会话。

4. **去重机制** — 通过工具调用 ID 和内容指纹避免为同一事件发送重复通知。

## 通知格式

```
🔧 正在调用工具: exec
• command: npm run build

✅调用工具: exec
• command: npm run build

❌调用工具: exec
• command: npm run build
• error: Command exited with code 1
```

## 敏感数据处理

- 匹配 `token`、`secret`、`password`、`api_key`、`authorization` 等模式的键名，值会被替换为 `<redacted>`
- `sk-...`、`Bearer ...`、`ghp_...`、Slack Token 以及长十六进制字符串等内联模式会被脱敏
- 看起来像密钥的长不透明字符串同样会被脱敏

## 许可证

MIT
