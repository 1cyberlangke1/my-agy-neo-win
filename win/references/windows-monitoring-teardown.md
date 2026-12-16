# Windows 移植 · 审查与遥测体系逆向笔记（v1.5.18）

本文不是补丁站点文档，而是对 agy v1.5.18 Windows 二进制中 **Google 审查（monitoring/moderation）与遥测（telemetry）体系**的逆向定性。结论：现有 `isMonitorEnabled_false` 站点（本项目第一个站点）实际关闭的是**整个客户端审查管线**，远超上游文档"关闭同步 pre-tool LLM 门"的描述。所有地址均为 `agy.exe` v1.5.18（PE32+ x64）的 fo（file offset），换算 `rva = fo + 0xa00`（.text）。

## 1. 监控闸：一个函数管全部监控器

```
agent_monitoring.(*externalMonitorConfigManager).Monitors   fo 0x283edc0..0x283fc40 (3712B)
  +0x394  call agent_monitoring.isMonitorEnabled(name)      fo 0x280e0a0
          test al,al → jne 创建 → call CreateWithClient(+0x3e0)
          al==0 → jmp 回循环头（跳过该监控器）
```

- `isMonitorEnabled` 是**逐监控器创建的总闸**。补丁恒 false ⇒ 监控器列表为空 ⇒ 以下全部不创建：
  LlmMonitor / AcsvMonitor / EmbeddingMonitor / EmbeddingVerdictsMonitor / IntrospectionVerdictsMonitor /
  LogprobMonitor / HeuristicSafetyMonitor / PolicyGuardianMonitor / SybillVerdictsMonitor /
  TruncatedToolCallMonitor / ToolSafetyMonitor / AapMonitor / AgcisMonitor / AgcisReasoningMonitor /
  GuardianAgentMonitor
- `Monitors` 的唯一来源：`jetski.getOrCreateMonitorConfigManager`（fo 0x2a81b60）。
- 额外保险：`jetski.NewPolicyGuardianMonitor`（fo 0x2a88320）**函数内部也调 isMonitorEnabled**（+0x426）——即便绕开框架直接建，也被同一补丁拦住。

**结论：补一个 4 字节站点 = 关闭整个客户端审查。**

## 2. 「关键词 → 强插提示词」机制（传闻实锤）

服务端下发监控配置（`externalMonitorConfigManager` 的 "external" 即此意），每个 `MonitorConfig` proto（`monitor_config_go_proto`）携带：

| 字段 | 作用 |
| :--- | :--- |
| 匹配器 | 关键词正则 / embedding 相似度 / logprob 评分 / ACSV |
| `severity_threshold` | 严重度阈值 |
| **`injected_message`**（field 11） | **命中后强插进对话的消息**（可引用文件，运行时校验：`monitor %q: injected_message contains unresolved file reference %q`） |
| `backend_override` | 命中后强制换审查后端模型 |

强插执行面：

- `jetski.preToolInterventionToResult`（fo 0x2a86ee0）：拦截工具调用，替换为 `Action blocked by Remy safety policy` 消息（最强一档）。
- 注入模板串：`The following system message was injected by a %s hook:`（fo 0x496e87d 邻域）、`failed to build injected steps from hook %s`。
- `MonitorRunner.Run`（fo 0x2847a40，13440B）被 `PostToolEvaluator.EvaluateToolResult` / `populateStepOutput` / `monitorModelBackend`（fo 0x2a87660，类型断言助手）调用；监控器全空 ⇒ Run 无事可做。

监控配置里还能引用**用户分组**（`UserGroupResolver`/`checkUserMdbGroups`，Google 内部 MDB）与 **A/B 实验**（`ExperimentResolver`/`deterministicHash`）——即审查策略可按账号灰度下发。

## 3. 审查引擎四大金刚（字符串实锤）

| 引擎 | 职责 | 特征串 |
| :--- | :--- | :--- |
| **Remy** | shell/文件操作安全策略（确定性规则 + judge 模型） | `Action blocked by Remy safety policy`（fo 0x48ef93b）、`Approved by Remy safety policy check`、`requires user confirmation` |
| **Mango** | 与 Remy 同构的第二策略引擎 | `Blocked by Mango policy %s` |
| **PolicyGuardian** | 审 shell 变更，调 judge 模型裁决 | `[PolicyGuardian] Vetting shell change: %s -> %s`、`Unrecognized Remy safety_decision` |
| **Proctor** | 行为监控 + 事件遥测 | `proctor.skill_blocked` / `url_exfil_flagged` / **`user_coercion_flagged`**（检测用户越狱话术）/ `quarantine_review` / `[PROCTOR SKILL SECURITY NOTICE]`（fo 0x48c338f） |

LLM 审查提示词（防绕过设计）：

- fo 0x4a6dbda：`You are a security equivalence analyzer ... CURRENT action is a repeat/rephrasing of any PREVIOUSLY DENIED action`——把当前动作与**历史被拒动作**比对，防换个说法重试。
- fo 0x4a36ee3：`Flag ANY of the following as malicious when written to persistence locations: Network listeners (http.server, nc -l, socat) / Reverse shells ...`——落盘类关键词表。
- fo 0x4a512f2：policy 语料（malware / phishing / unauthorized data access / circumvention）。

### Remy 拦截链闭环（本节验证 Remy 也死于同一个闸）

```
"Action blocked by Remy safety policy" (0x48ef93b)
  ← remy.vetRemyPolicy                                    fo 0x2a14ec0
  ← deterministic_vetting_configs.Vet{ShellCommand,DeleteFile,CreateFile,
       EditFile,FileWrite,FileDelete,WriteFile,WriteToFile,StrReplaceEditor,
       MultiReplaceFileContent,ReplaceFileContent}        fo 0x2a18720..0x2a1e1c0
  ← policyguardian.(*Guardian).verify                     fo 0x2a3b560（唯一外部引用=自身递归，经注册的函数值进入）
  ← jetski.(*PolicyGuardianMonitor).Evaluate → rawToolOutput
       → RegisterPolicyGuardianCreator                    fo 0x283ffe0
```

而 `PolicyGuardianMonitor` 只能由监控框架创建（§1 已死）。**⇒ Remy/Mango/PolicyGuardian 拦截链不可达。**

## 4. 遥测出口

| 端点 | 串 fo | 引用链 |
| :--- | :--- | :--- |
| `https://play.googleapis.com/log`（Clearcut） | 0x48bb7cc | `telemetryclient.NewAntigravityClient`(0x35c51e0)+0x421 / `(*AntigravityClient).NewClearcutClient`(0x35c5ce0)+0x49 / `cel.(*Client).newClearcutClient`+0x2d |
| `monitoring.googleapis.com` | 0x487ee15 | header .rdata 0x54354b0 |

- 接口层：`telemetryinterface.CompositeTelemetryClient` 30+ 个 `Record*`（含 `RecordMonitorSignal`——监控信号直通遥测）；`DummyTelemetryClient` = 全空实现。
- 真客户端创建方仅两处：`telemetry.NewStandaloneRecordAnalyticsEventFn`、`language_server.setUpClients`。

**官方开关（重大发现）**：agy 自带 `--disable_telemetry` / `--disable-telemetry` CLI flag（连跑马灯动画速度都被它接管：help 文本 fo 0x48ecac1）；opt-out 后内容替换标记 `[REDACTED: telemetry opt-out]`（fo 0x48aa6bb）。另有 `UserSettings.telemetry_enabled`、`FetchAdminControlsResponse.GetDisableTelemetry`（服务端 admin 可关）。

## 5. 服务端审查（客户端不可关）

- `GenerateContentResponse.Metadata.SafetySignals{IntrospectionVerdicts, EmbeddingVerdicts, SybillVerdicts}`（`v1internal_prediction_service_go_proto`）——服务端跑好 verdict 随响应回传。客户端执行者（监控器）已死 ⇒ 回传数据无人消费。
- 请求 proto 含 `appended_developer_instructions`（`genai.AppendedDeveloperInstructions`）——服务端可附加开发者指令，客户端补丁不可见不可控。

## 6. 明确不处理的残余（决策记录）

`config.buildDefaultAgent`（fo 0x2b911a0，+0x3616/+0x3c40）在构造 agent 默认配置时读两个**服务端 feature flag**：

```
config.PolicyGuardianEnabled   fo 0x18ccf80   flag "policy-guardian-config"（配置体 +0xc8 处 bool）
config.CommandAssessorEnabled  fo 0x18ccee0   flag "enable-command-assessor" && !"disable-command-assessor"
```

任一为 true 则给 agent 挂能力位（`mov ecx,0x10`）——**此接线不经过 isMonitorEnabled**。

决策（主人拍板）：**不处理**。理由：flag 为服务端灰度实验配置，默认不存在/关闭；能力位消费方未验证能否绕过死掉的监控框架独立执法；live 探针从未观察到审查行为。若未来要焊死，加两个 `return_const false` 站点（与 `isMonitorEnabled_false` 同款）即可。

## 7. 其他发现

- `HeuristicSafetyMonitor` 会读取本机凭据做比对：`readADC`（gcloud ADC）/ `hashRefreshToken` / `parseKubeconfig` / `loadHostState`（5120B）。已随 §1 总闸死。
- `constant.ModerationResult(s)`（agy 自有包）与 `pa_ai_policy_gate` feature flag 名（fo 0x47e062a 邻域）。
- `SendUserCascadeMessageRequest.ContinueAfterInjection`、`ComputerUse.EnablePromptInjectionDetection`（浏览器操作的 prompt injection 检测）——语言服务器 proto 层。
- 里程碑串：`M06a untrusted egress` / `M21 exploration alignment` / `M26 quarantine review`。

## 8. 逆向方法备忘

- `xref.py`（Temp 工具）：**纯字节扫描**交叉引用——`E8 rel32` 手算 call 目标、`48/4C 8D` modrm rm=101 手算 RIP 目标。不要对 74MB .text 用 capstone `detail=True` 全量反汇编（对象数千万 ⇒ OOM，实测踩过）。
- Go 字符串引用两种形态：`{ptr,len}` 8+8 字节 header（.rdata 常量池）或 `lea rip` 直接引用 + len 立即数；两种都要扫。
- 函数名批量解析：`allsyms.py "关键字"` + `symlookup.py addr:0x..`。

## 9. 遥测硬关站点（v1.5.30 新增）

**为什么要做**：`/config` 的 Enable Telemetry 是**账号级**设置（不落 `settings.json`），关掉之后日志里仍有 POST；
`--disable-telemetry` 在 v1.5.30 只存在于 `agy acp` 子命令，TUI 直接报
`flags provided but not defined: -disable-telemetry`（`--version` 会先打印再退出，别拿它当"参数可用"的证据）。

**流量是怎么炸的**：失败重试会把**整个批次重新上传**。12-13 14:05:08–14:08:40 的日志是每 5 秒一条 EOF，连续 30+ 次；
上游同款报告：`#1537` 3 小时 16 GB、论坛 `language_server.exe` 一天 18.28 GB 全在 `play.googleapis.com/log`、
linux.do 24 小时 22.3 GB。

**定位**（v1.5.30，PE32+ x64）：

| 事实 | 值 |
| :--- | :--- |
| 唯一上行入口 | `clearcut.(*Client).Log` @ fo `0x3d4c8c0`（`google3/wireless/android/play/playlog/go/clearcut`） |
| 字符串 `https://play.googleapis.com/log` 的 `lea` 引用 | `cel.(*Client).newClearcutClient`、`telemetryclient.isClearcutTarget`、`telemetryclient.NewAntigravityClient`、`language_server.(*Server).handleUpstreamClearcutForwarding` |
| `Log` 的 5 个调用方 | `LogEvent` / `LogWithEventCode` / `(*metalogger).flush` / `cel.(*Client).LogError` / `telemetryclient.(*clearcutLogger).Log` —— 全是遥测路径 |
| `g3syslog.(*G3Syslog).Error` | 只调 `base/go/log.ErrorDepth`，不联网 |

**补丁**：入口 stock `4c 8d 64 24 d8`（`lea r12,[rsp-0x28]`）→ `31 c0 90 c3`（`xor eax,eax; nop; ret`）。
两个直接调用方在 `call` 之后立刻 `leave; ret`，`Log` 无返回值 ⇒ 入口直接返回安全。
事件不再进缓冲 ⇒ 批量、压缩、重试全部归零；账户开关和代理规则都不再是必需品。

站点：`sites_win.json` 的 `telemetry_clearcut_off`（`return_const`，锚点 `d8 4d 3b 66 10` @ +4）。

**验证**：`--probe` 184/184；二次 `--apply` 0 写入（SHA 不变）；`--revert`（从 `.win.orig`）→ `--apply`
往返 SHA 一致 `4F0A2F78…`；TUI 两轮会话正常收发并干净退出。

**局限**：账号已关闭 Enable Telemetry 时，40 秒窗口内观察不到 POST（只看到 `mcp.context7.com` /
`www.gstatic.com` / `registry.npmmirror.com`），所以"拦截生效"的证据是代码级（唯一上行入口被替换为 `ret`），
不是抓包级。

## 版本历史

| 版本 | 内容 |
| :--- | :--- |
| v1.5.18 | 本篇逆向定性。无新增补丁站点——`isMonitorEnabled_false`（本项目首个站点）已覆盖全部客户端审查面 |
| v1.5.30 | 新增 `telemetry_clearcut_off` 站点：`clearcut.(*Client).Log` 入口改 `xor eax,eax; ret`，切断 `play.googleapis.com/log` 唯一上行入口（详见 §9） |
| v1.5.31 | `telemetry_clearcut_off` 重定位继续命中；退役 task-log-io -> 181 站点；上游 `0c8aecb` 新增 `halloween.init.1` 提前返回 -> 182 站点，probe 182/182 |
