# 数据字典

单位约定：所有时间量为**秒**（浮点），时间戳为 Unix epoch（秒）。`<mailbox>` 表示已脱敏的邮箱地址。

---

## 1. 会话记录（E1 / E6）

文件：`repo/repro/data/e1_session_{20,80}.json`、`e6_cloud_b_{20,80}.json`（顶层是数组）

```json
{"round": 0, "runid": "e1-0-...",
 "A": {"exit": 0, "result": {"event": "result", "ok": true, "connect_s": 11.2, "role": "A",
        "events": [{"t": 1793906813.09, "state": "bound", "peer": "B"}, ...],
        "done": true, "elapsed_s": 12.25}, "stderr": ""},
 "B": {...}}
```

| 字段 | 含义 |
|---|---|
| `round` | 轮次编号（E1 0–99，E6 同） |
| `result.ok` | 本侧是否完成（进程退出前的自报） |
| `result.connect_s` | 本侧从进程启动到打洞完成的秒数 |
| `result.elapsed_s` | 进程总运行秒数（含收尾） |
| `events[].t` | 状态事件时间戳（墙钟） |
| `events[].state` | `bound` → `peer_ready` → `punching` → `connected` |
| `events[].peer` | 对端地址（E1/E6 中部分已脱敏为 `<lan-ip>` / `<public-ip>`） |

**两跳**：`hop1 = B.peer_ready.t − A.bound.t`，`hop2 = A.peer_ready.t − B.peer_ready.t`。
E6 的角色键是 `Cloud` 与 `B`（不是 `A`/`B`）。

## 2. X1 通道对照

文件：`workspace/experiments/data/x1_lan_40.json`（数组，80 条）

| 字段 | 含义 |
|---|---|
| `round` | 交错编号 |
| `arm` | `email` 或 `http` |
| `ts` | 该轮开始时间戳 |
| `A` / `B` | `{exit, ok, connect_s, events, stderr}`，events 结构同上 |

## 3. X2 重新协商

文件：`workspace/experiments/data/x2_renegotiation.json`（数组，20 条）

| 字段 | 含义 |
|---|---|
| `baseline` | 同 socket 移交给 QUIC 的基线（`{runid, A, B}`） |
| `renegotiation` | 换新端口、新 PSK、重走邮箱的会话（`{runid, A, B}`） |

## 4. 矩阵 / 限速记录

文件：`workspace/analysis/exp/matrix_rows.jsonl`（157 行）、`paced_rows.jsonl`（60 行），每行一条邮件

| 字段 | 含义 |
|---|---|
| `src` / `dst` | 发送方 / 接收方代称（`126`、`163`、`qq`、`189`、`sina`、`139`） |
| `src_email` / `dst_email` | 邮箱地址；归档中为 `<mailbox>` |
| `round` | 该组合第几轮 |
| `sid` | 会话/邮件标识（主题里的序号） |
| `smtp_accept_s` | **提交耗时**：客户端提交 → SMTP 返回 250 |
| `submit_s` | 客户端组装/发送前的耗时，可为负（时钟回跳） |
| `queue_s` | 客户端内部排队，通常 0 |
| `total_s` | **从提交起算**到 IMAP 可见的总秒数（成功的行才有意义） |
| `visible_after_last_s` | 最后一次轮询到可见的间隔 |
| `received_count` | 匹配到的邮件数 |
| `ok` / `found` | 是否成功 / 是否在收件箱找到 |
| `folder` | 找到的文件夹（`INBOX` 或垃圾箱） |
| `reason` | 失败原因（异常类名或 SMTP 返回码原文） |

**PAV（接收后可见性）= `total_s − smtp_accept_s`**；矩阵的 `total_s` 含提交，不要直接与 PAV 比较。

## 5. Received 头探针

文件：`workspace/experiments/data/received_latency.json`（40 条）

| 字段 | 含义 |
|---|---|
| `t0` / `t_accept` / `t_visible` | 提交、SMTP 接收、IMAP 可见的时间戳 |
| `total_s` | `t_visible − t0` |
| `smtp_accept_s` | `t_accept − t0` |
| `received` | 原始 `Received` 头字符串数组（取第一个可解析的时间） |
| `src` / `dst` / `round` | 方向与轮次 |

传输 = `Received 时间戳 − t_accept`（负值=两机时钟偏移）；可见性 = `t_visible − Received 时间戳`。
189 的 Received 时钟偏约 14 小时，不能参与此项计算。

## 6. 端到端（fullstack）

文件：`workspace/analysis/exp/fullstack_rows.jsonl`（5 行）

| 字段 | 含义 |
|---|---|
| `round` | 轮次 |
| `pair` | `163->sina` |
| `delay` | 注入的候选延迟（本组为 0） |
| `A` / `B` | `{exit, result{ok, connect_s, role, events, elapsed_s}, states, stderr}` |

## 7. 租约重放

文件：`workspace/analysis/exp/local_lease_rows.log`（文本，15 行）
每行一次运行，含注入延迟与终止状态（`ok` / `E_NO_CANDIDATE` / `E_REPLAY`）。
`failure_rows.jsonl` 是早期"邮箱延迟臂"批次，被 126 限流打断，只完成 0 秒臂。

## 8. 三臂移交 / NAT

| 文件 | 结构 | 关键字段 |
|---|---|---|
| `e3_netns_batch_summary.json` | `{rows, summary}` | `summary.direct/repunch/newsocket.{n,ok,median_quic_s,all_quic_s}` |
| `e3_netns_batch2_summary.json` | 同上 | 第二批 14/14/10 |
| `e3_newsocket_lan.json` | `{result, contrast, rows}` | 无 NAT 对照 3/3，60.2 ms |
| `e2_netns_batch_summary.json` | `{rows, summary}` | `summary.off/on.{n,closed,file_received}` |
| `e2_netns_off_final_summary.json` | `{n,closed,file_received}` | 换 socket 在 NAT 下 10/10 失败 |
| `e4_apdm_batch.json` | `{summary, rows}` | `summary.{n,both_apdm,both_punch_tx,both_no_path}`；每行 `initiator/responder.{nat,peer_nat,punch_tx,error}`、`p2p1_{a,b}` 包数 |
| `e4_apdm_actual.json` | 单轮明细 | 探测包计数、时间戳 |

## 9. 吞吐 / 弱网

| 文件 | 结构 | 关键字段 |
|---|---|---|
| `e5_lan_summary.json` | `{rows, summary}` | `summary["<字节数>"].{n,seconds[],median_s,median_mbps}` |
| `e5_big_files.json` | `{topology, "1GiB", "2GiB", rows}` | 大文件轮次 |
| `e5_ab_4c4g.json` | `{topology, A_resources, B_resources, "1GiB","2GiB"}` | 4 核 4 GiB 主机对照 |
| `e5_netem_summary.json` | `{rows, summary}` | `summary["<profile>/<字节数>"].{n,ok,median_s,mbps}`；`profile` 形如 `rate100`、`rate100_d100_l1` |
| `e5_netem_decomp.json` | `{experiment, harness, finding, rounds, rows}` | 分解实验：只延迟 / 只丢包 / 两者叠加 |

行内 `file.{seconds,bytes,received}` 是实际传输结果；`received=false` 表示超时未收全。

## 10. 安全与功能

| 文件 | 结构 | 关键字段 |
|---|---|---|
| `e8_pinning_pilot.json` | `{good,bad,n_good,n_bad,good_pin,bad_pin,rows}` | `good/bad` 为接受/拒绝计数，各 50 |
| `e9_batch.json` | `{16_sessions, mtu_1200, mtu_1400, resume}` | 每组 `{n,ok,rows}` |

## 11. WebRTC 基线

文件：`baseline/pairs_raw.json`（20 对）

| 字段 | 含义 |
|---|---|
| `round` | 轮次 |
| `current` / `baseline` | 两臂记录，内含 `cloud`/`B`（或 A/B）、`ok`、`exit`、`t0`、`t_session_done`、`t_handoff`、`sid`、邮箱（已脱敏） |

## 12. 派生结果

`derived/results.json` 的顶层键：
`meta`（生成时间、bootstrap 次数）、`e1_lan_100`、`e6_cloud_100`、`x1`、`matrix`、`received`、`handoff`、`nat`、`throughput`、`security_functional`、`fullstack`、`lease_local`。
每个统计块里 `median`/`median_ci`/`iqr`/`p95` 都是秒；`wilson` 是比例区间；`r2`/`adj_r2` 是方差分解结果。

---

## 附：常见计算式

- 建连时间 = `connect_s`（同侧）；两跳 = `hop1 + hop2`（串行）。
- PAV = `total_s − smtp_accept_s`。
- 组合中位的中位 = 先按 (src,dst) 求中位，再对这些中位求中位；合并中位 = 直接对所有行求中位。
- 会话模型：串行 = hop1 + hop2；并行 = max(hop1, hop2)。
