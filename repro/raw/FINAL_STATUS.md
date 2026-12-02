# 实验补齐状态（2026-11-06）

> **数据口径以 `FIELD_NOTES.md` + 各目录 `summary_v2.json` 为准**（`aggregate.py` 生成，
> 只读 `rows`）。旧的 `summary.json` 有两处易误读字段，见 `FIELD_NOTES.md`。

## 已完成

| 实验 | 结果 | 数据 |
|---|---|---|
| E1 完整 Session | **100/100**；A median 10.41 s（p95 10.89），B median 12.38 s（p95 12.85） | `e1_session_20.json` + `e1_session_80.json`，汇总 `e1_100_summary.json` |
| E2 PING on | **20/20** 保持连接并收到文件 | `e2_netns_batch2/summary.json` |
| E2 PING off | **5/5** idle 后 closed、0/5 文件；扩量 off 批次因 testbed timeout 跳过 | `e2_netns_batch/summary.json` |
| E3 direct | **34/34**，median 61.5 ms（20+14） | `e3_netns_batch/summary.json` + `e3_netns_batch2/summary.json` |
| E3 repunch | **34/34**，median 61.6 ms（20+14） | 同上 |
| E3 new socket | **0/20**，全部 handshake timeout（负结果，实验完成） | 同上 |
| E4 APDM 实际打洞 | 30 轮中 **28 轮有效**：28/28 apdm + PUNCH_TX + E_NO_PATH；0 次 E_SYMMETRIC_NAT；2 轮 testbed 未起来 | `e4_apdm_batch.json` |
| E5 LAN 4/64/256 MiB | 各 **5/5**；256 MiB median 11.24 s（约 191 Mbps） | `e5_lan/summary.json` |
| E5 1 GiB / 2 GiB | 本机 **28.61/54.45 s**；A/B 4C4G **36.14/73.64 s**；SHA 均一致 | `e5_big_files.json`、`e5_ab_4c4g.json` |
| E5 netem 100 Mbps | 4/64/256 各 **3/3**，约 92 Mbps | `e5_netem/summary.json` |
| E1b 真实邮箱文件传输（LAN） | **4 MiB 3/3、64 MiB 1/1，SHA 一致**；4 MiB 文件 0.202/0.222/0.222 s，连接 A 11.32/10.77/10.20 s、B 12.48/11.88/11.31 s；64 MiB 文件 1.91 s（约 280 Mbps），连接 A 11.32 s、B 12.45 s | `e1b_lan_4m.json`、`e1b_lan_64m.json` |
| E6b 云→NAT 文件传输 | 1 MiB **6/6 完成、SHA 一致**；接收耗时 1.57/1.67/1.69/1.69/53.41/57.38 s（双峰） | `e6b_cloud.json` |
| E1b 同机对照（旧） | 4 MiB 3/3、64 MiB 1/1，SHA 一致；仅作冒烟，不写进论文 | `e1_mail_file_4m.json`、`e1_mail_file_64m.json` |
| E6 云+B | **100/100**；Cloud median 11.23 s（p95 13.13），B median 13.37 s（p95 15.26） | `e6_cloud_b_20.json` + `e6_cloud_b_80.json`，汇总 `e6_100_summary.json` |
| E8 pinning | 正确 **50/50**；错误 **50/50** 拒绝 | `e8_pinning_pilot.json` |
| E9 16 会话 | **20/20**，每轮 16/16 | `e9_batch.json` |
| E9 MTU 1200/1400 | 各 **15/15** | `e9_batch.json` |
| E9 模拟续传 | **15/15** | `e9_batch.json` |

## 未完成/跳过

| 项 | 原因 |
|---|---|
| E2 off 扩量到 20 | 追加 off 批次 testbed 超时（exit 124），已跳过；有效 off 仅 5 组 |
| E2 总 96 组 | 未达到；有效 off 5 + on 20 |
| E4 30/30 | 2 轮 testbed 未起来（无 shared），有效 28 轮 |
| E5 netem 100 ms + 1% | **0/3**，4 MiB 文件 40 s 超时；这是真实弱网失败，不是脚本没跑 |
| E5 netem 200 ms + 2% | 未跑 |
| E5 netem 5 次/档 | 实际 3 次/档 |
| E9 真实断网中断续传 | 当前是预置 `.part` 模拟，不是真实断网 |
| E7 WebRTC/Iroh 基线 | 按约定不做 |
| E10 provider 矩阵 | 按约定不做 |

## 结论

- 单连接 one-stream 支持 2 GiB；1 GiB/2 GiB 在 A/B 4C/4G 均成功。
- LAN 约 190–237 Mbps；本机 netns 约 300–315 Mbps；弱网 100 ms+1% 失败。
- 同 socket handoff 必需；new socket 0/20。
- APDM 是实际打洞后 E_NO_PATH，不是提前拒绝。
- E1/E6 各 100 轮全成功；E8 pin 修复有效。
- **E1/E6 连接时间已做阶段分解**（`sessions_phase_summary.json`）：发起侧 10.41/11.23 s 里
  10.40/11.21 s 是等对端信令邮件；responder 的 7.71/6.60 s “邮件后”是在等发起侧完成邮件往返。
  两侧探针启动本来差 1.99/2.06 s，实际 `connected` 墙钟只差 28 ms / −84 ms，
  所以“B 慢 2 s”是测量起点差，不是协议代价。
- E1b：真实 163↔126 信令下文件可传（4 MiB 3/3、64 MiB 1/1，SHA 一致），两端是
  E1 用的两台 LAN 主机（.138 → .14，跨真实 LAN，但两端之间无 NAT）。
  驱动 `run_mail_file_vm.py --topology lan`；同机版 `run_mail_file.py` 仅作冒烟。
- `/tmp` 已清理到 44 MB；`/home` 无 >100 MB 测试文件。
