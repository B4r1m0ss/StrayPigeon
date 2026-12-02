# 实验数据字段说明

本目录是 `/home/Yuxiang/githubs/StrayPigeon` 论文 v3 的原始实验数据。
**不要提交进仓库**，也不要删除逐轮记录。

## 先读哪个

| 想知道的 | 读 |
|---|---|
| 全部结论与边界 | `FINAL_STATUS.md` |
| 逐项配对数字（论文表 5/6/8 的来源） | `summary_v2.json`（本目录各处）与 `sessions_phase_summary.json` |
| 重算所有汇总 | `python3 aggregate.py`（只读 `rows`，不改原始文件） |
| 论文数字是否与数据一致 | `/home/Yuxiang/githubs/StrayPigeon/docs/paper/verify_numbers.py` |

## 旧 `summary.json` 的两个坑

1. `e2_netns_batch2/summary.json` 写 `off.n = 20`，看起来是 20 次有效 off 样本。
   实际上这 20 行**全部 `exit = 124`**（netns testbed 起不来，驱动 100 s 超时）。
   有效 off 样本只有 `e2_netns_batch` 里的 5 次。
   `e2_netns_off_final/summary.json` 同理，10 行全 `exit = 124`。
2. `e5_netem/summary.json` 对失败档位写 `n = 0`，因为原汇总只统计成功。
   100 ms + 1% 丢包档实际每档跑了 3 次，全部失败，尝试次数要看 `rows`。

`aggregate.py` 生成的 `summary_v2.json` 用 `attempted / valid / ok / timeouts / excluded`
把这些分开了，**以 `summary_v2.json` 为准**。

## 各实验的有效样本口径

| 实验 | attempted | valid | 说明 |
|---|---:|---:|---|
| E1 | 100 | 100 | `e1_session_20.json` + `e1_session_80.json` |
| E6 | 100 | 100 | `e6_cloud_b_20.json` + `e6_cloud_b_80.json` |
| E1b LAN 4 MiB | 3 | 3 | `e1b_lan_4m.json`，A(.138)→B(.14)，真实邮箱 + 文件，SHA 全一致 |
| E1b LAN 64 MiB | 1 | 1 | `e1b_lan_64m.json` |
| E6b 云→NAT 1 MiB | 见文件 | 见文件 | `e6b_cloud_1m.json`，云公网→家庭 NAT，吞吐高度不稳定 |
| E2 off | 35 | 5 | 30 次 testbed 超时；论文只报 5 次 |
| E2 on | 25 | 25 | 首批 5 + 复现 20 |
| E3 direct | 34 | 34 | 20 + 14 两批 |
| E3 repunch | 34 | 34 | 20 + 14 两批 |
| E3 newsocket | 20 | 0 | 0/20 是结果，不是缺陷（handshake timeout） |
| E4 | 30 | 28 | 2 次 `shared = null`，testbed 未起来 |
| E5 LAN | 15 | 15 | 4/64/256 MiB 各 5 |
| E5 netem 100 Mbps | 9 | 9 | 4/64/256 MiB 各 3 |
| E5 netem 100 ms+1% | 9 | 0 | 4/64/256 MiB 各 3，全 40 s 超时 |
| E5 netem 分解 | 13 | 13 | `e5_netem_decomp.json`；延迟×丢包交互，4 MiB 需 28.7–65.2 s |
| E5 1/2 GiB | 4 | 4 | 本机 1/2 与 A/B 1/2 |
| E8 | 100 | 100 | 正确 50 + 错误 50 |
| E9 | 20/15/15/15 | 同 | 16 会话 / MTU1200 / MTU1400 / 模拟续传 |

## E1/E6 的时间戳语义

探针在四个状态打点：`bound` → `peer_ready`（收到对端候选）→ `punching` → `connected`。
`connect_s` 是**从各侧进程自己的起点**算的，所以两侧中位数不能直接相减：
E1 两侧探针启动时刻中位相差 1.99 s，而 `connected` 的实际墙钟时刻只差 28 ms。
阶段分解见 `sessions_phase_summary.json`，论文表 5 的“等邮件 / 邮件后”两列来自它。

## E1b 的口径

E1b 跑在 E1 用的两台 LAN 主机上（A `.138` 发起、B `.14` 响应），信令走真实 163/126 的
SMTP/IMAP，数据面跨真实 LAN，但**两端之间没有 NAT**。
重跑：`python3 run_mail_file_vm.py --topology lan --size 4194304 --rounds 3`
（需要 `~/.ssh/straypigeon_exp` 已授权到 A/B）。

同机版 `run_mail_file.py` 只用 `mail.env` 的 A_*/B_*，早期冒烟用，论文不引用。
`e6b_cloud_1m.json` 是云→NAT 的文件传输，用了 `--topology cloud`。

## E2 复现的两个坑

1. `e3test` 的 EIM 模式在当前环境会卡在 `peer_ready` 之后（两侧都不写结果 JSON，`exit=124`）。
2. 改成 LAN 模式加 `--idle 6` 也一样卡住；`--idle 0` 正常。也就是说 **IDLE>0 的路径会挂**，
   这正是当初 E2 off 扩量 30 次全部 `exit=124` 的原因。
   给 `nat_experiment.py` 加 `os._exit(0)`（结果写盘后硬退出）也没解决，说明卡在写结果之前。

论文按“off 有效 5 / on 25”如实写，未再补样本。

## 批量驱动脚本

E1b 的驱动是 `mail_file_probe.py` + `run_mail_file.py`（已存档，可重跑）。
E2/E3/E5 的批量驱动脚本**没有存档**，目前只剩逐轮 JSON 和 `*_1.log` 等日志。
复现时需要用 `e3test/scripts/nat_experiment.py` + `netns_testbed.sh` 重新搭，
新旧数据的可比性需要重新论证——这是尚未完成的一项。
