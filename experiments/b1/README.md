# experiments/b1 — T01 M1a + T02 M1b harness（采集 / 编排 / 分析）

面向 **T01 M1a 早探测（两封照发）pilot** 的跨机采集与分析工具；也可复用于 T00/T02/T05 等遵循 `new_round_record.schema.json` 的实验。

- 冻结代码：`b1` HEAD **`adfc851`**（33 模块/187 测试；P1 v2、限速/新鲜度、M1a 早探测、B 长听窗口、PSK 派生身份+SPKI pin、IMAP baseline）。
- 协议：`<data-archive>/<new-experiment-data>/T01/PROTOCOL.md`（草稿→lead 冻结）。
- 文件：
  - `remote_probe.py`：单侧探针（Session + P1 统计 + A 侧 peer-mail watcher + 同 socket QUIC handoff + 事件/时间戳/计数 → 一行 JSON；凭据不落盘）。
  - `run_campaign.py`：主机编排（部署/版本、MTA 凭据与 CA、自测 HTTP rendezvous、UDP 时钟同步、每轮 sudo tcpdump、pcap/日志/MTA 片段采集、JSONL、脱敏 raw、pacing/stop/resume/dry-run/recon）。
  - `analyze.py`：schema 校验、P50/P95/P99、Wilson、bootstrap、hop/early/fallback/P1/邮件、pcap P1 验证、watcher/MTA 证据、预注册判据检查、summary JSON+MD。
  - 本 README。
- 写作用域：`experiments/b1/`；不改 `p2p/`。运行主机需用仓库 venv：`<repo-root>/.venv/bin/python`（含 paramiko）。

## 1. 快速开始

```bash
PY=<repo-root>/.venv/bin/python
cd <repo-root>
$PY experiments/b1/run_campaign.py --help
$PY experiments/b1/run_campaign.py deploy                  # 部署 + 版本/依赖/能力确认（A/B/cloud）
$PY experiments/b1/run_campaign.py probe                   # 只读校验 lead 的 163→126 探针结果（不重发）
$PY experiments/b1/run_campaign.py run --topology lan --rounds 1 --arms S0_serial,M1a_early \
    --tag t01_lan_dryrun --overwrite                       # LAN MTA dry-run（2 轮；不碰真实邮箱）
$PY experiments/b1/analyze.py --data "<T01>/derived/dryrun/t01_lan_dryrun/rounds.jsonl" \
    --raw-dir "<<raw-archive>>/T01/dryrun/t01_lan_dryrun" \
    --derived-dir "<T01>/derived/dryrun/t01_lan_dryrun" --out-prefix T01_m1a_lan_dryrun
```

`<T01>`=`<workspace>/<data-archive>/<new-experiment-data>/T01`（脚本默认用该路径）；
`<<raw-archive>>`=`<workspace>/<raw-archive>`。

**正式命令（需 lead GO）**

```bash
# LAN 正式 25×2（受控 MTA，不碰真实邮箱）
$PY experiments/b1/run_campaign.py run --topology lan --rounds 25
# cloud_to_home 真实邮箱（12×2；必须 --allow-real-mail；默认 --max-emails=48 硬上限）
$PY experiments/b1/run_campaign.py run --topology cloud_to_home --rounds 12 --allow-real-mail
# home_to_cloud 回退（8×2；默认 --max-emails=32）
$PY experiments/b1/run_campaign.py run --topology home_to_cloud --rounds 8 --allow-real-mail
# real_mail_lan 有利角色（12×2；真实 163/126 + LAN 数据面；独立 JSONL）
$PY experiments/b1/run_campaign.py run --topology real_mail_lan --rounds 12 --tag T01_m1a_real_lan --allow-real-mail
$PY experiments/b1/analyze.py --data "<T01>/data/T01_m1a_rounds_real_lan.jsonl" --out-prefix T01_m1a_real_lan
# cloud_to_home recon（1 轮，M1a 或 S0；云=126 发起 → VM B=163 响应；见 §5）
$PY experiments/b1/run_campaign.py run --topology cloud_to_home --arms M1a_early --rounds 1 \
    --tag t01_cloud_recon --out-data "<T01>/derived/recon/cloud_1round/rounds.jsonl" \
    --derived-dir "<T01>/derived/recon/cloud_1round" --raw-root "<<raw-archive>>/T01/t01_cloud_recon" \
    --arch-raw-root "<T01>/raw/recon/cloud_1round" --allow-real-mail --max-emails 2 --clock-sync per_round --stagger 3.0
# 分析（正式数据 + <raw-archive> 原始 pcap + 探针；输出 derived/T01_m1a_summary.{json,md}）
$PY experiments/b1/analyze.py
```

**真实邮箱 GO 前的 1 轮 recon（推荐独立目录，成本 2 封真实邮件）**

```bash
$PY experiments/b1/run_campaign.py run --topology cloud_to_home --arms M1a_early --rounds 1 \
    --tag t01_cloud_recon --out-data "<T01>/derived/recon/cloud_1round/rounds.jsonl" \
    --derived-dir "<T01>/derived/recon/cloud_1round" \
    --raw-root "<<raw-archive>>/T01/t01_cloud_recon" --arch-raw-root "<T01>/raw/recon/cloud_1round" \
    --allow-real-mail
# 或直接用 dryrun 标签自动隔离：--tag t01_cloud_recon_dryrun --overwrite（不允许真实邮箱时无法发信）
```
运行前先 `--dry-run` 看轮数/邮件预算/预计耗时；真实邮箱若未传 `--allow-real-mail` 直接拒绝；每轮 2 封、轮间 ≥12 s；`--max-emails` 未指定时默认 = 计划邮件数（硬上限）；`--stop-failures 3` 连续失败即停；`--resume` 续跑追加不覆盖。

**自测（无需真实邮箱）**

```bash
$PY experiments/b1/run_campaign.py run --topology selftest_local --rounds 1 --overwrite
$PY experiments/b1/run_campaign.py run --topology selftest_lan_http --rounds 2 --overwrite
$PY experiments/b1/run_campaign.py run --topology selftest_cloud_http --rounds 2 --overwrite
$PY experiments/b1/run_campaign.py run --topology selftest_home_cloud_http --rounds 2 --overwrite
$PY experiments/b1/analyze.py --selftest-topology selftest_local     # 其余 topology 同理
```

## 2. 拓扑与默认参数

| topology | A（initiator） | B（responder） | 信令 | A/B UDP | 轮数/臂（默认） | 真实邮件 | 备注 |
|---|---|---|---|---|---|---|---|
| `lan` | VM A (<mailbox-alice>) | VM B (<mailbox-bob>) | 受控 MTA（VM A；993/465，lab CA） | 40100 / 40101 | 25 | 否（lab 域） | STUN 关闭；host 候选；poll 0.05 s |
| `cloud_to_home` | cloud (163) | VM B (126) | 真实邮箱 SMTP/IMAP | 40000 / 40101 | 12 | 是（48 封） | STUN srflx；poll 0.5 s；`imap_baseline=1` |
| `home_to_cloud` | VM A (163) | cloud (126) | 真实邮箱 SMTP/IMAP | 40100 / 40000 | 8 | 是（32 封） | 协议预期 M1a 回退（家宽端口受限）；实测冷 NAT 首轮回退、暖 NAT 后 early 生效（见 §5/§7） |
| `real_mail_lan` | VM A (163) | VM B (126) | 真实邮箱 SMTP/IMAP（LAN 数据面，`stun=[]`） | 40100 / 40101 | 12 | 是（48 封） | **有利角色**：hop1=163→126 快、hop2=126→163 慢；独立数据文件 `T01/data/T01_m1a_rounds_real_lan.jsonl`；topology=`LAN_real_mail`；stagger 8 s；`watch_after_handoff=15 s` |
| `selftest_local` | controller | controller | file 通道 | 41100 / 41101 | 2 | 否 | 本机两进程；无 pcap |
| `selftest_lan_http` | VM A | VM B | 控制器临时 HTTP 会合 | 41100 / 41101 | 2 | 否 | 验证部署/抓包/pcap/跨机握手 |
| `selftest_cloud_http` | cloud | VM B | cloud:80 临时 HTTP 会合 | 40000 / 40101 | 2 | 否 | 验证真实云↔家 UDP 路径 + 云抓包 |
| `selftest_home_cloud_http` | VM A | cloud | cloud:80 临时 HTTP 会合 | 40100 / 40000 | 2 | 否 | 验证家→云回退路径 |

- 两臂：`S0_serial` / `M1a_early`；随机交错 `seed=20261218`；B 先启动（stagger：LAN 0.8 s、真实 2.5 s）；pace：LAN 1 s、真实 12 s。
- 共同开关：`p1_v2=1, p1_freshness=5.0, p1_rate_limit=0.5, lazy_refresh=0, lease_ttl=45, punch_window=15, responder_listen=0(auto), replay_window=120, apdm_early_exit=1, imap_baseline=1, quic_handoff=1, quic_identity=1, quic_idle_timeout=30, quic_ping_interval=0, file_bytes=0`；超时 `signal_timeout`：LAN 20 s、真实 45 s；`handoff_timeout=15, message_timeout=8`。
- 时机：A 的 `bound` 为主指标起点；B 提前启动不计入主指标（`b_bound` 仍记录并归一到 A 时钟）。成功判据：A（client）QUIC TLS 完成 + 收到 `ack-b1`；B（server）收到 `hello-b1` 并回 `ack-b1`；两侧同时 ok。
- `--tag` 含 `dryrun` 或传 `--dryrun` 时，输出自动隔离到 `derived/dryrun/<tag>/`、`raw/dryrun/<tag>/`、`<raw-archive>/T01/dryrun/<tag>/`，不污染正式数据；`--overwrite` 仅对 selftest/dryrun 生效。

## 3. 数据路径与脱敏

| 内容 | 路径 | 说明 |
|---|---|---|
| 正式 JSONL | `T01/data/T01_m1a_rounds.jsonl` | 每轮一条（schema）；失败/超时/回退保留；`--resume` 追加 |
| 探针结果 | `T01/data/account_probe_163_to_126.json` | lead 执行；`run_campaign.py probe` 只读校验；`analyze.py` 纳入摘要 |
| 脱敏 raw | `T01/raw/rounds/<run_id>/{A_events.json,B_events.json,meta.json}` | 事件/时间线/计数/watcher/MTA 真值；IP/邮箱/口令已替换占位符 |
| 脱敏 meta | `T01/raw/{deployment.json,campaign_meta.json}` | 版本/commit/digest/时钟/计划/停止原因（无凭据） |
| 原始 pcap/日志 | `<raw-archive>/T01/<tag>/<run_id>/` | `A/B_result.raw.json, *_stdout.log, *_stderr.log, *_session.log.jsonl, pcap-A/B.pcap, mta_{mail,postfix,dovecot}.log, meta.json`；含真实 IP/邮箱/sid；不打包/不进 git |
| 摘要 | `T01/derived/T01_m1a_summary.{json,md}` | 每次 `analyze.py` 重算；含 pcap 逐轮验证与判据检查 |
| 自测/dry-run/recon | `T01/derived/{selftest,dryrun,recon}/...`、`T01/raw/...`、`<raw-archive>/T01/...` | 与正式样本隔离 |

脱敏规则：真实邮箱→`<mailbox-163>/<mailbox-126>`/`<mailbox-alice>/<mailbox-bob>`；IP→`<cloud-ip>/<home-ip>/<lan-ip-A>/<lan-ip-B>/<controller-ip>/<loopback>`（未知公网→`<home-ip>`、未知私网→`<lan-ip-other>`）；`remote_probe` 输出前先把真实邮箱替换为占位符、凭据/PSK/token 一律 `***`；`run_campaign` 对写入归档 JSONL/raw 的对象再做一次 IP/邮箱正则兜底（Postfix Message-ID、clock host 等也不会泄漏）；凭据/口令/PSK 只存在于运行时内存与远端 0600 临时配置（probe 读后立即删除）。

**凭据处理**：真实邮箱 `04_.../<secret-root>/<accounts-file>`（只读）；VM sudo 口令 `<secret-root>/creds/<vm-creds-file>`（仅用于 VM 上 sudo tcpdump，经 stdin 传入，不落盘/不打印）；LAN 账号/CA 运行时从 VM A/B 本机 `<mta-config-dir>/` 读取（`<lab-accounts-file>` 0600；CA 644），不复制进归档/仓库。Cloud 抓包直接 root。

## 4. 关键机制

- **P1 早探测（M1a）**：A 发候选后进入 `_recv_candidate(early_probe=True)`，边轮询邮箱边排空 UDP；收到合法 P1 v2 probe（nonce=A.nonce、HMAC/新鲜度通过）即回 echo、记 `first_p1`/`early_used`，直接 handoff；若先看到 B 候选邮件则走串行（`fallback=true`）。B 两封照发、长听（auto 窗口至 signal deadline+5 s）。
- **A 侧 peer-mail watcher（关键证据）**：initiator 在 Session 启动前建立**独立 IMAP 连接**（`imap_baseline=1`，0.5 s 轮询；同一账号/CA/ID 逻辑），记录基线 UID 数；拿到本会话 `sid` 后监测新出现的 `p2p1/<sid>/<seq>` 邮件，命中即记 `peer_candidate_visible_at`（首次 SEARCH/FETCH 可见时刻；区间删失上界 ~0.5 s+fetch）并停止；只存时间/UID/sid 前缀，不存主题/地址。`run_campaign` 把它写入 `derived.watch` 与 `timestamps.peer_candidate_visible_at`。M1a 早路径下 A 不会自己读 B 的邮件，watcher 是“P1 早于 A 可见 B 第二封邮件”的直接证据；LAN 另用 MTA 日志真值。
- **LAN MTA 真值**：每轮切取 VM A `/var/log/straypigeon-mta/{mail,postfix,dovecot}.log` 新增行（存 <raw-archive>），解析 A/B 候选邮件的 `submitted_at/queued_at/delivered_at/saved_at`（Dovecot `saved mail to INBOX`，按 recipient 区分；`msgid=unspecified` 时按 recipient+时间窗匹配），写入 `derived.mta_log`。B 候选（bob→alice）的 `saved_at` 是“B 的邮件到达 A 邮箱”的真值。
- **pcap 验证**：A/B 两侧 `tcpdump -i any -n -s 0 -U -w pcap-<side>.pcap udp`（VM 经 sudo，cloud root；SLL2）；`analyze.py` 解析 pcap（pcap/µs/ns、MTP、SLL/SLL2/raw/loopback、IPv4/UDP），按 69 B `P2P2` + sid 匹配识别 P1，区分 probe/reply，按对端地址集合判向（适配 NAT 下本机接口地址≠候选公网地址）；输出 A 侧首入站 P1 时刻、B 侧 A-echo 与 QUIC Initial、以及 P1 相对 watcher/MTA/candidate_received/`first_p1` 的先后。
- **时钟**：A↔B 直连 UDP NTP 式（15 次，最小 RTT 子集偏移中位数；server 在 cloud 或 LAN 的 A；port 40010），记录 `clock_offset_ms = A−B`、RTT、chrony/timesyncd 参考；跨机时间归一 `B_on_A = B_raw + offset`；逐轮（真实拓扑/云自测）或 campaign 首尾（LAN/selftest）测量。VM timesyncd 误差可达 ~40 ms，因此务必用该直测偏移而非系统钟。
- **部署/版本**：`run_campaign` 把仓库 `p2p/` + `experiments/b1/` 打包 tar 推送到 `<base>`（VM `~/b1/stray`、cloud `/root/b1/stray`），清 `__pycache__`，验证 import 与能力（`ProbeGuard`、`quic_identity`、`tls`、`tcpdump`、aioquic/cryptography/Python 版本），写入 `deployment.json`；`code_commit` 标签 = `adfc851:<code_digest12>`（digest 覆盖 `p2p/`+`experiments/b1/` 全部文件）。
- **JSONL 口径**：`timestamps` 全为 A 时钟（秒）：`a_bound,b_bound,a_sent,b_sent,a_peer_ready,b_peer_ready,a_first_p1,b_first_p1,a_punch_start,b_punch_start,a_quic_ready,b_quic_ready,quic_connected,file_done,fallback_decided` + 额外 `a_early_listen,a_peer_ready_state,b_peer_ready_state,b_handoff_ready,a_msg_ack,b_msg_received,b_ack_sent,peer_candidate_visible_at,watch_ready_at`；`derived` 含 `e2e_quic_s, conn_no_quic_s, handoff_to_connected_s, hop1_s, hop2_s, collect_submit_a_s, b_start_to_sent_s, early{...}, fallback, watch{...}, mta_log{...}, pcap{...}, clock{...}`；`counters.p1_wire_est = p1_sent + p1_echoed`（每个出站 P1 一次），与 pcap 交叉核对。详见 `T01/PROTOCOL.md` §5–§6 与 `schemas/event_timeline.md`。
- **失败分类**：`failure_stage ∈ {harness, signal, submit, visibility, auth, punch, handoff, quic, message, file}`；`error_code` 例：`E_SIGNAL_TIMEOUT, E_NO_PATH, E_NO_CANDIDATE, E_KEY_EXCHANGE, E_SYMMETRIC_NAT, E_QUIC_TIMEOUT, E_QUIC_PIN, E_MSG_TIMEOUT, E_SSH_OR_THREAD, E_NO_RESULT`；SSH 线程超时/无结果也会写一条 `harness` 记录，不丢轮。

## 5. 自测与 dry-run 记录（2026-12-18，非正式样本）

| 自测 | 结果 | 验证点 |
|---|---|---|
| `selftest_local`（1 轮/臂） | 2/2 ok | 文件通道；M1a `early_used=true`；e2e S0 0.095 s / M1a 0.045 s；schema 通过；P1 线包 4/2 |
| `selftest_lan_http`（2 轮/臂） | 4/4 ok | 部署/时钟（A−B≈−27 ms，RTT 0.25 ms）/sudo tcpdump/SLL2 pcap 解析；A 入站 P1、B 见 A echo+QUIC Initial |
| `selftest_cloud_http`（2 轮/臂） | 4/4 ok | 真实云↔家 UDP（Cloud:40000↔家宽 EIM）；A−B≈+3.8 ms（RTT 14 ms）；双向 pcap 见 P1/echo/QUIC Initial |
| `selftest_home_cloud_http`（2 轮/臂） | 4/4 ok | 家→云方向；M1a 回退（`fallback=true`）但成功；e2e 0.79–0.89 s |
| **LAN MTA dry-run**（`--tag t01_lan_dryrun`，S0/M1a 各 1） | **2/2 ok** | 受控 MTA（CA/账号运行时读取）、watcher、MTA 真值、pcap、JSONL、脱敏全通；见下 |
| Watcher 真实账号只读预检 | 通过 | cloud→163 基线 189 UID、7 polls/3.5 s、无错；VM B→126 基线 172 UID、无错（IMAP ID + 默认 TLS + baseline） |
| probe 163→126（lead 执行） | ok | 1 封；submit 0.453 s；PAV 5.262 s；126 旧 p1 邮件 152 封（baseline 规避） |
| **cloud_to_home recon M1a**（`t01_cloud_recon`；Cloud=126→VM B=163；stagger 3.0） | 1/1 ok | e2e **8.327 s**；hop1 **6.372 s**（126→163 慢方向）；B 收到→发 0.430 s；A first_p1 比 pcap 晚 0.264 ms；P1 4；P1 早于 watcher visible 1.308 s；quic_connected 早于 visible 0.816 s；无失败/限流 |
| **cloud_to_home recon S0**（`t01_cloud_recon_s0`；同参数） | 1/1 ok | e2e **9.010 s**；hop1 5.821 s；hop2 **1.482 s**；P1 wire 14（B 在 hop2 期间排队探针，A 串行读完候选后才处理）；M1a−S0 = **−0.683 s**（角色反转只省 hop2；未达 ≤6.0 s/≥1.0 s 主收益判据） |
| **real_mail_lan dry-run**（`t01_real_lan_dryrun`；VM A=163→VM B=126；stagger 8.0；4 封） | 2/2 ok | S0 e2e **9.821 s**（hop1 0.749 + hop2 8.216；P1 wire **45**，见 §7）；M1a e2e **1.575 s**（hop1 0.696；early；P1=2；P1 早于 watcher visible 8.605 s；quic_connected 早于 visible 8.535 s）；M1a−S0 = **−8.246 s（−84.0%）**；无失败 |
| IMAP baseline 预检（只读） | 通过 | B=163：baseline 190 UID/30.6 ms，connect+baseline 0.327 s，first poll 0.388 s；A=126：baseline 172/34.3 ms，connect+baseline 0.367 s，first poll 0.519 s；A=VM A→163 与 B=VM B→126 baseline 同样 <0.5 s |

**LAN MTA dry-run 明细**（`derived/dryrun/t01_lan_dryrun/`；`code_commit=adfc851:05f5a1fa3790`；A−B≈−41 ms，RTT 0.30 ms）：
- S0（`r000-lan-s0-...`）：ok；e2e **0.269 s**；不含 QUIC 0.230 s；hop1 0.059 s、hop2 0.042 s；emails=2；P1 线包=4；pcap A 入站 probe 1/reply 1/出站 2；B 见 A echo+QUIC Initial。
- M1a（`r001-lan-m1a-...`）：ok；**`early_used=true`**；e2e **0.296 s**；不含 QUIC 0.256 s；hop1 0.034 s；hop2=null；emails=2；P1 线包=2；pcap 首个入站 P1 比 MTA `b_candidate.saved_at` 早 **132.7 ms**、比 watcher visible 早 744.9 ms；`first_p1` 事件比 pcap 晚 0.28 ms；`quic_ready`/`quic_connected` 均早于 MTA saved（该轮 saved 因 MTA 队列抖动较晚 0.15 s）；watcher 在 saved 后 0.61 s 看到邮件；MTA/watcher/pcap 证据链全通。
- 备注：LAN MTA PAV 仅 ~35–150 ms（有抖动），M1a 的“节省”在 LAN 为百毫秒级且与抖动同量级；**决定性收益看 cloud_to_home（PAV 秒级）**。LAN 判据只看成功 ≥24/25 与中位 ≤3.5 s，M1a vs S0 差异如实报告。
- 脱敏检查：`rounds.jsonl`、summary、`raw/dryrun/**` 无真实邮箱/真实 IP（Postfix msgid、clock host 已兜底）；原始 pcap/日志/MTA 片段在 `<raw-archive>/T01/dryrun/t01_lan_dryrun/`。

## 6. 排障

- **VM tcpdump 权限**：VM 上非 root 无 CAP_NET_RAW；脚本用 `--vm-creds`（默认 `<secret-root>.../creds/<vm-creds-file>`）经 stdin 传 sudo 口令运行 `sudo -S -p '' bash -c 'tcpdump ...'`，pcap 644 可读；口令不落盘。Cloud 直接 root。若 creds 缺失 → 报错并记录 `tcpdump.error`（不静默跳过）。
- **Cloud 端口**：cloud 需 80 空闲（仅 selftest HTTP 会合临时占用，结束 kill；可能残留 `rdv_server.py`，用 `pkill -f rdv_server`）；UDP 40000–40010 已放行；cloud 需 tcpdump（已装 4.99.5）。Cloud `<mta-config-dir>` 无关。
- **LAN MTA**：CA `<mta-config-dir>/ca/ca.crt`、账号 `<mta-config-dir>/<lab-accounts-file>`（两侧各自 0600）；脚本运行时从两侧读取（B 缺 CA 时回退从 A staging 到 `/tmp/b1/ca.crt`）；`imap_host/smtp_host` 用 `<vm-a-ip>`（证书 SAN 含该 IP；不依赖 B 的 `/etc/hosts`）；`P2P_IMAP_CA_FILE/P2P_SMTP_CA_FILE` 同时通过 config 字段与 env 传入。
- **IMAP ID**：163/126 需 RFC2971 ID（`p2p.imap_id`）；watcher 与 Session 通道均已带。126 INBOX 有 172 封旧邮件（153 封旧 p1）；`imap_baseline=1` 做基线快照避免首轮扫箱（否则首轮 ~5 s）。163 INBOX 189 封（0 封 p1）。
- **家宽抖动/多 WAN**：自测中 Cloud↔家宽单程偶尔 170–210 ms（正常 RTT 10–14 ms），家宽出口公网 IP 曾从 `<home-ip>` 变为 `<home-ip>`；每轮 STUN 映射可能与后续 P1 出口短暂不同，串行路径依赖接收端 observed 地址兜底；记录每轮 STUN/pcap 源地址。会抬高云发起 M1a 尾部，属环境噪声，报告时注明。
- **LAN dry-run 复跑**：`--tag t01_lan_dryrun --overwrite` 会自动隔离输出；正式 LAN 用默认 tag/paths（`data/T01_m1a_rounds.jsonl`），不要混用；重复正式跑用 `--resume` 或新 tag。
- **超时/失败**：`--probe-timeout 150`（单侧 SSH 命令上限）；`--stop-failures 3`；`auth`/限流超阈值应停（脚本不自动判断限流，需看 progress/JSONL）。

## 7. 已知限制

- `experiments/b1/` 在冻结时未纳入 git（`adfc851` 只含 `p2p/`+测试）；`code_digest` 覆盖 harness 文件，部署清单在 `deployment.json`；lead 提交后建议复跑 1 轮 LAN dry-run 更新 `code_commit` 标签。
- LAN MTA PAV ~35–150 ms，M1a 早路径与 A 的 IMAP 轮询/阻塞窗口存在竞态（dry-run 稳定命中，正式 25×2 仍可能少数回退，如实报告）；LAN 的 `quic_connected` 可能略晚于 MTA `saved_at`（TLS ~40 ms），故 LAN 以 `first_p1`/`quic_ready` < `saved_at` 为准。
- watcher 的 `peer_candidate_visible_at` 是轮询可见时刻（上界 ~0.5 s+fetch），不是服务端到达；LAN 用 MTA `saved_at` 真值。
- 真实邮箱仅 163↔126、角色固定（163 发起）；不外推角色反转/其它 provider；81 封为预算上限，遇限流/失败立即停并报告。
- pcap 不含 HMAC 校验（无 PSK）；P1 合法性由接收端 guard（`first_p1`/`p1_*`）证明；pcap 验证 wire 时刻 + sid/69B 规则。
- 真实邮箱 campaign 的 `--max-emails` 默认等于计划邮件数，但检查在轮末，最多可能多出 1 轮（2 封）；recon 独立目录会额外消耗 2 封（总 83 封，仍 ≤100–150）。
- **P1 探针列（最终口径，已按 lead 冻结）**：P1<20 只对 **M1a/early 轮与 handoff** 生效；S0 的 responder 从 b_sent 起以 0.2 s 间隔探测，P1 线包随 hop2 线性增长（≈hop2/0.2+O(1)），回显限速生效（每轮 ~1–3，非旧回显风暴），只作 INFO 报告 + pcap/计数一致性检查。实测：real_lan S0 wire 均值 46.8/max 50（M1a 2）；home S0 91.25/94（M1a early 8；冷 NAT fallback 轮 90）；cloud S0 13.75/15（M1a max 5）；LAN MTA S0 4（M1a 2）。`analyze.py` 已按此实现。
- **home_to_cloud NAT 状态依赖（实测新发现）**：协议预期“家宽端口受限 → M1a 回退”，但 8 轮 M1a 中 **仅第 0 轮回退（冷 NAT：A 的 STUN 映射仅对 STUN 服务器开放；B=cloud 的 P1 全被丢弃，直到 A 收到候选后自己 punch 打开映射；首入站 P1 比 candidate_received 晚 145.6 ms）**；第 0 轮 A→cloud:40000 的 punch 打开/刷新了家宽过滤状态（A srflx 映射 `<home-ip>:10677` 全程复用；CGNAT 映射/过滤状态持久 ≥180 s），此后 7 轮 M1a 均 **early 成功**（e2e 2.54–3.11 s）。故 home M1a 表现 = 冷启动回退 + 暖 NAT early；正式报告需单列 round 0 fallback，不能把 7/8 early 当“冷启动也成功”，也不应把第 0 轮当协议失败。`analyze.py` 对 expected_fallback 拓扑按 early 轮做证据检查，并同时报 fallback≥80% 判据（FAIL，0.125）与 early/fallback 明细。
- 报告口径详见 `T01/PROTOCOL.md`（含自测/预跑记录与风险清单）；正式数据版本：LAN 正式=`55e98f6:a69b5a7b2dde`；real_mail_lan 正式=`bc887ab:b95d4d0b3007`；cloud/home 正式=`a37f1ec:b95d4d0b3007`（`a37f1ec` 仅改 t00_t05；harness digest 与 bc887ab 相同 `b95d4d0b3007`，p2p 同 55e98f6）。

## 5b. 正式结果总览（2026-12-18，已入 `data/` 与 `derived/`）

| 拓扑（文件） | 臂 | n/ok | e2e P50 | P95 | hop1 P50 | hop2 P50 | early/fallback | P1（M1a/early） | M1a−S0 | 证据 |
|---|---|---|---|---|---|---|---|---|---|---|
| LAN MTA（`data/T01_m1a_rounds.jsonl`，`derived/T01_m1a_summary.*`） | M1a / S0 | 25/25、25/25 | 0.2347 / 0.2860 s | 0.2832 / 0.3206 | 0.0584 / 0.0566 | — / 0.0474 | 25/25 early、0 fallback | max 2（S0 4） | −51.3 ms（报告） | pcap+MTA+watcher 25/25 |
| real_mail_lan（`data/T01_m1a_rounds_real_lan.jsonl`，`derived/real_lan/`） | M1a / S0 | 12/12、12/12 | **1.998** / 10.980 s | 2.462 / 11.047 | 1.093 / 1.363 | — / 8.578 | 12/12 early、0 fallback | max 2（S0 46.8） | **−8.981 s（−81.8%）** CI [−9.17,−8.63] | pcap+watcher 12/12；P1 早于 watcher P50 −7.70 s |
| cloud_to_home 角色反转（`data/T01_m1a_rounds_cloud.jsonl`，`derived/cloud/`） | M1a / S0 | 8/8、8/8 | 7.964 / 9.189 s | 8.497 / 9.816 | 5.954 / 5.908 | — / 1.561 | 8/8 early、0 fallback | max 5（S0 13.8） | −1.225 s（−13.3%）CI [−1.82,−0.47] | pcap+watcher 8/8；A first_p1 事件比 pcap 晚中位 87 ms（IMAP poll 阻塞，最大 167 ms） |
| home_to_cloud（`data/T01_m1a_rounds_home.jsonl`，`derived/home/`） | M1a / S0 | 8/8、8/8 | 2.731 / 10.963 s（early 2.611；冷轮 10.794） | 8.106 / 11.294 | 0.926 / 1.139 | — / 8.358 | **7 early + 1 fallback（round 0）** | early max 8（fallback 轮 90；S0 91.25） | −8.232 s（−75.1%）CI [−8.41,−7.85] | early 7/7 pcap+watcher；冷轮 fallback 如期 |
| 合计 | — | 60 轮 | — | — | — | — | — | — | — | 真实邮件 121 封（探针 1 + 60 轮×2）；0 失败/4xx/限流；邮箱 163=250、126=232 |

- 数据/raw/摘要路径：`data/T01_m1a_rounds{,_real_lan,_cloud,_home}.jsonl`、`account_probe_163_to_126.json`；`raw/{rounds,real_lan,cloud,home}/`、`raw/recon/*`、`raw/dryrun/*`；`derived/T01_m1a_summary.{json,md}` 与 `derived/{real_lan,cloud,home}/`；原始 pcap/日志在 `<raw-archive>/T01/{T01_m1a_lan_formal,T01_m1a_real_lan,T01_m1a_cloud,T01_m1a_home,t01_cloud_recon,t01_cloud_recon_s0,dryrun/*}/`。
- 归档脱敏复扫（464 文件）：`data/`、`raw/`、`derived/` 无真实邮箱/真实 IP；仅 `PROTOCOL.md` 作为内部协议含真实 IP/lab 地址（公开打包前由 lead 脱敏）。
- 已知 bug 修复（本次 formal 中发现并修）：`analyze.py` expected_fallback 分支 `KeyError: n_fallback_all`；P1<20 改为仅 M1a/early + S0 INFO；home 多候选（srflx+LAN host）pcap/计数容差与 early 证据范围。

## 8. T02 M1b 支持（`M1b_one_delivery`；2026-12-18 新增）

T02 复用 T01 数据面拓扑，但 **数据/raw/摘要树严格分离**（`T02/data|raw|derived`、`<raw-archive>/T02/`；`exp_id=T02_M1b`）；T01 文件永不覆盖。T02 协议见 `T02/PROTOCOL.md`。

### 8.1 臂与 T02 拓扑
- `M1b_one_delivery`（**2026-12-18 阶段 0 后新默认**）：A `early_probe=1,m1b_optimistic=0`；B `early_probe=1,m1b_optimistic=1,m1b_grace=1.5`（自适应上限 `m1b_grace_max=2.5`，`m1b_probe_interval=0.2`；两侧 `early_quic_delay=0`）。A early 等待窗口由 Session 自动延长 `max(base, max_grace)`（默认 2.5 s）。B 收 A 候选后以 0.2 s 间隔 pre-probe：命中→跳过 B 候选（总 1 封，`m1b_hit`，`hit_via=p1_reply|quic_initial`）；超时→回退发 B 候选走串行（总 2 封，`m1b_fallback`/`fallback_decided`）。A 已 early 时若 B 回退，B 的 pre-probe/serial punch 可通过 `MSG_PEEK` 识别 A 的 1200 B QUIC Initial 直接进入 handoff（`fallback_quic_initial`）；handoff 的 `hello-b1` 每 1 s 重试、server 对重复 hello 重发 ack、`message_timeout=12 s`、`handoff_timeout=25 s`（旧 15 s；新 campaign 各臂一致），`hello_retries`/`ack_retries` 记录在 derived。env 同时下发 `P2P_EARLY_PROBE/P2P_EARLY_QUIC_DELAY/P2P_M1B_OPTIMISTIC/P2P_M1B_GRACE`（`P2P_M1B_GRACE` 与 cfg base grace 同步）。**旧 T02 数据（2026-12-18 04:42–04:57，86 轮）仍为固定 grace 0.8、probe 0.1、message_timeout 8、handoff 15；数据保持不变，新默认仅用于正式扩样。**
- `t02_lan`（base `lan`）：S0 25 + M1a 15 + M1b 25（65 轮，lab MTA，0 真实邮件；`clock_sync=per_round`；stagger 0.8/pace 1.0）。
- `t02_real_lan`（base `real_mail_lan`）：S0 5 + M1b 7（12 轮；真实邮箱；stagger 8/pace 12/watch 15；M1b 命中轮 watcher 只等 5 s）。
- `t02_home`（base `home_to_cloud`）：M1b 5（真实邮箱；stagger 8/pace 12；S0 引用 T01 home 8 轮）。
- `t02_cloud`（base `cloud_to_home`）：M1b 4（可选；stagger 3/pace 12）。
- `t02_local_smoke`：本地 file 通道 M1b 冒烟（不占 VM/真实预算；tag `t02_local_dryrun` 自动进 dryrun 隔离）。
- `M1b_one_delivery` 的 `run_id` 后缀为 `m1b`；`--arms` 默认由拓扑决定；`--rounds-by-arm` 支持不等轮数（T02 默认用 `arm_rounds`）。`--max-emails` 默认=最坏情况（2 封/轮：real_lan 24、home 10、cloud 8），可显式调低作硬保护；LAN MTA 不占真实预算。

### 8.2 命令（正式采集须 lead RUN GO + 先 commit；均 `--allow-real-mail` 真实拓扑硬门禁 + `py_compile`）
```bash
# LAN MTA 65 轮（S0 25 + M1a 15 + M1b 25；lab 邮箱，0 真实预算；默认 per_round 时钟）
$PY experiments/b1/run_campaign.py run --topology t02_lan --tag T02_m1b_lan
# real_mail_lan：S0 5 + M1b 7（真实 17–20 封；建议 --max-emails 20 硬保护）
$PY experiments/b1/run_campaign.py run --topology t02_real_lan --tag T02_m1b_real_lan --allow-real-mail --max-emails 20
# home_to_cloud：M1b 5（真实约 5–10 封；冷 NAT 首轮 fallback=2 封，暖 NAT 轮可能 hit=1 封；建议 --max-emails 10）
$PY experiments/b1/run_campaign.py run --topology t02_home --tag T02_m1b_home --allow-real-mail --max-emails 10
# cloud_to_home 可选 M1b 4（真实约 4–8 封；若 T01+T02 预算允许；建议 --max-emails 8）
$PY experiments/b1/run_campaign.py run --topology t02_cloud --tag T02_m1b_cloud --allow-real-mail --max-emails 8
# 汇总（三文件默认自动读 T02/data/T02_m1b_rounds_*.jsonl；home/cloud S0 自动引用 T01 对应 S0；输出 derived/T02_m1b_summary.{json,md}）
$PY experiments/b1/analyze.py --t02
# 单文件/多文件/冒烟：
$PY experiments/b1/analyze.py --t02 --data <a.jsonl,b.jsonl> --derived-dir <dir> --out-prefix <prefix>
```
- 数据：`T02/data/T02_m1b_rounds_{lan,real_lan,home,cloud}.jsonl`；脱敏 raw：`T02/raw/{lan,real_lan,home,cloud}/`；原始 pcap/日志：`<raw-archive>/T02/T02_m1b_{lan,real_lan,home,cloud}/`；dryrun：`T02/{derived,raw}/dryrun/<tag>`、`<raw-archive>/T02/dryrun/<tag>`。
- `analyze.py --t02` 指标：M1b emails==1 比例（Wilson）、hit/fallback 率与联合分类（`hit_single`/`fallback_two`/`early_but_fallback`/`other`/`failed`）、e2e（含 hit/fallback 子集）、M1b vs S0/M1a bootstrap、P1（hit/fallback 与 pre-probe P1）、逐轮证据、T02 判据（T02/PROTOCOL §7；home 冷/暖 NAT 另列 INFO）、T01+T02 真实邮件记账（T01=121 常数 + T02 实际；软目标 ≤150、硬上限 160）。
- 证据口径：LAN hit→MTA B `saved_at` 缺失 + B `emails_sent_b=0` + pcap P1/echo；fallback→pcap 首 P1 < MTA B `saved_at` + 2 封。real_lan/cloud hit→watcher 未匹配（无 B 邮件）+ B `emails_sent_b=0` + pcap P1+echo+QUIC Initial；fallback→pcap 首 P1 < watcher visible。home fallback→grace≥0.75 s（旧 0.8 / 新 1.5）+ B 候选在 fallback 后发出 + 2 封；home warm hit→B 静默 + pcap P1+echo+QUIC Initial。**阶段 0 新口径**：`hit_via=quic_initial`（B 在 pre-probe/serial punch 先见 A 的 QUIC Initial、未收到 B 侧 P1 echo）的命中轮，证据要求 `emails_b=0`、watcher 未匹配、A 侧 pcap 入站 P1、B 侧 pcap 见 A QUIC Initial（不要求 B echo）；`hit_via=p1_reply` 或旧数据仍要求 P1+echo+QUIC Initial。M1b `P1<20` 判据用于 hit/early 轮；回退轮包含 pre-probe + serial，单独报告。
- **home 冷/暖 NAT 提前说明**：T01 已实测家宽映射在首轮被 A→cloud punch 打开后保持 ≥180 s；故 T02 home M1b 预计 **round 0 冷 NAT 回退（2 封）+ 后续暖 NAT 轮可能 hit（1 封，early）**；`analyze.py` 按 T02 协议如实报“fallback≥90%”判据（可能 FAIL），另列 cold/warm 序列（类比 T01 §11b），不静默改判。cloud 可选臂的 e2e 受慢 hop1 主导，参考 T01 cloud S0 只报告不设硬阈值。
- 本地/VM dry-run（2026-12-18，非正式）：`t02_local_smoke` 2/2 ok，emails=1、m1b_hit、early、P1 wire 2、e2e≈0.045–0.049 s；`T02` LAN MTA 每臂 1 轮（3 轮/5 lab 邮件）全 ok：M1b hit emails=1 e2e 0.2655 s（M1a 0.2339 / S0 0.2740），hit 证据 PASS（MTA B 无邮件、watcher 未匹配、pcap 首 P1 + echo + QUIC Initial），S0/M1a 回归 PASS；dryrun 归档扫描 0 真实邮箱/IP。

### 8.3 阶段 0 慢路径修复与模拟器（2026-12-18 晚；新 commit）

**动机（T02 cloud 可选臂 round1/round3 复盘）**：
- round1/round3 中 B（家宽 163）pre-probe 0.8 s 内未收到 A（云 126）的 P1 回包 → `early_but_fallback`；A 收到 B 的 P1 后立即进入 QUIC client，而 B 回退发候选后还在串行 punch/启动 server；round3 的 A→B pcap 显示 1200 B QUIC Initial/Client Finished 连续丢失约 3.5 s、B 侧 handshake 比 A 侧 `quic_connected` 晚约 7.7 s，A 的 8 s `message_timeout` 在 B 尚未完成 handshake 时耗尽 → `E_MSG_TIMEOUT`。
- 修复前模拟（干净 `c3738a6`，0.8 s grace / 0.1 s probe / 8 s msg / 15 s handoff）在 T02 round3 式大包丢失下复现 `E_MSG_TIMEOUT` 与 `E_QUIC_TIMEOUT`；见 `T02/PROTOCOL.md §11`。

**代码修复（均向后兼容；旧 T02 数据不变）**：
1. **Grace 自适应/提高**：`m1b_grace` 默认 0.8→**1.5 s**，新增 `m1b_grace_max=2.5` 与 `m1b_grace_adaptive`；Session 用 STUN 中位 RTT 计算 `max(base, 2*RTT+0.5)` 并 clamp 到 `max(base, grace_max)`（无 STUN 用 base）；`P2P_M1B_GRACE_MAX/P2P_M1B_GRACE_ADAPTIVE` 可覆盖。A 的 early-listen margin 用 `max(base, max_grace)`（默认 2.5 s）。记录 `grace_effective_s`/`stun_rtt_ms`。
2. **P1 预算**：pre-probe 间隔 0.1→**0.2 s**（`m1b_probe_interval`）；1.5 s grace 约 8 发，维持 hit 轮 P1 wire <20。
3. **`early_but_fallback` 竞态**：`punch(..., detect_quic_initial=True)` 用 `MSG_PEEK` 识别 A 的 1200 B QUIC Initial（不消费，留给 handoff server）；B 的 pre-probe 可在 grace 内据此直接 hit（`hit_via=quic_initial`，仍跳过第二封）；B 的 fallback serial punch 可据此提前结束并启动 server（`fallback_quic_initial`）。QUIC 真认证仍由 PSK 派生身份+SPKI pin 完成。
4. **Handshake/message 时窗与重试**：`handoff_timeout` 新默认 **25 s**（topology 可覆盖；旧数据 15 s）；client `hello-b1` 每 1 s 重试（`message_retry_interval=1.0`）、server 对重复 hello 重发 ack；`message_timeout` 默认 8→**12 s**；记录 `hello_retries`/`ack_retries` 与 `message_stats` 发送计数。
5. **测试**：`tests/test_m1b.py` 新增/更新：adaptive grace 边界、`is_quic_initial`、lost-echo→`hit_via=quic_initial`、lost-echo+延迟 QUIC→fallback 由 QUIC Initial 救回、server→client 小包黑洞下 hello/ack 重试端到端；35 模块/**206 tests** 全过。

**模拟器**：`experiments/b1/m1b_slowpath_sim.py`（localhost、无真实邮箱/STUN/外网；真实 `Session` + 立即启动的真实 QUIC handoff + 两端口用户态 UDP 代理 + 延迟 file 信道；输出 schema 兼容 JSONL/摘要/验收/白名单检查）。常用命令：
```bash
# 修复前基线（干净 c3738a6 副本，旧参数）
$PY experiments/b1/m1b_slowpath_sim.py --rounds 24 --arm both --seed 20261218 \
  --hop1 5.5 --hop2 1.2 --hop-jitter 0.2 --a-poll-block 0.25 \
  --loss-ab 0.25 --loss-ba 0.05 --large-loss-ab 0.65 --large-bytes 500 \
  --m1b-grace 0.8 --m1b-grace-max 0.8 --no-m1b-grace-adaptive --m1b-probe-interval 0.1 \
  --message-timeout 8 --handoff-timeout 15 --out-dir <baseline-dir>
# 修复后（工作树/新 commit；默认新参数）
$PY experiments/b1/m1b_slowpath_sim.py --rounds 24 --arm both --seed 20261218 \
  --hop1 5.5 --hop2 1.2 --hop-jitter 0.2 --a-poll-block 0.25 \
  --loss-ab 0.25 --loss-ba 0.05 --large-loss-ab 0.65 --large-bytes 500 \
  --m1b-grace 1.5 --m1b-grace-max 2.5 --m1b-probe-interval 0.2 --stun-rtt-ms 300 \
  --message-timeout 12 --handoff-timeout 25 --out-dir <fixed-dir>
# 强制回退（验证回退代价）：--force-fallback；标准 0–10% 丢包条件见 T02/PROTOCOL §11
```

**模拟结果摘要（seed=20261218；完整表/逐轮见归档 `T02/.../derived/T02_m1b_stage0_summary.md` 与 `stage0_sim/`）**：
- 标准慢路径（8% 丢包，M1b 20 + S0 20）：M1b **20/20**，0 `E_MSG_TIMEOUT`，e2e P50 6.578 vs S0 8.102 s；hit_via `p1_reply 12 / quic_initial 8`；P1 wire max 5。
- 回声丢失竞态（20+20）：M1b **20/20** 全为 `hit_via=quic_initial`（1 封/轮），0 fallback/失败。
- 冷 NAT 强制回退（20+20）：M1b **20/20** fallback；fallback e2e P50 8.192 vs S0 8.101 s，逐轮最大 +0.683 s ≤ +1.5 s；P1 wire max 15。
- T02 round3 式大包丢失压力（`loss-ab=0.25, loss-ba=0.05, large-loss-ab=0.65`，24+24）：旧 `c3738a6` M1b 16/24（3 `E_MSG_TIMEOUT` + 5 `E_QUIC_TIMEOUT`；2 轮 early_but_fallback 失败）→ 新代码 **21/24**（**0 `E_MSG_TIMEOUT`** + 3 `E_QUIC_TIMEOUT`；24/24 hit；P1 max 7）；S0 新代码同样 21/24（E_QUIC 3），残余为极端大包丢失下的 handshake 边界；handoff 25 对 25 的 10 轮对照：新 10/10 vs 旧 8/10。
- LAN MTA 回归（15 轮，0 真实邮件）：15/15 ok；M1b 7/7 hit、emails=1、证据 7/7、e2e P50 0.170 s（M1a 0.247、S0 0.278）；S0/M1a 无回归。
- 归档：`T02/data/T02_m1b_stage0_sim_*.jsonl`、`data/T02_m1b_stage0_lan_validation.jsonl`、`derived/T02_m1b_stage0_summary.{md,json}`、`derived/stage0_sim/`、`derived/stage0_lan_validation/`；原始日志/代理 trace 在 `<raw-archive>/T02/stage0_sim/` 与 `<raw-archive>/T02/stage0_lan_validation/`。模拟不发送任何真实邮件。
