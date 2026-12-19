# T00/T05 本地延迟通道实验台（`experiments/t00_t05/`）

本目录实现 T00（P1 回显风暴 / handoff 重测）与 T05（lazy 租约悬崖 / 窗口对齐 / M2-lite Δ 扫描 / hop1 延迟注入）的**本地、无真实邮箱、可复现**实验台。数据按 `schemas/new_round_record.schema.json` 落到 `10_强创新论文_数据归档_2026-12-18/03_新实验数据_待采集/T00_*`、`T05_*`。

> 写作用域：仅 `experiments/t00_t05/` 与归档 `T00_*`、`T05_*` 的 `data/raw/derived/PROTOCOL.md/README.md`；不改 `p2p/`、不改其他测试；不 `git commit/checkout/reset/stash`；不复制敏感原件。

## 1. 设计要点

- **延迟文件通道**（`channel.py`）：与 `p2p.signal.file.FileChannel` 同接口（`send/recv/close`），`Session` 子类覆写 `_channel()` 注入；A→B 可见延迟 = `hop1`，B→A = `hop2`，可注入 0/10/30/60/120 s 及小数边界（`hop2=W±ε`）。只改信令可见时刻，不改 UDP 数据面：B 在写入候选后立即进入 `punch`（等价 SMTP 提交非阻塞），A 在 `hop1+hop2` 后才收到 B 候选。
- **P1 计量**（`runtime.P1Meter`）：在加载的 `p2p` 运行时上 patch
  - `_PunchBase._handle_punch`：统计 **handoff 阶段**到达的 P1 数据报（`data[:4] ∈ {P2P1,P2P2}`，含 client/server、字节数）→ `derived.p1_handled_handoff`（T00 风暴验收口径，与原型 `p1_handled` 一致）；
  - `punch` 模块的 `parse_probe` / `parse_probe_packet`（带 handoff 相位与重入保护）：统计 session punch/早探测阶段的 P1 → `derived.p1_session_rx`；
  - 修后若 guard 暴露 `stats`/`session.p1_stats`，额外记录 sent/received/accepted/echoed/rejected/duplicates；修前 `p1_echoed` 用“观察到即回显”的代理并在 `derived.counter_method` 注明。
  - **计数是保守的**：包含被拒/重复/限速前的数据报；若保守计数 <20，则“有效 P1”更低。
  - **修后 drain 口径**：修后 `punch()` 收到首个合法 P1 后会把 socket 已排队 P1 在 session 阶段排空，`p1_handled_handoff` 会降到 0，但 `p1_session_rx` 保留原队列量；storm 验收要求 `p1_handled_handoff < 20` **且** `p1_total_observed = handoff + session < 20`（修后预期 S0 total≈19、M1a≈2），两列均在 summary 表中报告。
- **handoff 驱动**（`runtime.run_handoff_full`）：A=initiator/alice，B=responder/bob；Session 返回后若双方 `handoff=True`，在交出的同一 UDP socket 上跑真实 `PunchQuicClient/PunchQuicServer`：建 QUIC（自签证书；本地数据面测试不启用 SPKI pin，pin/身份由 T07 负责）→ 客户端 TLS 握手完成 → **双向**各一条消息（`hello-t00t05` / `ack-t00t05`）。非 `direct` 子臂：
  - `repunch`：双方 `skip_punch=False` / `peer_addr=None`，在交出的 socket 上重新打洞再握手；
  - `newsocket`：客户端另开新 UDP socket 直连，交出的 A socket 不使用（无 NAT loopback 对照；E3 的 NAT 过滤效应不在本机复现）。
- **假 connected 判定**：A 报 `quic_ready` 但（B 未 `quic_ready` 或 handoff 失败）→ `derived.fake_connected=true`；若只有 A handoff，驱动会在 A 的 socket 上做 2 s 客户端单独握手探测（预期超时），以证明 `quic_ready` 不是 QUIC 完成。`derived.stale_p1_lower_bound_s` = A 开始 punch − B 已停止（B 错误/就绪时刻），是 A 读到的旧 P1 年龄下界。
- **修后兼容**：`Config` 的实验开关通过 env（`P2P_LEASE_TTL`、`P2P_LAZY_REFRESH`、`P2P_EARLY_PROBE`、`P2P_P1_FRESHNESS`、`P2P_P1_RATE_LIMIT`、`P2P_RESPONDER_LISTEN`、`P2P_QUIC_IDENTITY`）传入，并在 `Config` 暴露同名字段时显式传参；handoff 的 `PunchQuicClient/Server` 按构造签名自动传 `my_nonce/peer_nonce/freshness/rate_limit`（来自 Session）。修前代码忽略未知 env、无 `my_nonce` 字段，自动走 legacy v1。
- **不测/不伪造**：X1b（真实 email/HTTP+handoff）需要真实账号/HTTP rendezvous 与 VM/云，属 lead/harness 采集；`P_parallel` 臂（T05 CSV 列出）未在本轮本地矩阵实现；真实 45 s 租约/PAV 真值由 T01/T06 负责。本实验台的 `TTL=3 s` 是压缩模拟，只验证机制/顺序，不外推“45 s 保证”。

## 2. 文件

| 文件 | 作用 |
|---|---|
| `channel.py` | `DelayedChannel`（hop1/hop2 可见延迟 + 元数据 transcript，无 blob） |
| `runtime.py` | 代码根加载、P1Meter、A/B Session 驱动、QUIC handoff/单侧探测、时间线提取 |
| `records.py` | 脱敏、`Archive`（append-only stage 数据/raw）、schema 行构造 |
| `matrix.py` | 实验矩阵定义（storm/handoff/window/lazy/delta/inject）、`run_job`、并行执行 |
| `run_matrix.py` | CLI：`--stage A|B` 跑矩阵 |
| `analyze.py` | 读 JSONL → `derived/summary.json`+`summary.md`（Wilson CI、bootstrap 中位数 CI、A/B 对照） |
| `verify_schema.py` | schema 校验 + raw 文件存在性 + 敏感信息扫描 → `derived/schema_validation.json` |
| `archive_tools.py` | 归档维护：`drop-superseded-inject`（按文档移除废弃变体行/raw）、`migrate-expected`（重算 `expected_outcome`/`expected_met`） |

## 3. 复现步骤

环境：仓库 venv（`.venv/bin/python`，Python 3.14.10 / aioquic 1.7.0 / cryptography 51.0.1）。

```bash
# 0) 阶段 A 依赖：基线副本 + lazy/TTL 参数化副本（/tmp，重启后重建）
rm -rf /tmp/sp_b1_base && mkdir -p /tmp/sp_b1_base
git -C ~/githubs/StrayPigeon archive 0222b5c | tar -x -C /tmp/sp_b1_base
rm -rf /tmp/sp_b1_base_lazy && cp -a /tmp/sp_b1_base /tmp/sp_b1_base_lazy
(cd /tmp/sp_b1_base_lazy && patch -p3 \
  < 10_强创新论文_数据归档_2026-12-18/04_脚本与原型/prototypes/sp_lazy_p2p.diff)

# 1) 阶段 A（修前基线；默认跑全部 6 组）
.venv/bin/python experiments/t00_t05/run_matrix.py --stage A
.venv/bin/python experiments/t00_t05/analyze.py
.venv/bin/python experiments/t00_t05/verify_schema.py

# 2) 阶段 B（b1 工作树合入 P0/M1a 并冻结后；追加到同 data 文件）
.venv/bin/python experiments/t00_t05/run_matrix.py --stage B --workers 10
.venv/bin/python experiments/t00_t05/analyze.py
.venv/bin/python experiments/t00_t05/verify_schema.py

# 分组/调试
.venv/bin/python experiments/t00_t05/run_matrix.py --stage A --only storm,handoff --serial-all
.venv/bin/python experiments/t00_t05/run_matrix.py --stage A --list-jobs
.venv/bin/python experiments/t00_t05/run_matrix.py --stage B --no-m1a   # 若 M1a 未就绪
```

- `--archive-root` 可指向临时目录做 smoke（如 `/tmp/sp_t00t05_smoke`）；`--replace-stage` 仅替换当前 stage 行（默认保留其他 stage 行、同 `run_tag` 幂等替换）；`--run-tag` 自定义批次标签。
- 每个 stage 的 raw 路径含 `raw/<stage>/<run_tag>/...`，data 行 `derived.run_tag` 与之对应；不同 stage 追加不覆盖。
- 默认样本（lead 2026-12-18 冻结 + inject 边界格更正）：阶段 A storm 5、handoff 3/臂（共 9）、window 3/格（30）、lazy 5/臂（10）、delta 3/格（48）、inject 18（0/10/30/60/120×1 + 2/4×2，每臂）；阶段 B storm 5/臂（S0+M1a，共 10）、handoff 10/臂（30）、window 3/格（30）、lazy 5/臂（10）、delta 3 臂×5 轮/格（120）、inject 26（0/10/30/60×2 + 120×1 + 2/4×2，每臂）。`lazy`/`delta`/`inject` 均用 TTL=3 压缩模拟（inject 用 hop1=0/2/4/10/30/60/120、hop2=2、W=10 定位 cliff；eager 需 hop1+hop2<TTL，lazy 需 hop1<TTL 且 hop2<TTL）；真实 45 s/PAV 归 T01/T06。

## 4. 输出映射

- `T00_*/data/p1_storm.jsonl` ← `T00_P1_storm`（storm）
- `T00_*/data/handoff_rerun.jsonl` ← `T00_handoff`（direct/repunch/newsocket，随机交错）
- `T05_*/data/lease_window_rounds.jsonl` ← `T05_window`、`T05_lazy`、`T05_inject`
- `T05_*/data/delta_scan.jsonl` ← `T05_delta`（S0/S1，阶段 B 另加 M1a_early）
- `T00_*/raw/`、`T05_*/raw/`：脱敏事件/会话日志/通道元数据/meta/driver.log
- `T00_*/derived/`、`T05_*/derived/`：`summary.json`、`summary.md`、`schema_validation.json`、`combined_T00_T05_summary.json`

## 5. 已知限制（写进 PROTOCOL）

- 本地 loopback：无 NAT/过滤/真实 PAV；`newsocket` 在本机可成功（E3 的 NAT 过滤失败需 VM netns，属 T03/E3 环境）。
- `TTL=3 s` 压缩模拟：只验证 eager→lazy 的机制与顺序，不做真实 45 s 保证；Δ*/hop1* 是缩放后的 cliff 位置。
- 窗口仅测到 `hop2=12 s`（`signal_timeout=15 s`）；`hop2>signal_timeout` 的新边界未预注册。
- 修前代码没有 `first_p1` 事件（`timestamps.a_first_p1/b_first_p1=null`，schema 允许“无法观测填 null”）；修后从 `event` 事件读取。
- 阶段 A 无 M1a 臂；`P_parallel` 未实现；X1b 不在本台伪造。
- T05 细胞未做跨臂随机交错（固定顺序 + 并行 worker）；handoff 子臂随机化（seed 20261218）。
- handoff 本地自签证书不启用 SPKI pin（安全/攻击矩阵归 T07）。
- **预注册预测命中**：每行 `derived.expected_outcome`（`handoff_success`/`lease_failure_expected`/`no_fake_connected`/`storm_under_20`）与 `derived.expected_met` 按单元格预注册方向判定（如 inject hop1≥4 预期 B 先 `E_NO_CANDIDATE`、两臂失败；eager 在 cliff 后预期租约失败）；它是“预测是否命中”的辅助字段，**不是成功判据**（`ok` 仍为功能 handoff 成功；storm 还要求 P1 双<20）。`expected_met` 在 `analyze.py` 的 T05 表与对照表中单列。
- 废弃数据：T05 inject 曾短暂试过 TTL=45/hop2=20/W=30 的临时变体（10 行）；按 lead 更正后废弃、不计分母；说明与逐 job 摘要见 `T05_*/derived/abandoned_ttl45_inject_summary.md`（原始 10 行/raw 已在清理中移除，未保留）。

## 6. 已采集结果（2026-12-18，stage A + B；详见 T00/T05 `derived/summary.md`）

- 归档：`T00_*` 54 行 + `T05_*` 292 行 = **346 行**（A 120 + B 226）；raw 346 轮全脱敏；`verify_schema.py` **0 错误**（schema/raw 存在性/敏感扫描）。
- 运行批次：stage A `run_tag=stageA_20261217T194903Z`（window/lazy/Δ/storm/handoff）+ `stageA_20261217T195732Z`（更正后 inject）；stage B `run_tag=stageB_20261217T200144Z`。stage A 用 `0222b5c` 基线副本（lazy/delta/inject 用 +`sp_lazy_p2p.diff` 的 `/tmp/sp_b1_base_lazy`）；stage B 用 b1 `7a07064`（p2p 同 `adfc851`；`code_dirty=false`、`harness_dirty=true`）。
- 关键结果：
  - T00 storm（hop1=0.2/hop2=3.0/W=10）：修前 S0 `p1_handoff` 中位 23742（22104–24350）/`p1_total` 23744；修后 S0 `p1_handoff`=0（0/5）、`p1_total`=19（5/5 全部 19）、M1a `p1_handoff`=0、`p1_total`=2，均 <20；S0 5/5、M1a 5/5 功能成功（S0 a_ready 3.217 s / QUIC e2e 3.276 s；M1a 0.202 s / 0.253 s）。
  - T00 handoff（30 轮修后 + 9 轮修前）：修前 direct/repunch 约 2.3 万 P1、newsocket=1；修后 30/30 功能成功、direct/newsocket `p1_handoff`=0（total 19）、repunch `p1_handoff`=4（total 23）；handshake≈0.003 s。
  - T05 window：修前 hop2=10.0/10.5/12.0/listen5 × S0/S1 全部失败且假 connected 18/18；修后 hop2=9.5/10/10.5/12 × S0/S1 24/24 成功、fake=0；listen5 对照 0/6 成功、fake=0、`stale_lb` 7.00 s（>5 s freshness 拒绝旧 P1），`expected_met` 6/6。
  - T05 lazy：eager 0/5、lazy 5/5（A 侧 QUIC e2e 4.06 s；修后 eager 因 B 长听 wall 20.0 s）。
  - T05 Δ：修前/修后 eager Δ=0 成功、Δ≥5 全 `E_NO_CANDIDATE`/`lease`；修后 S1 Δ=0..60 全 5/5（e2e≈2.1 s）、M1a Δ=0..60 全 5/5（e2e≈0.56 s）。
  - T05 inject（TTL=3、hop2=2、W=10、hop1=0/2/4/10/30/60/120）：hop1=0 两臂成功；hop1=2 eager 失败/lazy 成功（判别格）；hop1=4+ 两臂失败，B 先 `E_NO_CANDIDATE`（`failure_stage=lease`）、A `E_NO_PATH` 下游；`expected_met` 全格命中。
- 待 lead 完成：`experiments/t00_t05/` 在 `55e98f6` 之后有增量（inject 更正、双 P1 口径、earliest-error、期望命中、p2p-scoped dirty、脱敏、`archive_tools.py`、README/PROTOCOL 文本）；**未改 p2p**。归档 `00_新实验清单与优先级.csv` / `01_数据总清单.md` / `MANIFEST.sha256` 未由 t00t05 修改（按写作用域留给 lead/归档步骤）。
- 仍未采集：X1b（真实 email/HTTP，lead/harness）；`P_parallel` 臂；hop2>15 s 的窗口新边界；真实 45 s/PAV（T01/T06）。
