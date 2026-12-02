# 数据来源与脱敏说明

本目录下的数据由三处合并而来，合并日期 2026-12-02。所有数值字段保持原始值，仅邮箱地址做了替换。

## 目录

| 目录 | 内容 | 来源 |
|---|---|---|
| `data/` | 各批次实验汇总（e1–e9、x1 通道对照、x2 重新协商、Received 探针、会话相态） | 仓库已有 |
| `matrix/` | 30 向 pair 矩阵、paced 对照、全栈端到端、失败记录 | 仓库已有 |
| `scripts/` | 矩阵与端到端实验的驱动脚本 | 仓库已有 |
| `raw/` | 原始运行记录：netns 各轮探测、pilot 批次、整机吞吐、完整运行日志 | `~/stray-experiments`（243 个文件） |
| `derived/` | 分析产物：`results.json`（论文全部数字的来源）、7 张图、复算输出 | 复现包 `derived/` |
| `baseline/` | 租约 baseline 原始对记录 | 复现包 `baseline/` |
| `DATA_DICTIONARY.md` | 字段字典（按复现包原有目录编排书写） | 复现包根目录 |

## 脱敏规则

作者本人的 163 / 126 主账号及其 3 个变体，共 5 个真实地址，被替换为下列占位符，其余字节不变：

`<mailbox-163-a>`、`<mailbox-126-a>`、`<mailbox-163>`、`<mailbox-163-b>`、`<mailbox-163-c>`

共 7 个文件被改写：`raw/` 下 6 个（`e1_mail_file*.json`、`e1b_lan_*.json`、`e6b_cloud*.json`），以及 `baseline/pairs_raw.json`。
`alice@`、`bob@`、`a@` 等 example.com 与测试用地址未做处理。

## 未纳入的内容

| 内容 | 原因 |
|---|---|
| 复现包 `99_敏感_勿外发/`（账号、应用专用密码、含真实地址的矩阵原始记录、实验主机登录凭据） | 敏感，不应入库 |
| `~/stray-experiments/tests/`、`__pycache__/`、`*.pyc`、`*.py`、`*.sh` | 代码与测试，不属于实验数据 |
| `~/stray-experiments/repro-package/` | 与本仓库 `repro/` 重复 |
| `*.exit`（196 个 2–4 字节的退出码标记） | 与同目录 `.log` 重复 |

## 已知问题：同名文件两个版本

`raw/e1_session_80.json`（135032 B）与 `data/e1_session_80.json`（133032 B）内容不同，是两次采集或一次清洗前后的产物。两版都保留，未做取舍；引用论文数字时以 `derived/results.json` 为准。

同理，`raw/summary.json` 也与 `data/summary.json` 不同（前者 1142 B，为早期汇总）。
