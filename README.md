# ir-forensic-analysis

> 应急响应取证分析 Skill — 静态取证包深度分析，覆盖 15 大检测维度，支持离线复核、时间线重建、跨主机关联与 AI 网关审计

[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Skill](https://img.shields.io/badge/skill-6.1.1--local-blue)](CHANGELOG.md)
[![Collector](https://img.shields.io/badge/collector-5.4.0.5-green)](CHANGELOG.md)

## 6.1.1 本地测试

[Linux 验证记录](Linux验证记录.md) 包含脱敏回放、现场计时和采集范围说明。

保留原有 15 个检测维度和单机分析入口。新增采集缺口核对、经典 EVT、NTFS 变更、网络快照差异、Linux 耗时分析、macOS 审计、可选 AI 审计和多主机时间线。使用离线分析入口无需连接模型或在线情报平台。

## 采集取证包

| 平台 | 仓库内入口 | 说明 |
|---|---|---|
| Windows | [现代版 EXE](assets/IR_Collect_v5.4_GUI.exe) 或 [采集脚本](assets/IR_Collect_v5.4.ps1) | 5.4.0.5，结果在系统盘 IR 目录。GUI 的 PS1 文件为 EXE 使用的选项窗体，单独运行仅返回选项 |
| 旧版 Windows | [PS2 采集脚本](assets/IR_Collect_PS2.ps1) | 1.1，输出目录与逐文件摘要。使用老系统 EXE 时请从同一构建取得配套的 .exe.config 并同目录放置 |
| Linux | [who.sh](assets/who.sh) | 可将原始包连同采集耗时表交给分析端 |
| macOS | [mac_collect.sh](assets/mac_collect.sh) | 使用原始包或单机目录 |

## 15 大检测维度

进程、持久化、账号、网络、Webshell、内存注入、横向移动、高级对抗、签名与仿冒、打包器、勒索、浏览器、系统痕迹、EVTX、银狐与远控。历史关联及基线差异单列，未采到数据时不能据此排除风险。

## 演示与使用

在仓库根目录运行。合成样本位于 demo。单机演示可双击 **运行演示.cmd**。联合演示执行以下命令后打开 local_reports/demo61/case_report.html。再次运行请更换输出目录。

~~~powershell
python -B scripts/case_review.py demo/case61/LAB-A demo/case61/LAB-B demo/case61/LAB-LINUX demo/case61/LAB-MAC -o local_reports/demo61
~~~

## 本地测试

1. 建议 Python 3.11 以上。可双击 **开始试用.cmd** 选择一个原包或解压目录。首次测试可跳过可信基线。将报告保存在原包以外的受控位置。
2. 多台设备可双击 **多主机联合分析.cmd**。每台设备选一个完整包，至少两台。缺少地址时仍生成联合时间线。请按[使用说明](使用说明.md)用命令行补充已经证实的主机地址。
3. 单机打开 incident_report.html，多机打开 case_report.html。先看来源状态、缺失日志与完整性，再回查带主机名的证据编号。未采到某项时不据此排除入侵。

[分析操作规范](SKILL.md)　[输入约定和命令](使用说明.md)　[本机测试记录](测试记录.md)

本地入口无需联网查询或模型。报告中可能含有案件数据，请按单位规定保存。旧版独立联网工具及历史规程不属于本地分析入口。

[历史版本说明](references/legacy-v5/v5-README.md)仅供对照。

## Contributors

感谢以下贡献者对本项目的贡献：

| 贡献者 | GitHub |
|--------|--------|
| 尼古丁大阳 | [@6dayang](https://github.com/6dayang) |

完整名单见 [CONTRIBUTORS.md](CONTRIBUTORS.md)。

## License

MIT
