# vSphere Inspection

当前版本：**v1.1.0**（2026-12-25），变更历史见 [CHANGELOG.md](CHANGELOG.md)。

基于 PowerShell + VMware PowerCLI 的 **vSphere 6.7 / 7.0 自动化巡检脚本**。连接 vCenter（或独立 ESXi）采集主机、存储、虚拟机、网络、日志、证书与告警信息，生成 SmartKit 风格的巡检报告包（HTML 框架 + 左侧导航树 + 巡检结果矩阵 + 逐设备明细页 + 性能曲线），并按阈值自动标记 `√ / x / ! / −` 状态，附带处理建议。

## 功能覆盖

| 模块 | 主要内容 |
|---|---|
| 巡检概要 | vCenter / ESXi 版本、主机数量、虚拟机数量、巡检时间 |
| ESXi 主机 | 运行与连接状态、CPU / 内存 / 网络使用率、管理代理服务、NTP、硬件传感器告警、日志目录（Scratch）、Shell 超时、锁屏模式 |
| 数据存储 | 容量使用率（默认 >80% 告警、>90% 严重）、本机数据存储水位 |
| 虚拟机 | 电源状态、配置、客户机磁盘占用、VMware Tools、快照、逐台性能分析（CPU 就绪、气球内存、磁盘延迟） |
| 网络 | 虚拟交换机、物理网卡链路状态、VMkernel 端口 |
| 日志分析 | vmkernel / hostd / vpxa / syslog 关键错误模式统计、样本与处理建议 |
| vCenter 性能 | CPU / 内存使用率、磁盘延迟、虚拟磁盘与挂载点对应表 |
| 证书 | vCenter 入口证书与各 ESXi 主机证书到期时间（默认剩余 30 天告警） |
| 事件与告警 | 近期红色 / 黄色告警、错误事件；告警转发动作配置（邮件 / SNMP / 脚本），活动告警未配置转发时提示 |
| 集群巡检 | 集群内主机资源状态（CPU / 内存 / vCPU 超分比）、主机时间配置（NTP 一致性）、集群 HA / DRS、集群网络端口组（覆盖与 VLAN 一致性）、集群共享存储 LUN、集群存储适配器、集群内虚拟机状态 |
| 存储设备 | 每台主机的 SCSI LUN 运行状态（OperationalState）、多路径策略、本地/共享属性 |
| 问题汇总 | 全部异常项分级汇总、处理建议与巡检结论 |

报告样式主题已以 Base64 Zip 内嵌在脚本中：优先使用脚本同目录的 `report-theme` 目录，不存在时自动解包内嵌资源。**仅复制 `vsphere-inspection.ps1` 单个文件即可生成带完整样式的报告。**

## 环境要求

- Windows PowerShell 5.1 或 PowerShell 7+
- VMware PowerCLI 12.x+（脚本检测到缺失时会尝试自动安装）
- 具备 vCenter / ESXi 只读或审计权限的账号（推荐 `audit@vsphere.local`）
- 能访问 vCenter 的 443 端口

首次使用建议先执行：

```powershell
Install-Module VMware.PowerCLI -Scope CurrentUser
Set-PowerCLIConfiguration -InvalidCertificateAction Ignore -Confirm:$false
```

## 快速开始

```powershell
# 1. 交互输入凭据，巡检 vCenter
.\vsphere-inspection.ps1 -vCenter "vcenter.example.com"

# 2. 使用配置文件（默认读取脚本同目录 vsphere-config.json）
.\vsphere-inspection.ps1
.\vsphere-inspection.ps1 -ConfigFile "D:\configs\prod-vc.json"

# 3. 巡检单台 ESXi 并自定义阈值
.\vsphere-inspection.ps1 -vCenter "192.168.1.10" -CpuWarn 80 -DsWarn 75

# 4. 指定归档目录与客户名称（按 yyyy-MM 分目录归档）
.\vsphere-inspection.ps1 -vCenter "vc.example.com" -OutputRoot "D:\Reports" -Customer "ACME"
```

## 参数说明

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-vCenter` | — | vCenter / 独立 ESXi 地址（FQDN 或 IP） |
| `-User` | — | 登录用户名 |
| `-Password` | 运行时输入 | 登录密码，建议不传并由运行时交互输入 |
| `-ConfigFile` | `.\vsphere-config.json` | JSON 配置文件路径；命令行参数优先于配置文件 |
| `-ReportPath` | 当前目录带时间戳 | 报告输出路径（文件夹；以 `.html` 结尾会自动改为文件夹名） |
| `-OutputRoot` | — | 报告归档根目录，其下按 `yyyy-MM` 分目录 |
| `-Customer` | — | 客户名称，配合 `-OutputRoot` 追加一层目录 |
| `-Days` | 7 | 事件 / 告警收集天数 |
| `-PerfDays` | 7 | 性能统计窗口天数（超过 7 天可能无历史数据） |
| `-CpuWarn` | 85 | CPU 使用率告警阈值（%） |
| `-MemWarn` | 90 | 内存使用率告警阈值（%） |
| `-DsWarn` / `-DsCrit` | 80 / 90 | 数据存储告警 / 严重阈值（%） |
| `-SnapWarn` | 2 | 虚拟机快照数量告警阈值 |
| `-ReadyWarnMs` | 1000 | CPU 就绪时间告警阈值（ms） |
| `-BalloonWarnKB` | 1024 | 气球内存告警阈值（KB） |
| `-LatencyWarnMs` | 20 | 磁盘最大延迟告警阈值（ms） |
| `-CertWarnDays` | 30 | 证书剩余有效期告警天数 |
| `-LogMaxLines` | 2000 | 每类日志只分析尾部行数 |
| `-LogPatternMin` | 3 | 日志模式命中数低于该值不记问题 |
| `-EventMax` | 100 | 事件最多采集条数 |
| `-ChartMaxPoints` | 200 | 性能曲线最多采样点数 |
| `-DiskMatchToleranceGB` | 1 | VCSA 磁盘与客户机分区容量匹配容差（GB） |

完整帮助：

```powershell
Get-Help .\vsphere-inspection.ps1 -Full
```

## 配置文件

默认读取脚本同目录的 `vsphere-config.json`（UTF-8），示例：

```json
{
  "vCenter": "192.168.50.100",
  "User": "audit@vsphere.local",
  "PasswordFile": "vsphere-cred.clixml",
  "PerfDays": 7,
  "OutputRoot": "D:\\Reports",
  "Customer": "ACME"
}
```

密码支持两种方式：

- `"Password": "明文密码"` —— 简单但会在控制台提示安全警告
- `"PasswordFile": "vsphere-cred.clixml"` —— 推荐，加密凭据文件仅同一 Windows 用户 / 机器可解密

生成加密凭据文件（仅需一次）：

```powershell
Get-Credential | Export-Clixml D:\vsphere-cred.clixml
```

> 请勿将包含明文密码或凭据文件的配置提交到版本库。

## 输出结构

```text
vSphere巡检报告_yyyyMMdd_HHmmss/
├── index.html          # 左右框架入口（导航树 + 内容区）
├── data/
│   ├── leftTree.html   # 左侧导航树
│   ├── cluster/        # 集群巡检（集群概览 / HA / 端口组 / LUN / 适配器 / 虚拟机 / 存储设备）
│   ├── perf/           # 性能曲线页（vCenter / 宿主机 / 虚拟机）
│   └── ...             # 封面、统计、巡检矩阵、样式资源
└── devs/
    └── <设备>/index.html  # 逐设备明细页
```

运行结束后同时在报告目录旁生成同名 `.zip` 压缩包，解压后双击 `index.html` 即可查看。

## 安全与健壮性

- 报告先生成到 `<目标目录>.building_<PID>`，全部成功后才替换正式目录；目标目录已存在且不像本脚本生成的报告时直接终止，不会递归删除用户目录。
- 报告内所有来自 vCenter / 主机 / 日志的文本均做 HTML 转义，防止内容破坏页面结构。
- 同一对象上的同一问题只登记一次，封面 / 矩阵的“严重项 / 告警项”计数不会重复。
- 巡检矩阵按稳定的巡检项标识判定，不依赖提示文案关键字。

## 版本管理与发布

版本号采用语义化版本，定义在脚本 param 块之后的 `$ScriptVersion`，并同步体现在报告封面/附录。

发布步骤：

```bash
# 1. 修改脚本内 $ScriptVersion 与 CHANGELOG.md
git add -A
git commit -m "release: v1.1.0"
git tag -a v1.1.0 -m "v1.1.0 集群巡检 / 报警转发 / 存储设备状态"
git push origin main --tags
```

查看历史：`git tag -l`、`git log --oneline`。

## 许可证

未明确声明，使用前请与作者确认。
