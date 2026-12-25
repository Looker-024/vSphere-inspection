<#
.SYNOPSIS
    VMware vSphere 6.7 / 7.0 系统巡检脚本
.DESCRIPTION
    通过 PowerCLI 连接 vCenter（或独立 ESXi），收集以下信息并生成 SmartKit 风格
    的巡检报告包（index.html 框架 + 左侧导航树 + 巡检结果矩阵 + 逐设备明细页，
    含 √/x/!/− 状态标记与处理建议）：
      1. 巡检概要（vCenter/ESXi 版本、主机数量、虚拟机数量、时间）
      2. ESXi 主机巡检：运行状态、CPU/内存/网络使用率、管理代理服务、NTP、
         硬件传感器告警、系统日志存储、锁屏模式、Shell 超时等
      3. 数据存储巡检：容量使用率（>80% 告警、>90% 严重）
      4. 虚拟机巡检：基本信息（电源状态、配置、客户机磁盘占用、Tools、快照）+
         逐台性能分析 + 单机明细
      5. 网络巡检：虚拟交换机、物理网卡链路状态、VMkernel 端口
      6. ESXi 日志分析：vmkernel/hostd/vpxa/syslog 关键错误模式统计、样本与处理建议
      7. vCenter 性能：CPU/内存使用率、磁盘延迟、虚拟磁盘与挂载点一一对应表
      8. 证书有效期：vCenter 入口证书与各 ESXi 主机证书到期时间
      9. 事件与告警：近期红色/黄色告警、错误事件
     10. 集群巡检：集群内主机资源状态、主机时间配置（NTP 一致性）、集群 HA、
         集群网络端口组、集群共享存储 LUN、集群存储适配器、集群内虚拟机状态
     11. 报警转发：告警定义的动作配置（邮件/SNMP/脚本），活动告警未配置转发时告警
     12. 存储设备：每台主机的 SCSI LUN 运行状态（对应"存储设备状态"巡检项）
     13. 问题汇总：全部异常项分级汇总、处理建议与巡检结论
    报告样式主题已内嵌在脚本中（Base64 Zip）：优先使用与脚本同目录的 report-theme 目录，
    不存在时自动解包内嵌资源，因此只需复制本脚本单个文件即可生成带完整样式与脚本的报告。
.PARAMETER vCenter
    vCenter 或独立 ESXi 的地址（FQDN 或 IP）。也可用配置文件提供（见 -ConfigFile）。
.PARAMETER User
    登录用户名（如 administrator@vsphere.local 或 audit@vsphere.local）。
.PARAMETER Password
    登录密码（不传则运行时交互输入，建议不传并配合 Credential 使用；
    也可用配置文件或加密凭据文件提供，见 -ConfigFile）。
.PARAMETER ConfigFile
    JSON 配置文件路径，包含 vCenter/User/Password（或 PasswordFile 加密凭据）。
    不指定时自动读取脚本同目录的 vsphere-config.json。命令行参数优先于配置文件。
.PARAMETER ReportPath
    报告输出路径（文件夹；若以 .html 结尾会自动改为文件夹名）。
    默认当前目录 vSphere巡检报告_yyyyMMdd_HHmmss，并同步生成同名 .zip 压缩包。
.PARAMETER Days
    事件/告警收集天数，默认 7 天
.PARAMETER CpuWarn / MemWarn / DsWarn / DsCrit
    各项告警阈值百分比，默认 CPU 85 / 内存 90 / 数据存储 80(告警) 90(严重)
.PARAMETER SnapWarn / ReadyWarnMs / BalloonWarnKB / LatencyWarnMs
    虚拟机阈值：快照数 2、CPU 就绪 1000ms、气球内存 1024KB、磁盘最大延迟 20ms
.PARAMETER CertWarnDays / LogMaxLines / LogPatternMin / EventMax / ChartMaxPoints / DiskMatchToleranceGB
    证书剩余告警天数 30；日志只分析尾部 2000 行；日志模式命中数低于 3 不记问题；
    事件最多 100 条；曲线最多 200 点；VCSA 磁盘与客户机分区容量匹配容差 1GB
.EXAMPLE
    # 巡检 vCenter（凭据交互输入）
    .\vsphere-inspection.ps1 -vCenter "vcenter.example.com"

.EXAMPLE
    # 通过配置文件读取连接信息（自动加载脚本同目录的 vsphere-config.json，
    # 或用 -ConfigFile 指定路径）
    .\vsphere-inspection.ps1
    .\vsphere-inspection.ps1 -ConfigFile "D:\configs\prod-vc.json"

.EXAMPLE
    # 巡检单台 ESXi 并自定义阈值
    .\vsphere-inspection.ps1 -vCenter "192.168.1.10" -CpuWarn 80 -DsWarn 75

.NOTES
    版本: 1.1.0（2026-12-25），变更记录见同目录 CHANGELOG.md；版本号定义在脚本 param 块后的 $ScriptVersion。

    需要 PowerCLI 12.x+（兼容 vSphere 6.7/7.0）。首次使用请先执行：
    Install-Module VMware.PowerCLI -Scope CurrentUser
    Set-PowerCLIConfiguration -InvalidCertificateAction Ignore -Confirm:$false

    安全与健壮性约定：
      - 报告先生成到 <目标目录>.building_<PID>，全部成功后替换目标目录；目标目录已存在且
        不像本脚本生成的报告时直接终止，不会递归删除用户目录。
      - 报告内所有来自 vCenter/主机/日志的文本都会做 HTML 转义。
      - 同一对象上的同一问题只登记一次，封面/矩阵的“严重项/告警项”计数不会重复。
      - 巡检矩阵按稳定的巡检项标识判定，不依赖提示文案关键字。
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$vCenter,

    [Parameter(Mandatory = $false)]
    [string]$User,

    [Parameter(Mandatory = $false)]
    [string]$Password,

    [Parameter(Mandatory = $false)]
    [string]$ConfigFile,

    [Parameter(Mandatory = $false)]
    [string]$ReportPath,

    [Parameter(Mandatory = $false)]
    [string]$OutputRoot,

    [Parameter(Mandatory = $false)]
    [string]$Customer,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 365)]
    [int]$Days = 7,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 365)]
    [int]$PerfDays = 7,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 100)]
    [int]$CpuWarn = 85,
    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 100)]
    [int]$MemWarn = 90,
    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 100)]
    [int]$DsWarn = 80,
    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 100)]
    [int]$DsCrit = 90,

    # 虚拟机告警阈值
    [Parameter(Mandatory = $false)]
    [ValidateRange(0, 100)]
    [int]$SnapWarn = 2,
    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 100000)]
    [int]$ReadyWarnMs = 1000,
    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 1048576)]
    [int]$BalloonWarnKB = 1024,
    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 10000)]
    [int]$LatencyWarnMs = 20,

    # 其他阈值/容量控制
    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 3650)]
    [int]$CertWarnDays = 30,
    [Parameter(Mandatory = $false)]
    [ValidateRange(100, 200000)]
    [int]$LogMaxLines = 2000,
    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 1000)]
    [int]$LogPatternMin = 3,
    [Parameter(Mandatory = $false)]
    [ValidateRange(10, 10000)]
    [int]$EventMax = 100,
    [Parameter(Mandatory = $false)]
    [ValidateRange(20, 5000)]
    [int]$ChartMaxPoints = 200,
    [Parameter(Mandatory = $false)]
    [ValidateRange(0.01, 100)]
    [double]$DiskMatchToleranceGB = 1
)

# ==================== 版本信息 ====================
# 语义化版本（主版本.次版本.修订号）：发布时同步更新本处、CHANGELOG.md 与 git tag（如 v1.1.0）。
# 报表封面/附录中的工具版本取自这里，避免文档与代码版本脱节。
$ScriptVersion = '1.1.0'
$ScriptReleaseDate = '2026-12-25'

# 脚本所在目录：ISE/粘贴执行时 $PSScriptRoot 为空，回退到当前目录
$scriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).ProviderPath }

# ==================== 读取配置文件（可选） ====================
# 配置文件为 JSON 文本（UTF-8），默认查找脚本同目录的 vsphere-config.json，
# 也可用 -ConfigFile 指定其他路径。支持字段：
#   {
#     "vCenter": "192.168.50.100",      # vCenter 地址（IP 或域名）
#     "User": "audit@vsphere.local",    # 用户名
#     "Password": "明文密码",            # 方式一：直接写密码
#     "PasswordFile": "凭据.clixml"      # 方式二：加密凭据文件（见下方说明）
#   }
# 加密凭据文件生成方法（仅需生成一次，且仅同一 Windows 用户/机器可解密）：
#   Get-Credential | Export-Clixml D:\vsphere-cred.clixml
# 注意：命令行参数（-vCenter/-User/-Password）优先于配置文件。
if (-not $ConfigFile) {
    $defaultCfg = Join-Path $scriptRoot 'vsphere-config.json'
    if (Test-Path $defaultCfg) { $ConfigFile = $defaultCfg }
}
if ($ConfigFile -and (Test-Path $ConfigFile)) {
    try {
        $cfg = Get-Content $ConfigFile -Raw -Encoding UTF8 | ConvertFrom-Json
        if (-not $vCenter -and $cfg.vCenter) { $vCenter = [string]$cfg.vCenter }
        if (-not $User -and $cfg.User)       { $User = [string]$cfg.User }
        if ($cfg.PerfDays -and -not $PSBoundParameters.ContainsKey('PerfDays')) { $PerfDays = [int]$cfg.PerfDays }
        if (-not $OutputRoot -and $cfg.OutputRoot) { $OutputRoot = [string]$cfg.OutputRoot }
        if (-not $Customer -and $cfg.Customer)     { $Customer = [string]$cfg.Customer }
        if (-not $Password) {
            if ($cfg.Password) {
                Write-Host "警告：配置文件中的 Password 为明文，建议改用 PasswordFile（Export-Clixml 生成的加密凭据）。" -ForegroundColor Yellow
                $Password = [string]$cfg.Password
            } elseif ($cfg.PasswordFile) {
                $pwdFile = $cfg.PasswordFile
                if (-not [IO.Path]::IsPathRooted($pwdFile)) { $pwdFile = Join-Path (Split-Path $ConfigFile) $pwdFile }
                if (Test-Path $pwdFile) {
                    $Password = (Import-Clixml $pwdFile).GetNetworkCredential().Password
                } else {
                    Write-Host "配置文件中指定的 PasswordFile 不存在：$pwdFile" -ForegroundColor Red
                    exit 1
                }
            }
        }
        Write-Host "已从配置文件读取连接信息：$ConfigFile" -ForegroundColor Cyan
    } catch {
        Write-Host "配置文件读取失败（请检查 JSON 格式）：$($_.Exception.Message)" -ForegroundColor Red
        exit 1
    }
}
if (-not $vCenter) {
    Write-Host "未指定巡检目标：请使用 -vCenter 参数，或创建配置文件 vsphere-config.json（参考 vsphere-config.example.json）。" -ForegroundColor Red
    exit 1
}

# ==================== 初始化 ====================
# 检查并加载 PowerCLI 模块（缺失时自动安装）
if (-not (Get-Module -ListAvailable -Name VMware.PowerCLI)) {
    Write-Host "未检测到 VMware.PowerCLI 模块，正在安装（可能需要几分钟）..." -ForegroundColor Yellow
    try {
        Set-PSRepository -Name PSGallery -InstallationPolicy Trusted -ErrorAction SilentlyContinue
        Install-Module -Name VMware.PowerCLI -Scope CurrentUser -AllowClobber -Force -ErrorAction Stop
        Write-Host "PowerCLI 安装完成。" -ForegroundColor Green
    } catch {
        Write-Host "自动安装失败，请手动执行：Install-Module VMware.PowerCLI -Scope CurrentUser" -ForegroundColor Red
        Write-Host "详细错误：$($_.Exception.Message)" -ForegroundColor Red
        exit 1
    }
}
Import-Module VMware.PowerCLI -ErrorAction Stop
# 关闭证书校验提示与 CEIP，避免交互阻塞。
# 作用域优先用 Session，只在本次会话生效，不影响该用户后续其他 PowerCLI 操作；
# 旧版 PowerCLI 不支持 Session 时回退到 User。
try {
    Set-PowerCLIConfiguration -InvalidCertificateAction Ignore -ParticipateInCeip $false -Scope Session -Confirm:$false -ErrorAction Stop | Out-Null
} catch {
    Set-PowerCLIConfiguration -InvalidCertificateAction Ignore -ParticipateInCeip $false -Scope User -Confirm:$false | Out-Null
}


$ErrorActionPreference = "Stop"
$startTime = Get-Date
$perfStart = $startTime.AddDays(-1 * $PerfDays)   # 性能统计窗口起点（默认最近 7 天）
# vCenter 历史统计默认只保留 7 天（2 小时粒度），超出部分可能没有数据，提前提示
if ($PerfDays -gt 7) {
    Write-Host "提示：-PerfDays $PerfDays 超过 vCenter 默认历史统计保留期（通常 7 天 / 2 小时粒度），超出部分可能无数据。" -ForegroundColor Yellow
}
# 输出路径交互输入：未通过命令行参数或配置文件指定时，提示输入（直接回车使用当前目录）
if (-not $ReportPath -and -not $OutputRoot) {
    $ans = Read-Host "请输入报告输出根目录（其下按 yyyy-MM 归档；直接回车输出到当前目录）"
    if ($ans -and $ans.Trim()) { $OutputRoot = $ans.Trim() }
}
# 未指定任何输出位置时，默认输出到当前目录（带时间戳；ReportPath 默认值仅在未指定 OutputRoot 时生效）
if (-not $PSBoundParameters.ContainsKey('ReportPath') -and -not $OutputRoot) {
    $ReportPath = Join-Path (Get-Location) ("vSphere巡检报告_{0}.html" -f $startTime.ToString('yyyyMMdd_HHmmss'))
}

# 检查结果汇总（用 List 避免 += 的 O(n²) 复制；FindingSeen 用于去重）
$script:Findings = [System.Collections.Generic.List[object]]::new()
$script:FindingSeen = [System.Collections.Generic.HashSet[string]]::new()
$script:SectionHtml = @() # 各章节 HTML

# HTML 转义：所有来自 vCenter/主机/日志的文本进报告前都必须过这个函数，
# 否则名称或日志里的 < & " 会破坏页面结构（日志内容属于不可信输入）。
function Esc {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

# 按问题类别/关键字返回处理建议（集中维护，新增问题类型时在此补充）
function Get-Advice {
    param([string]$Category, [string]$Issue)
    $t = "$Category $Issue"
    switch -Regex ($t) {
        'MCA|MCE|Machine Check|硬件传感器' { return '登录服务器管理口（iLO/iDRAC/iBMC）查看硬件日志定位故障部件；检查机房温度与散热；故障反复出现需联系厂商报修。' }
        'ECC' { return '在服务器管理口日志中查 DIMM 槽位编号，更换故障内存条；更换后运行内存诊断验证。' }
        'APD|PDL|存储路径|Path|reservation|设备丢失|不可访问' { return '检查 FC/iSCSI 交换机端口、光模块、线缆与阵列 LUN 状态；确认多路径策略正常；APD/PDL 反复出现需按阵列厂商建议调整 HBA 超时参数。' }
        'Link is Down|链路|网卡' { return '检查网卡接线与对端交换机端口/光模块；确认冗余链路正常、无单点。' }
        'NTP' { return '为主机配置可靠 NTP 源并启动 NTP 服务（主机→配置→时间配置）；时间不同步会导致认证与日志异常。' }
        'Scratch' { return '将 scratch 日志目录配置到本地持久存储（高级系统设置 ScratchConfig.ConfiguredScratchLocation），维护模式重启后生效。' }
        'Tools' { return '升级或重装 VMware Tools（Windows 可启用自动升级策略，Linux 使用 open-vm-tools）。' }
        '快照' { return '及时合并（删除）多余快照；快照长期保留会占用数据存储并拖慢虚拟机磁盘性能。' }
        '气球内存' { return '宿主机内存不足触发气球回收：减少该主机虚拟机数量或增加物理内存，避免内存过度分配。' }
        'HA|准入控制' { return '集群 HA：在 vCenter→集群→配置→vSphere HA 中启用 HA 与准入控制，并按可用主机数设置故障切换级别；单主机集群不启用 HA 属正常。' }
        '端口组|VLAN' { return '检查端口组在集群各主机上的 VLAN 与安全策略是否一致；补齐缺失端口组或统一 VLAN，避免虚拟机迁移后网络中断。' }
        '共享存储|LUN' { return '检查共享存储的 FC/iSCSI 链路与阵列映射，确认集群内所有主机都能看到同一 LUN；不可访问时先在主机→存储→设备中重新扫描。' }
        '适配器|HBA|iSCSI' { return '存储适配器状态异常：检查 HBA 驱动、光模块与交换机端口，确认多路径无单点；必要时重新扫描存储或重启主机。' }
        '存储设备' { return '存储设备运行状态异常：在主机→存储→设备中查看该设备的路径与运行状态，确认阵列 LUN 与多路径正常后重新扫描。' }
        '转发|报警动作|告警动作' { return '为关键告警配置报警动作（发送邮件 / SNMP Trap / 执行脚本），确保红色告警能够通知到运维人员。' }
        '电源|冗余电源|PSU|Battery|Battery' { return '登录服务器管理口（iLO/iDRAC/iBMC）查看电源模块与电池日志；冗余电源告警需尽快更换故障电源模块，避免单路供电风险；检查机房供电与 PDU。' }
        '主机存储|本机数据存储' { return '该主机上的数据存储水位偏高：清理 ISO/模板/快照或扩容；本地存储告警需尽快迁移虚拟机到共享存储或扩容，避免写满导致 VM 停摆。' }
        '就绪' { return 'CPU 就绪时间高说明 CPU 争用：降低该主机 vCPU 超分比，或迁移部分虚拟机到其他主机。' }
        '磁盘延迟|磁盘最大延迟' { return '磁盘延迟高：检查存储阵列负载与路径状态，必要时将虚拟机 vMotion 到低延迟数据存储。' }
        '数据存储' { return '清理过期 ISO/模板/快照，或扩容存储；关注厚置备磁盘占用，避免写满导致虚拟机停摆。' }
        '挂载点|客户机磁盘' { return '清理对应分区旧日志/大文件，或扩容 VMDK 并扩展文件系统；/storage/log 与 /storage/db 需重点关注。' }
        '证书' { return '证书即将到期：SSH 登录 VCSA 执行 /usr/lib/vmware-vmca/bin/certificate-manager 续期，或在 vCenter→证书管理 中续订；ESXi 主机证书可在 vCenter 主机→证书 页面刷新。' }
        '连接状态|未开机|电源状态' { return '检查主机供电与硬件状态，通过 iLO/iDRAC 远程排查；确认管理网络连通，必要时重启管理代理（/sbin/services.sh restart）。' }
        '告警' { return '在 vCenter 监控→告警 中查看该告警详情与触发对象，按告警说明处理。' }
        'CPU' { return '确认是否业务高峰；持续偏高则考虑扩容集群或迁移部分虚拟机以均衡负载。' }
        '内存' { return '确认内存是否持续高用；必要时扩容内存或迁移虚拟机释放压力（注意 balloon/swap 指标）。' }
        default { return '' }
    }
}

function Add-Finding {
    param([string]$Category, [string]$Object, [string]$Issue, [string]$Severity, [string]$Advice = '', [string]$Item = '')
    if (-not $Advice) { $Advice = Get-Advice $Category $Issue }
    # 同一对象上的同一问题只记一次：避免同一事实被多个采集路径重复登记，
    # 导致封面/矩阵里的“严重项/告警项”计数翻倍。
    $key = "$Category|$Object|$Issue|$Severity"
    if (-not $script:FindingSeen.Add($key)) { return }
    # 项：稳定的巡检项标识（对应 $itemGroups 的 Key），供矩阵判定使用，避免依赖提示文案
    $script:Findings.Add([PSCustomObject]@{
        类别 = $Category; 对象 = $Object; 问题 = $Issue; 级别 = $Severity; 处理建议 = $Advice; 项 = $Item
    })
}

function New-Table {
    param([object[]]$Data, [string[]]$Columns)
    if (-not $Data -or $Data.Count -eq 0) {
        return '<p class="empty">无数据</p>'
    }
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine('<table><thead><tr>')
    foreach ($c in $Columns) { [void]$sb.Append("<th>$(Esc $c)</th>") }
    [void]$sb.AppendLine('</tr></thead><tbody>')
    foreach ($row in $Data) {
        [void]$sb.Append('<tr>')
        foreach ($c in $Columns) {
            $val = $row.$c
            if ($null -eq $val) { $val = '' }
            $raw = "$val"
            $cell = Esc $raw            # 单元格内容一律转义，防止日志样本/名称破坏表格结构
            if ($raw -match '^严重：') { $cell = "<span class='crit'>$cell</span>" }
            elseif ($raw -match '^警告：') { $cell = "<span class='warn'>$cell</span>" }
            elseif ($raw -in @('严重','告警')) { $cell = "<span class='crit'>$cell</span>" }
            [void]$sb.Append("<td>$cell</td>")
        }
        [void]$sb.AppendLine('</tr>')
    }
    [void]$sb.AppendLine('</tbody></table>')
    $sb.ToString()
}

# ==================== 连接 vCenter / ESXi ====================
Write-Host "正在连接 $vCenter ..." -ForegroundColor Cyan
if ($PSBoundParameters.ContainsKey('Password')) {
    Write-Host "提示：-Password 是明文参数，会留在命令历史与进程信息中；生产建议改用配置文件里的 PasswordFile（加密凭据）。" -ForegroundColor Yellow
}
if ($User -and $Password) {
    $secPwd = ConvertTo-SecureString $Password -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential($User, $secPwd)
    Connect-VIServer -Server $vCenter -Credential $cred -Force | Out-Null
} else {
    Connect-VIServer -Server $vCenter -Force | Out-Null
}
Write-Host "连接成功。" -ForegroundColor Green

# ==================== 1. 概要信息 ====================
$vC = $null
try { $vC = $global:DefaultVIServers[0] } catch {}
$viVersion = ''
try {
    $svc = Get-ServiceInstance -Server $vCenter
    $viVersion = "vCenter $($svc.Content.About.Version) / API $($svc.Content.About.ApiVersion)"
} catch {
    $viVersion = "ESXi $($global:DefaultVIServers[0].Version)"
}
$hosts = @(Get-VMHost)
$vms   = @(Get-VM)
$ds    = @(Get-Datastore)

$summary = [PSCustomObject]@{
    '巡检目标'   = $vCenter
    '平台版本'   = $viVersion
    'ESXi 主机数' = $hosts.Count
    '虚拟机总数' = $vms.Count
    '开机虚拟机' = @($vms | Where-Object PowerState -eq 'PoweredOn').Count
    '数据存储数' = $ds.Count
    '巡检时间'   = $startTime.ToString('yyyy-MM-dd HH:mm:ss')
}

# ==================== 性能曲线图（内嵌 SVG，无外部依赖） ====================
# 将时间序列渲染为折线图（SVG 文本，直接嵌入报告页面）。
# Series 元素格式：@{ Name='CPU 使用率'; Unit='%'; Color='#1f77b4'; Points=@(@{T=时间;V=数值}, ...) }
function New-PerfChartSvg {
    param(
        [array]$Series,
        [string]$Title = '',
        [int]$Width = 560,
        [int]$Height = 170
    )
    $Series = @($Series | Where-Object { $_.Points -and @($_.Points).Count -gt 1 })
    if ($Series.Count -eq 0) { return '' }
    # 点数过多时按“分桶取峰值”抽稀：既控制 SVG 体积，又保留尖峰，
    # 保证曲线图上的峰值与表格里的“峰值%”一致（等距抽样会把瞬时尖峰抽掉）。
    foreach ($s in $Series) {
        $pts = @($s.Points | Sort-Object { $_.T })
        if ($pts.Count -gt $ChartMaxPoints) {
            $bucketSize = [math]::Ceiling($pts.Count / [double]$ChartMaxPoints)
            $thin = [System.Collections.Generic.List[object]]::new()
            for ($i = 0; $i -lt $pts.Count; $i += $bucketSize) {
                $last = [math]::Min($i + $bucketSize - 1, $pts.Count - 1)
                $best = $pts[$i]
                for ($j = $i; $j -le $last; $j++) { if ([double]$pts[$j].V -gt [double]$best.V) { $best = $pts[$j] } }
                $thin.Add($best)
            }
            $s.Points = $thin
        } else {
            $s.Points = $pts
        }
    }
    $padL = 46; $padR = 12; $padT = 36; $padB = 20
    $plotW = $Width - $padL - $padR; $plotH = $Height - $padT - $padB
    $allV = @(foreach ($s in $Series) { $s.Points | ForEach-Object { [double]$_.V } })
    $minV = [math]::Floor(($allV | Measure-Object -Minimum).Minimum)
    $maxV = [math]::Ceiling(($allV | Measure-Object -Maximum).Maximum)
    if ($maxV -le $minV) { $maxV = $minV + 1 }
    $tMin = ($Series | ForEach-Object { $_.Points[0].T } | Measure-Object -Minimum).Minimum
    $tMax = ($Series | ForEach-Object { $_.Points[-1].T } | Measure-Object -Maximum).Maximum
    $span = ($tMax - $tMin).TotalSeconds; if ($span -le 0) { $span = 1 }
    $sb = [Text.StringBuilder]::new()
    [void]$sb.AppendLine("<svg width='$Width' height='$Height' viewBox='0 0 $Width $Height' xmlns='http://www.w3.org/2000/svg' style='background:#fff;border:1px solid #ddd;max-width:100%;height:auto'>")
    if ($Title) { [void]$sb.AppendLine("<text x='$padL' y='14' font-size='11' font-weight='bold' fill='#333'>$Title</text>") }
    for ($i = 0; $i -le 4; $i++) {
        $y = $padT + $plotH - $plotH * $i / 4
        $val = $minV + ($maxV - $minV) * $i / 4
        [void]$sb.AppendLine("<line x1='$padL' y1='$([math]::Round($y,1))' x2='$($Width-$padR)' y2='$([math]::Round($y,1))' stroke='#eee'/>")
        [void]$sb.AppendLine("<text x='$($padL-4)' y='$([math]::Round($y+3,1))' font-size='9' fill='#888' text-anchor='end'>$([math]::Round($val,1))</text>")
    }
    $fmt = 'MM-dd HH:mm'
    [void]$sb.AppendLine("<text x='$padL' y='$($Height-5)' font-size='9' fill='#888'>$($tMin.ToString($fmt))</text>")
    [void]$sb.AppendLine("<text x='$($padL + $plotW/2)' y='$($Height-5)' font-size='9' fill='#888' text-anchor='middle'>$($tMin.AddSeconds($span/2).ToString($fmt))</text>")
    [void]$sb.AppendLine("<text x='$($Width-$padR)' y='$($Height-5)' font-size='9' fill='#888' text-anchor='end'>$($tMax.ToString($fmt))</text>")
    $legendX = $padL + 8
    foreach ($s in $Series) {
        $sbPts = [Text.StringBuilder]::new()
        foreach ($p in $s.Points) {
            $x = $padL + $plotW * (($p.T - $tMin).TotalSeconds / $span)
            $y = $padT + $plotH - $plotH * (([double]$p.V - $minV) / ($maxV - $minV))
            [void]$sbPts.Append([math]::Round($x, 1)); [void]$sbPts.Append(','); [void]$sbPts.Append([math]::Round($y, 1)); [void]$sbPts.Append(' ')
        }
        [void]$sb.AppendLine("<polyline points='$($sbPts.ToString().Trim())' fill='none' stroke='$($s.Color)' stroke-width='1.3'/>")
        [void]$sb.AppendLine("<rect x='$legendX' y='21' width='8' height='8' fill='$($s.Color)'/>")
        [void]$sb.AppendLine("<text x='$($legendX + 12)' y='29' font-size='10' fill='#333'>$($s.Name) ($($s.Unit))</text>")
        $legendX += 118
    }
    [void]$sb.AppendLine('</svg>')
    return $sb.ToString()
}

# 由标准计数器序列（CPU/内存/磁盘延迟/网络）生成三张曲线图，返回可嵌入 HTML 的块
function Get-StdPerfCharts {
    param([hashtable]$S, [string]$Title)
    if (-not $S) { return '' }
    $charts = @()
    $charts += New-PerfChartSvg -Title "$Title CPU / 内存使用率（近 $PerfDays 天）" -Series @(
        @{ Name = 'CPU 使用率'; Unit = '%'; Color = '#1f77b4'; Points = @($S['cpu.usage.average']) },
        @{ Name = '内存使用率'; Unit = '%'; Color = '#d62728'; Points = @($S['mem.usage.average']) })
    $charts += New-PerfChartSvg -Title "$Title 磁盘最大延迟（近 $PerfDays 天）" -Series @(
        @{ Name = '磁盘延迟'; Unit = 'ms'; Color = '#9467bd'; Points = @($S['disk.maxTotalLatency.latest']) })
    $charts += New-PerfChartSvg -Title "$Title 网络吞吐（近 $PerfDays 天）" -Series @(
        @{ Name = '网络吞吐'; Unit = 'KBps'; Color = '#2ca02c'; Points = @($S['net.usage.average']) })
    $charts = @($charts | Where-Object { $_ })
    if ($charts.Count -eq 0) { return '' }
    return ($charts -join '<div style="margin-top:6px"></div>')
}

# ==================== 2. ESXi 主机巡检 ====================
$hostPerfSeries = @{}
$hostRows = foreach ($h in $hosts) {
    $stat = $null
    $hSeries = @{}
    # CPU/内存：最近 $PerfDays 天的平均值与峰值（vCenter 自动按保留策略返回历史采样）
    try {
        $cpuS = @(Get-Stat -Entity $h -Stat 'cpu.usage.average' -Start $perfStart -ErrorAction Stop)
        $cpuVal = [math]::Round(($cpuS | Measure-Object -Property Value -Average).Average, 1)
        $cpuPeak = [math]::Round(($cpuS | Measure-Object -Property Value -Maximum).Maximum, 1)
        if ($cpuS) { $hSeries['cpu.usage.average'] = @($cpuS | ForEach-Object { @{ T = $_.Timestamp; V = [double]$_.Value } }) }
    } catch { $cpuVal = 0; $cpuPeak = 0 }
    try {
        $memS = @(Get-Stat -Entity $h -Stat 'mem.usage.average' -Start $perfStart -ErrorAction Stop)
        $memVal = [math]::Round(($memS | Measure-Object -Property Value -Average).Average, 1)
        $memPeak = [math]::Round(($memS | Measure-Object -Property Value -Maximum).Maximum, 1)
        if ($memS) { $hSeries['mem.usage.average'] = @($memS | ForEach-Object { @{ T = $_.Timestamp; V = [double]$_.Value } }) }
    } catch { $memVal = 0; $memPeak = 0 }
    # 网络吞吐：窗口平均；net.usage.average 无数据时回退收发速率之和
    $netVal = $null
    try {
        $ns = @(Get-Stat -Entity $h -Stat 'net.usage.average' -Start $perfStart -ErrorAction Stop)
        if ($ns.Count -gt 0) {
            $netVal = [math]::Round(($ns | Measure-Object -Property Value -Average).Average, 1)
            $hSeries['net.usage.average'] = @($ns | ForEach-Object { @{ T = $_.Timestamp; V = [double]$_.Value } })
        } else {
            $rx = @(Get-Stat -Entity $h -Stat 'net.received.average' -Start $perfStart -ErrorAction SilentlyContinue)
            $tx = @(Get-Stat -Entity $h -Stat 'net.transmitted.average' -Start $perfStart -ErrorAction SilentlyContinue)
            if ($rx.Count -gt 0 -or $tx.Count -gt 0) {
                $avgRx = ($rx | Measure-Object -Property Value -Average).Average
                $avgTx = ($tx | Measure-Object -Property Value -Average).Average
                $netVal = [math]::Round(([double]$avgRx + [double]$avgTx), 1)
            }
        }
    } catch {}
    # 磁盘最大延迟（窗口峰值）
    $latPeak = $null
    try {
        $ls = @(Get-Stat -Entity $h -Stat 'disk.maxTotalLatency.latest' -Start $perfStart -ErrorAction Stop)
        if ($ls.Count -gt 0) {
            $latPeak = [math]::Round(($ls | Measure-Object -Property Value -Maximum).Maximum, 1)
            $hSeries['disk.maxTotalLatency.latest'] = @($ls | ForEach-Object { @{ T = $_.Timestamp; V = [double]$_.Value } })
        }
    } catch {}
    $hostPerfSeries[$h.Name] = $hSeries

    # 运行状态
    $connState = $h.ConnectionState
    $maint = if ($h.ParentId -and (Get-View -Id $h.ParentId -ErrorAction SilentlyContinue).Name) { '集群内' } else { '独立/非集群' }
    $health = '正常'
    if ($connState -ne 'Connected') { $health = '严重：连接状态 ' + $connState; Add-Finding '主机' $h.Name ("连接状态异常: $connState") '严重' '' 'Connection' }
    if ($h.PowerState -ne 'PoweredOn') { $health = '严重：电源状态 ' + $h.PowerState; Add-Finding '主机' $h.Name '主机未开机' '严重' '' 'Power' }
    if ($cpuVal -ge $CpuWarn) { Add-Finding '主机' $h.Name ("CPU 使用率 $cpuVal% >= $CpuWarn%") '告警' '' 'Cpu' }
    if ($memVal -ge $MemWarn) { Add-Finding '主机' $h.Name ("内存使用率 $memVal% >= $MemWarn%") '告警' '' 'Mem' }

    # NTP 配置
    $ntp = ''
    try {
        $ntps = Get-VMHostNtpServer -VMHost $h -ErrorAction Stop
        # 注意：变量名不要复用 $svc（脚本开头的 ServiceInstance），避免类型被静默覆盖
        $ntpSvc = Get-VMHostService -VMHost $h -ErrorAction SilentlyContinue | Where-Object Key -eq 'ntpd'
        $running = if ($ntpSvc.Running) { '运行中' } else { '已停止' }
        $ntp = (($ntps -join ',')) + " ($running)"
        if (-not $ntpSvc.Running) { Add-Finding '主机' $h.Name 'NTP 服务未运行' '告警' '' 'Ntp' }
        if (-not $ntps) { Add-Finding '主机' $h.Name '未配置 NTP 服务器' '告警' '' 'Ntp' }
    } catch { $ntp = '获取失败' }

    # 硬件传感器告警（温度/风扇/电源/电池等），通过 HostSystem.Runtime.HealthSystemRuntime 读取
    $sensor = ''
    try {
        $badSens = @()
        foreach ($ss in $h.ExtensionData.Runtime.HealthSystemRuntime.SystemHealthInfo.NumericSensorInfo) {
            if ($ss.HealthState.Label -ne 'Green') {
                $badSens += "$($ss.Name)($($ss.HealthState.Label))"
            }
        }
        if ($badSens.Count -gt 0) {
            $sensor = '严重：' + ($badSens -join '; ')
            Add-Finding '主机' $h.Name ("硬件传感器告警: $sensor") '严重' '' 'HwHealth'
        } else { $sensor = '全部正常' }
    } catch { $sensor = '不支持/获取失败' }

    # 系统日志磁盘（scratch）
    $scratch = ''
    try {
        $adv = Get-AdvancedSetting -Entity $h -Name 'ScratchConfig.CurrentScratchLocation' -ErrorAction Stop
        $scratch = $adv.Value
        if ($scratch -match '^/tmp|localhost') {
            Add-Finding '主机' $h.Name ("Scratch 日志目录位于内存 ($scratch)") '告警' '' 'Scratch'
        }
    } catch { $scratch = '获取失败' }

    # 锁屏模式 / Shell 超时（安全基线）
    $lockdown = $h.ExtensionData.Config.LockdownMode
    $shellTimeout = ''
    try {
        $adv2 = Get-AdvancedSetting -Entity $h -Name 'UserVars.ESXiShellInteractiveTimeOut' -ErrorAction SilentlyContinue
        if ($adv2) { $shellTimeout = $adv2.Value }
    } catch {}

    # 管理 IP：优先取 NicType=management 的 VMkernel 端口，多 vmk 时不会取错
    $mgmtIp = ''
    try {
        $vnics = @($h.ExtensionData.Config.Network.Vnic)
        $mgmtVnic = @($vnics | Where-Object { $_.Spec.NicType -eq 'management' } | Select-Object -First 1)
        if ($mgmtVnic.Count -eq 0) { $mgmtVnic = @($vnics | Select-Object -First 1) }
        if ($mgmtVnic.Count -gt 0) { $mgmtIp = $mgmtVnic[0].Spec.Ip.IpAddress }
    } catch {}
    
    # ============ 新增：电源详情 ============
    $powerPolicy = ''
    try {
        $powerPolicy = $h.ExtensionData.Config.PowerSystemInfo.CurrentPolicy.Key
    } catch { $powerPolicy = '获取失败' }

    $powerSensors = @()
    try {
        foreach ($ss in $h.ExtensionData.Runtime.HealthSystemRuntime.SystemHealthInfo.NumericSensorInfo) {
            if ($ss.Name -match '(?i)power|psu|battery|电源') {
                $state = $ss.HealthState.Label
                $powerSensors += "$($ss.Name)($state)"
                if ($state -ne 'Green') {
                    Add-Finding '主机' $h.Name "电源/电池部件告警: $($ss.Name) ($state)" '严重' '' 'PowerDetail'
                }
            }
        }
    } catch {}
    $powerHealth = if ($powerSensors.Count -gt 0) { $powerSensors -join '; ' } else { '未上报电源部件' }

    $powerRedundancy = '未知'
    try {
        $hw = $h.ExtensionData.Runtime.HealthSystemRuntime.HardwareStatusInfo
        if ($hw -and $hw.PowerSupplyInfo) {
            $psuStates = @($hw.PowerSupplyInfo | ForEach-Object { $_.Status.HealthState.Label })
            $bad = @($psuStates | Where-Object { $_ -ne 'Green' }).Count
            if ($bad -gt 0) {
                $powerRedundancy = "异常（$bad/$($psuStates.Count) 路告警）"
                Add-Finding '主机' $h.Name "冗余电源异常：$bad 路非 Green" '严重' '' 'PowerDetail'
            } else {
                $powerRedundancy = "正常（$($psuStates.Count) 路）"
            }
        }
    } catch {}

    [PSCustomObject]@{
        '主机名'      = $h.Name
        '管理IP'      = $mgmtIp
        '版本'        = $h.Version + ' ' + $h.Build
        '制造商/型号'  = "$($h.Manufacturer) $($h.Model)"
        '电源状态'    = $h.PowerState
        '连接状态'    = $connState
        'CPU 使用率%' = $cpuVal
        'CPU 峰值%'   = $cpuPeak
        '内存使用率%' = $memVal
        '内存峰值%'   = $memPeak
        '网络吞吐(KBps)' = $netVal
        '磁盘延迟峰值(ms)' = $latPeak
        'NTP'         = $ntp
        '硬件健康'    = $sensor
        'Lockdown 模式' = $lockdown
        'Shell 超时(秒)' = $shellTimeout
        '电源策略'      = $powerPolicy
        '电源冗余状态'  = $powerRedundancy
        '电源部件健康'  = $powerHealth
        '健康结论'    = $health
    }
}

# ==================== 3. 数据存储巡检 ====================
$dsRows = foreach ($d in $ds) {
    $used = [math]::Round($d.CapacityGB - $d.FreeSpaceGB, 1)
    $pct = 0
    if ($d.CapacityGB -gt 0) { $pct = [math]::Round(($used / $d.CapacityGB) * 100, 1) }
    $level = '正常'
    if ($pct -ge $DsCrit) {
        $level = "严重：使用率 $pct%"
        Add-Finding '数据存储' $d.Name ("使用率 $pct% >= $DsCrit%") '严重'
    } elseif ($pct -ge $DsWarn) {
        $level = "警告：使用率 $pct%"
        Add-Finding '数据存储' $d.Name ("使用率 $pct% >= $DsWarn%") '告警'
    }
    if (-not $d.Accessible) { Add-Finding '数据存储' $d.Name '数据存储不可访问' '严重'; $level = '严重：不可访问' }

    [PSCustomObject]@{
        '名称' = $d.Name; '类型' = $d.Type
        '容量(GB)' = [math]::Round($d.CapacityGB, 1)
        '已用(GB)' = $used; '可用(GB)' = [math]::Round($d.FreeSpaceGB, 1)
        '使用率%' = $pct; '状态' = $level
    }
}

# ==================== 3b. 宿主机数据存储挂载与使用情况 ====================
$hostDsRows = @()
foreach ($h in $hosts) {
    $hDs = @()
    try { $hDs = @(Get-Datastore -VMHost $h -ErrorAction Stop) } catch {}
    if ($hDs.Count -eq 0) {
        $hostDsRows += [PSCustomObject]@{
            '主机' = $h.Name; '数据存储' = '-'; '类型' = '-'
            '容量(GB)' = '-'; '已用(GB)' = '-'; '可用(GB)' = '-'
            '使用率%' = '-'; '可访问' = '-'; '本地/共享' = '-'; '状态' = '该主机未挂载任何数据存储'
        }
        continue
    }
    foreach ($d in $hDs) {
        $used = [math]::Round($d.CapacityGB - $d.FreeSpaceGB, 1)
        $pct = 0
        if ($d.CapacityGB -gt 0) { $pct = [math]::Round(($used / $d.CapacityGB) * 100, 1) }

        # 容量水位已在全局数据存储巡检中登记（数据存储级事实），此处不再重复登记，
        # 否则共享存储在 N 台主机上会重复产生 N 条问题，"严重项"统计会翻倍。
        $level = '正常'
        if ($pct -ge $DsCrit) {
            $level = "严重：使用率 $pct%"
        } elseif ($pct -ge $DsWarn) {
            $level = "警告：使用率 $pct%"
        }
        if (-not $d.Accessible) {
            $level = '严重：不可访问'
            # 该主机看不到此存储是主机级问题，单独登记
            Add-Finding '主机存储' "$($h.Name)/$($d.Name)" '数据存储从该主机不可访问' '严重' '' 'HostDs'
        }
        $isLocal = if ($d.ExtensionData.Summary.MultipleHostAccess) { '共享' } else { '本地' }
        $hostDsRows += [PSCustomObject]@{
            '主机'      = $h.Name
            '数据存储'  = $d.Name
            '类型'      = $d.Type
            '容量(GB)'  = [math]::Round($d.CapacityGB, 1)
            '已用(GB)'  = $used
            '可用(GB)'  = [math]::Round($d.FreeSpaceGB, 1)
            '使用率%'   = $pct
            '可访问'    = $d.Accessible
            '本地/共享' = $isLocal
            '状态'      = $level
        }
    }
}


# ==================== 4. 虚拟机巡检 ====================
# 获取客户机磁盘信息，标准化为 Path/CapacityGB/FreeSpaceGB。
# 注意：部分 PowerCLI 版本或连接方式（如直连 ESXi）下，封装对象 $vm.Guest.Disks 不上报数据，
# 而原始 API $vm.ExtensionData.Guest.Disk 始终可用（数据由 VMware Tools 采集，容量/剩余空间单位 KB），
# 因此优先取 ExtensionData，取不到再回退 $vm.Guest.Disks。
function Get-GuestDiskInfo {
    param($VM)
    $result = [System.Collections.Generic.List[object]]::new()
    try {
        foreach ($gd in @($VM.ExtensionData.Guest.Disk)) {
            if ($gd.Capacity -gt 0) {
                $result.Add([PSCustomObject]@{
                    'Path'        = $gd.DiskPath
                    'CapacityGB'  = [math]::Round([double]$gd.Capacity / 1MB, 2)
                    'FreeSpaceGB' = [math]::Round([double]$gd.FreeSpace / 1MB, 2)
                    'FileSystem'  = ''
                })
            }
        }
    } catch {}
    if ($result.Count -eq 0) {
        try {
            foreach ($d in @($VM.Guest.Disks)) {
                if ($d.CapacityGB -gt 0) {
                    # 文件系统类型在不同 PowerCLI 版本里字段名不一致，取到就填，取不到留空
                    $fs = ''
                    foreach ($prop in @('FileSystem', 'Filesystem', 'Type')) {
                        if ($d.PSObject.Properties[$prop] -and $d.$prop) { $fs = [string]$d.$prop; break }
                    }
                    $result.Add([PSCustomObject]@{
                        'Path'        = $d.Path
                        'CapacityGB'  = [double]$d.CapacityGB
                        'FreeSpaceGB' = [double]$d.FreeSpaceGB
                        'FileSystem'  = $fs
                    })
                }
            }
        } catch {}
    }
    return $result
}
$vmRows = foreach ($v in $vms) {
    $tools = $v.ExtensionData.Guest.ToolsStatus
    if ($tools -ne 'toolsOk' -and $v.PowerState -eq 'PoweredOn') {
        Add-Finding '虚拟机' $v.Name ("VMware Tools 状态: $tools") '告警' '' 'Tools'
    }
    $snapCount = 0
    try {
        $snaps = $v | Get-Snapshot -ErrorAction SilentlyContinue
        $snapCount = @($snaps).Count
        if ($snapCount -gt $SnapWarn) {
            Add-Finding '虚拟机' $v.Name "快照数量 $snapCount 个（建议 <=$SnapWarn）" '告警' '' 'Snapshot'
        }
    } catch {}

    $guestOS = $v.Guest.OSFullName
    if (-not $guestOS) { $guestOS = $v.ExtensionData.Config.GuestFullName }

    # 客户机磁盘占用（数据由 VMware Tools 上报；Tools 未运行或未安装时为空）
    $diskUsage = '-'
    try {
        $gDisks = @(Get-GuestDiskInfo $v | Where-Object { $_.CapacityGB -gt 0 })
        if ($gDisks.Count -gt 0) {
            $capGB = 0; $usedGB = 0
            foreach ($d in $gDisks) {
                $capGB  += [double]$d.CapacityGB
                $usedGB += ([double]$d.CapacityGB - [double]$d.FreeSpaceGB)
            }
            if ($capGB -gt 0) { $diskUsage = [math]::Round($usedGB / $capGB * 100, 1) }
        }
    } catch {}

    [PSCustomObject]@{
        '名称' = $v.Name
        'IP'   = (@($v.Guest.IPAddress) | Select-Object -First 1)
        '电源状态' = $v.PowerState
        '所在主机' = $v.VMHost.Name
        'CPU' = $v.NumCpu; '内存(MB)' = $v.MemoryMB
        '磁盘占用%' = $diskUsage
        '操作系统' = $guestOS
        'VMware Tools' = $tools
        '快照数' = $snapCount
    }
}

# ==================== 4b. 虚拟机性能分析 ====================
# 逐台拉取性能计数器（默认最近 7 天，可用 -PerfDays 调整），按虚拟机统计平均/峰值并生成曲线图。
# 优先使用 Get-Stat（连接 vCenter 时可用）；
# 直连 ESXi 时旧版 PowerCLI 的 Get-Stat 常报 "The metric counter ... doesn't exist for entity"，
# 此时回退到原始 API（PerformanceManager.QueryPerf）查询——ESXi 本地实际保存着虚拟机实时性能数据。
function Get-VmPerfRaw {
    param($VM, [DateTime]$Start)
    $wanted = @('cpu.usage.average', 'cpu.ready.summation', 'mem.usage.average', 'mem.vmmemctl.average', 'disk.maxTotalLatency.latest', 'net.usage.average')
    # PerfManager 视图与计数器名称表在整次巡检中只取一次（原先每台 VM 都 Get-View 两次并全表遍历）
    if (-not $script:PerfCounterMap) {
        $si = Get-View ServiceInstance -ErrorAction Stop
        $script:PerfMgr = Get-View $si.Content.PerfManager -ErrorAction Stop
        $script:PerfCounterMap = @{}
        foreach ($c in $script:PerfMgr.PerfCounter) {
            $n = "$($c.GroupInfo.Key).$($c.NameInfo.Key).$($c.RollupType)"
            if ($wanted -contains $n -and -not $script:PerfCounterMap.ContainsKey($c.Key)) { $script:PerfCounterMap[$c.Key] = $n }
        }
    }
    $pm = $script:PerfMgr
    $end = Get-Date
    $interval = 30
    if ($Start -gt $end.AddHours(-4)) { $interval = 20 }   # 4 小时内用实时级别
    # 该实体在对应采样级别可用的计数器
    $availIds = @{}
    foreach ($m in @($pm.QueryAvailablePerfMetric($VM.ExtensionData.MoRef, $Start, $end, $interval))) { $availIds[$m.CounterId] = $true }
    if ($availIds.Count -eq 0) { return $null }
    # 计数器 ID -> 名称（仅保留 wanted 且该实体可用的）
    $idToName = @{}
    foreach ($cid in $availIds.Keys) {
        if ($script:PerfCounterMap.ContainsKey($cid)) { $idToName[$cid] = $script:PerfCounterMap[$cid] }
    }
    if ($idToName.Count -eq 0) { return $null }
    $specs = @()
    foreach ($cid in $idToName.Keys) {
        $mid = New-Object VMware.Vim.PerfMetricId
        $mid.CounterId = $cid; $mid.Instance = ''
        $qs = New-Object VMware.Vim.PerfQuerySpec
        $qs.Entity = $VM.ExtensionData.MoRef
        $qs.StartTime = $Start; $qs.EndTime = $end
        $qs.MetricId = @($mid)
        $qs.IntervalId = $interval
        $specs += $qs
    }
    $bucket = @{}
    $series = @{}
    foreach ($r in @($pm.QueryPerf($specs))) {
        $siArr = @($r.SampleInfo)
        foreach ($s in @($r.Value)) {
            if (-not $idToName.ContainsKey($s.Id.CounterId)) { continue }
            $n = $idToName[$s.Id.CounterId]
            if (-not $bucket.ContainsKey($n)) {
                $bucket[$n] = [System.Collections.Generic.List[double]]::new()
                $series[$n] = [System.Collections.Generic.List[object]]::new()
            }
            $vals = @($s.Value)
            for ($i = 0; $i -lt $vals.Count; $i++) {
                $bucket[$n].Add([double]$vals[$i])
                if ($i -lt $siArr.Count) { $series[$n].Add(@{ T = $siArr[$i].Timestamp; V = [double]$vals[$i] }) }
            }
        }
    }
    if ($bucket.Count -eq 0) { return $null }
    return @{ Bucket = $bucket; Series = $series }
}

$vmPerfByName = @{}
$vmPerfSeries = @{}
$vmPerfErr = @{}
$vmStatNames = @('cpu.usage.average', 'cpu.ready.summation', 'mem.usage.average', 'mem.vmmemctl.average', 'disk.maxTotalLatency.latest', 'net.usage.average')
$poweredOnVms = @($vms | Where-Object PowerState -eq 'PoweredOn')

# 一次性批量拉取全部开机虚拟机的计数器：把 N 次 Get-Stat 降为 1 次，
# 虚拟机数量大时这是性能差别最大的一处（原来是每台 VM 一次串行查询）。
$batchByVm = @{}
if ($poweredOnVms.Count -gt 0) {
    $batchStat = @(Get-Stat -Entity $poweredOnVms -Stat $vmStatNames -Start $perfStart -ErrorAction SilentlyContinue)
    foreach ($s in $batchStat) {
        if (-not $s.Entity) { continue }
        $name = $s.Entity.Name
        if (-not $batchByVm.ContainsKey($name)) { $batchByVm[$name] = @{ Bucket = @{}; Series = @{} } }
        $bag = $batchByVm[$name]
        if (-not $bag.Bucket.ContainsKey($s.MetricId)) {
            $bag.Bucket[$s.MetricId] = [System.Collections.Generic.List[double]]::new()
            $bag.Series[$s.MetricId] = [System.Collections.Generic.List[object]]::new()
        }
        $bag.Bucket[$s.MetricId].Add([double]$s.Value)
        $bag.Series[$s.MetricId].Add(@{ T = $s.Timestamp; V = [double]$s.Value })
    }
}

foreach ($v in $poweredOnVms) {
    if ($batchByVm.ContainsKey($v.Name)) {
        $vmPerfByName[$v.Name] = $batchByVm[$v.Name].Bucket
        $vmPerfSeries[$v.Name] = $batchByVm[$v.Name].Series
        continue
    }
    $bucket = @{}
    $series = @{}
    # 回退 1：逐计数器查询（容忍单个计数器缺失，适用于直连 ESXi 等批量查询不可用的场景）
    foreach ($stat in $vmStatNames) {
        try {
            $r = @(Get-Stat -Entity $v -Stat $stat -Start $perfStart -ErrorAction Stop)
            if ($r.Count -gt 0) {
                $bucket[$stat] = [System.Collections.Generic.List[double]]::new()
                $series[$stat] = [System.Collections.Generic.List[object]]::new()
                foreach ($s in $r) {
                    $bucket[$stat].Add([double]$s.Value)
                    $series[$stat].Add(@{ T = $s.Timestamp; V = [double]$s.Value })
                }
            }
        } catch {}
    }
    # 回退 2：Get-Stat 完全不可用（如直连 ESXi 的旧版 PowerCLI）时走原始 API
    if ($bucket.Count -eq 0) {
        try {
            $raw = Get-VmPerfRaw $v $perfStart
            if ($raw) { $bucket = $raw.Bucket; $series = $raw.Series }
        } catch {}
    }
    if ($bucket.Count -gt 0) {
        $vmPerfByName[$v.Name] = $bucket
        if ($series.Count -gt 0) { $vmPerfSeries[$v.Name] = $series }
    } else {
        $vmPerfErr[$v.Name] = '未取到任何性能计数器（该虚拟机未安装/未运行 VMware Tools 且宿主机级计数器不可用）'
    }
}

function Get-VmPerfValue {
    param([hashtable]$Perf, [string]$Stat, [string]$Agg)
    if (-not $Perf -or -not $Perf.ContainsKey($Stat)) { return $null }
    $vals = @($Perf[$Stat])
    if ($vals.Count -eq 0) { return $null }
    if ($Agg -eq 'avg') { return [math]::Round(($vals | Measure-Object -Average).Average, 1) }
    return [math]::Round(($vals | Measure-Object -Maximum).Maximum, 1)
}

$vmPerfRows = foreach ($v in $vms) {
    $conclusion = '正常'
    if ($v.PowerState -ne 'PoweredOn') {
        [PSCustomObject]@{
            '名称' = $v.Name; 'CPU平均%' = '-'; 'CPU峰值%' = '-'; 'CPU就绪(ms)' = '-'
            '内存平均%' = '-'; '气球内存(Balloon，KB)' = '-'; '磁盘最大延迟(ms)' = '-'
            '网络(KBps)' = '-'; '性能结论' = '关机，无性能数据'
        }
        continue
    }
    # 性能数据获取失败（常见于直连 ESXi）
    if (-not $vmPerfByName.ContainsKey($v.Name)) {
        $errMsg = if ($vmPerfErr.ContainsKey($v.Name)) { $vmPerfErr[$v.Name] } else { '未知原因' }
        [PSCustomObject]@{
            '名称' = $v.Name; 'CPU平均%' = '-'; 'CPU峰值%' = '-'; 'CPU就绪(ms)' = '-'
            '内存平均%' = '-'; '气球内存(Balloon，KB)' = '-'; '磁盘最大延迟(ms)' = '-'
            '网络(KBps)' = '-'; '性能结论' = "获取失败：$errMsg"
        }
        continue
    }
    $perf = $vmPerfByName[$v.Name]
    $cpuAvg  = Get-VmPerfValue $perf 'cpu.usage.average' 'avg'
    $cpuPeak = Get-VmPerfValue $perf 'cpu.usage.average' 'max'
    $readyAvg = Get-VmPerfValue $perf 'cpu.ready.summation' 'avg'
    $memAvg  = Get-VmPerfValue $perf 'mem.usage.average' 'avg'
    $balloonAvg = Get-VmPerfValue $perf 'mem.vmmemctl.average' 'avg'
    $latMax  = Get-VmPerfValue $perf 'disk.maxTotalLatency.latest' 'max'
    $netAvg  = Get-VmPerfValue $perf 'net.usage.average' 'avg'

    $issues = @()
    if ($null -ne $cpuAvg -and $cpuAvg -ge $CpuWarn) { $issues += "CPU 平均 $cpuAvg%"; Add-Finding '虚拟机' $v.Name "CPU 平均使用率 $cpuAvg% >= $CpuWarn%" '告警' '' 'VmPerf' }
    if ($null -ne $readyAvg -and $readyAvg -ge $ReadyWarnMs) { $issues += "CPU 就绪 ${readyAvg}ms"; Add-Finding '虚拟机' $v.Name "CPU 就绪时间平均 ${readyAvg}ms（存在 CPU 争用）" '告警' '' 'VmPerf' }
    if ($null -ne $memAvg -and $memAvg -ge $MemWarn) { $issues += "内存平均 $memAvg%"; Add-Finding '虚拟机' $v.Name "内存平均使用率 $memAvg% >= $MemWarn%" '告警' '' 'VmPerf' }
    if ($null -ne $balloonAvg -and $balloonAvg -ge $BalloonWarnKB) { $issues += "气球内存 ${balloonAvg}KB"; Add-Finding '虚拟机' $v.Name "存在气球内存平均 ${balloonAvg}KB（宿主机内存压力）" '告警' '' 'VmPerf' }
    if ($null -ne $latMax -and $latMax -ge $LatencyWarnMs) { $issues += "磁盘延迟峰值 ${latMax}ms"; Add-Finding '虚拟机' $v.Name "磁盘最大延迟峰值 ${latMax}ms" '告警' '' 'VmPerf' }
    if ($issues.Count -gt 0) { $conclusion = '警告：' + ($issues -join '；') }

    [PSCustomObject]@{
        '名称' = $v.Name; 'CPU平均%' = $cpuAvg; 'CPU峰值%' = $cpuPeak; 'CPU就绪(ms)' = $readyAvg
        '内存平均%' = $memAvg; '气球内存(Balloon，KB)' = $balloonAvg; '磁盘最大延迟(ms)' = $latMax
        '网络(KBps)' = $netAvg; '性能结论' = $conclusion
    }
}


# ==================== 5. 网络巡检 ====================
$vmkRows = [System.Collections.Generic.List[object]]::new()
$pnicRows = [System.Collections.Generic.List[object]]::new()
# 名称 -> 行 索引：后续大循环里按名称取行时不再用 Where-Object 线性扫描（O(n²)）
$vmRowByName = @{}
foreach ($r in $vmRows) { $vmRowByName[$r.'名称'] = $r }
$vmPerfRowByName = @{}
foreach ($r in $vmPerfRows) { $vmPerfRowByName[$r.'名称'] = $r }
$vmNamesByHost = @{}
foreach ($r in $vmRows) {
    $hostKey = [string]$r.'所在主机'
    if (-not $vmNamesByHost.ContainsKey($hostKey)) { $vmNamesByHost[$hostKey] = [System.Collections.Generic.List[string]]::new() }
    $vmNamesByHost[$hostKey].Add([string]$r.'名称')
}
foreach ($h in $hosts) {
    # 单台主机网络信息获取失败不应中断整次巡检（$ErrorActionPreference=Stop 下必须逐个兜住）
    try {
        foreach ($vmk in @(Get-VMHostNetworkAdapter -VMHost $h -VMKernel -ErrorAction Stop)) {
            $vmkRows.Add([PSCustomObject]@{
                '主机' = $h.Name; '端口组' = $vmk.PortGroupName
                'IP' = $vmk.IP; '服务' = ($vmk.ExtensionData.EnabledServices -join ',')
            })
        }
    } catch {
        $vmkRows.Add([PSCustomObject]@{ '主机' = $h.Name; '端口组' = '获取失败'; 'IP' = $_.Exception.Message; '服务' = '-' })
    }
    try {
        foreach ($pnic in @(Get-VMHostNetworkAdapter -VMHost $h -Physical -ErrorAction Stop)) {
            $pnicRows.Add([PSCustomObject]@{
                '主机' = $h.Name; '物理网卡' = $pnic.DeviceName
                '链路' = if ($pnic.ExtensionData.LinkSpeed) { 'Up (' + $pnic.ExtensionData.LinkSpeed + ')' } else { 'Down' }
                'MAC' = $pnic.Mac
            })
            if (-not $pnic.ExtensionData.LinkSpeed -and $pnic.ExtensionData.Spec.DistributedVirtualPort -eq $null) {
                # 仅提示，部分网卡可能本来就未接线
                Add-Finding '网络' "$($h.Name)/$($pnic.DeviceName)" '物理网卡链路 Down' '告警' '' 'NetTp'
            }
        }
    } catch {
        $pnicRows.Add([PSCustomObject]@{ '主机' = $h.Name; '物理网卡' = '获取失败'; '链路' = $_.Exception.Message; 'MAC' = '-' })
    }
}

# ==================== 5b. 集群巡检 ====================
# 覆盖巡检清单：集群内主机资源状态、集群内主机时间配置、集群 HA 状态、
# 集群网络端口组、集群共享存储 LUN、集群存储适配器、集群内虚拟机状态；
# 另外采集每台主机的存储设备（SCSI LUN）运行状态。
$clusterRows     = [System.Collections.Generic.List[object]]::new()  # 集群概览
$clusterHostRows = [System.Collections.Generic.List[object]]::new()  # 集群内主机资源状态
$clusterTimeRows = [System.Collections.Generic.List[object]]::new()  # 集群内主机时间配置
$clusterHaRows   = [System.Collections.Generic.List[object]]::new()  # 集群 HA / DRS 状态
$clusterNetRows  = [System.Collections.Generic.List[object]]::new()  # 集群网络端口组
$clusterLunRows  = [System.Collections.Generic.List[object]]::new()  # 集群共享存储 LUN
$clusterHbaRows  = [System.Collections.Generic.List[object]]::new()  # 集群存储适配器
$clusterVmRows   = [System.Collections.Generic.List[object]]::new()  # 集群内虚拟机状态
$storageDevRows  = [System.Collections.Generic.List[object]]::new()  # 主机存储设备（SCSI LUN）

# 主机名 -> 主机巡检行，供集群汇总复用 CPU/内存使用率
$hostRowMap = @{}
foreach ($r in $hostRows) { $hostRowMap[[string]$r.'主机名'] = $r }

$clusters = @()
try { $clusters = @(Get-Cluster -ErrorAction SilentlyContinue | Sort-Object Name) } catch {}

foreach ($cl in $clusters) {
    $ch = @(); $cds = @(); $cvm = @()
    try { $ch  = @(Get-VMHost -Location $cl -ErrorAction SilentlyContinue) } catch {}
    try { $cds = @(Get-Datastore -Location $cl -ErrorAction SilentlyContinue) } catch {}
    try { $cvm = @(Get-VM -Location $cl -ErrorAction SilentlyContinue) } catch {}

    $vmCountByHost = @{}
    foreach ($v in $cvm) {
        $hk = ''
        try { $hk = [string]$v.VMHost.Name } catch {}
        if ($hk) {
            if (-not $vmCountByHost.ContainsKey($hk)) { $vmCountByHost[$hk] = 0 }
            $vmCountByHost[$hk]++
        }
    }

    # ---- 集群资源汇总（CPU 核数 / 内存 / 使用率 / vCPU 超分比） ----
    $cpuVals = @(); $memVals = @(); $cores = 0; $memGB = 0.0
    foreach ($h in $ch) {
        $hr = $hostRowMap[[string]$h.Name]
        if ($hr) {
            if ($null -ne $hr.'CPU 使用率%' -and "$($hr.'CPU 使用率%')" -ne '-') { $cpuVals += [double]$hr.'CPU 使用率%' }
            if ($null -ne $hr.'内存使用率%' -and "$($hr.'内存使用率%')" -ne '-') { $memVals += [double]$hr.'内存使用率%' }
        }
        try { $cores += [int]$h.ExtensionData.Hardware.CpuInfo.NumCpuCores } catch {}
        try { $memGB += [double]$h.MemoryTotalGB } catch {}
    }
    $cpuAvgC = if ($cpuVals.Count -gt 0) { [math]::Round((($cpuVals | Measure-Object -Average).Average), 1) } else { $null }
    $memAvgC = if ($memVals.Count -gt 0) { [math]::Round((($memVals | Measure-Object -Average).Average), 1) } else { $null }
    $vcpu = 0
    foreach ($v in $cvm) { try { $vcpu += [int]$v.NumCpu } catch {} }
    $vcpuRatio = if ($cores -gt 0) { [math]::Round($vcpu / [double]$cores, 1) } else { $null }

    # ---- HA / DRS 配置 ----
    $das = $null; $drsCfg = $null
    try { $das = $cl.ExtensionData.Configuration.DasConfig } catch {}
    try { $drsCfg = $cl.ExtensionData.Configuration.DrsConfig } catch {}
    $haEnabled = if ($das) { [bool]$das.Enabled } else { [bool]$cl.HAEnabled }
    $drsEnabled = if ($drsCfg) { [bool]$drsCfg.Enabled } else { [bool]$cl.DrsEnabled }
    $hostMonitoring = '-'
    $admission = '-'
    $failover = '-'
    $isolation = '-'
    $drsLevel = '-'
    if ($das) {
        $hostMonitoring = switch ([string]$das.HostMonitoring) { 'enabled' { '已启用' } 'disabled' { '未启用' } default { if ($das.HostMonitoring) { [string]$das.HostMonitoring } else { '-' } } }
        $admission = if ($das.AdmissionControlEnabled) { '已启用' } else { '未启用' }
        $failover = if ([int]$das.FailoverLevel -gt 0) { "允许 $($das.FailoverLevel) 台故障" } else { '-' }
        try {
            if ($das.DefaultVmSettings -and $das.DefaultVmSettings.IsolationResponse) { $isolation = [string]$das.DefaultVmSettings.IsolationResponse }
        } catch {}
    }
    if ($drsCfg) {
        $drsLevel = switch ([string]$drsCfg.AutomationLevel) { 'fullyAutomated' { '全自动' } 'partiallyAutomated' { '半自动' } 'manual' { '手动' } default { if ($drsCfg.AutomationLevel) { [string]$drsCfg.AutomationLevel } else { '-' } } }
    }

    # ---- 集群内主机资源状态 ----
    $resLevel = '正常'
    $badConn = @($ch | Where-Object { $_.ConnectionState -ne 'Connected' })
    if ($ch.Count -eq 0) {
        $resLevel = '警告：集群内无主机'
    } elseif ($badConn.Count -gt 0) {
        $resLevel = '严重：存在未连接主机'
        Add-Finding '集群' $cl.Name ("集群内主机连接异常: " + (($badConn | ForEach-Object { "$($_.Name)($($_.ConnectionState))" }) -join ', ')) '严重' '' 'ClusterHostRes'
    }
    if ($null -ne $cpuAvgC -and $cpuAvgC -ge $CpuWarn) {
        if ($resLevel -eq '正常') { $resLevel = '警告：CPU 使用率偏高' }
        Add-Finding '集群' $cl.Name "集群平均 CPU 使用率 $cpuAvgC% >= $CpuWarn%" '告警' '' 'ClusterHostRes'
    }
    if ($null -ne $memAvgC -and $memAvgC -ge $MemWarn) {
        if ($resLevel -eq '正常') { $resLevel = '警告：内存使用率偏高' }
        Add-Finding '集群' $cl.Name "集群平均内存使用率 $memAvgC% >= $MemWarn%" '告警' '' 'ClusterHostRes'
    }
    if ($null -ne $vcpuRatio -and $vcpuRatio -gt 4) {
        if ($resLevel -eq '正常') { $resLevel = '警告：vCPU 超分比过高' }
        Add-Finding '集群' $cl.Name "vCPU 超分比 $($vcpuRatio):1 过高（建议 <= 4:1）" '告警' '' 'ClusterHostRes'
    }
    $sharedDs = @($cds | Where-Object { $_.ExtensionData.Summary.MultipleHostAccess })
    $clusterRows.Add([PSCustomObject]@{
        '集群' = $cl.Name
        '主机数' = "$(@($ch | Where-Object { $_.ConnectionState -eq 'Connected' }).Count)/$($ch.Count)"
        'CPU 核数' = $cores
        '内存(GB)' = [math]::Round($memGB, 1)
        'CPU 使用率%' = if ($null -ne $cpuAvgC) { $cpuAvgC } else { '-' }
        '内存使用率%' = if ($null -ne $memAvgC) { $memAvgC } else { '-' }
        'vCPU 超分比' = if ($null -ne $vcpuRatio) { "${vcpuRatio}:1" } else { '-' }
        '共享存储数' = $sharedDs.Count
        '虚拟机数' = $cvm.Count
        'HA' = if ($haEnabled) { '已启用' } else { '未启用' }
        'DRS' = if ($drsEnabled) { "已启用($drsLevel)" } else { '未启用' }
        '状态' = $resLevel
    })

    foreach ($h in $ch) {
        $hr = $hostRowMap[[string]$h.Name]
        $hCores = '-'; $hMem = '-'
        try { $hCores = [int]$h.ExtensionData.Hardware.CpuInfo.NumCpuCores } catch {}
        try { $hMem = [math]::Round([double]$h.MemoryTotalGB, 1) } catch {}
        $clusterHostRows.Add([PSCustomObject]@{
            '集群' = $cl.Name
            '主机' = $h.Name
            '连接状态' = $h.ConnectionState
            'CPU 核数' = $hCores
            '内存(GB)' = $hMem
            'CPU 使用率%' = if ($hr) { $hr.'CPU 使用率%' } else { '-' }
            '内存使用率%' = if ($hr) { $hr.'内存使用率%' } else { '-' }
            '虚拟机数' = if ($vmCountByHost.ContainsKey([string]$h.Name)) { $vmCountByHost[[string]$h.Name] } else { 0 }
        })
    }

    # ---- 集群内主机时间配置（NTP 一致性） ----
    $ntpSets = @{}
    foreach ($h in $ch) {
        $ntpServers = @(); $ntpRunning = '获取失败'
        try {
            $ntpServers = @(Get-VMHostNtpServer -VMHost $h -ErrorAction Stop)
            $ntpSvcX = Get-VMHostService -VMHost $h -ErrorAction SilentlyContinue | Where-Object Key -eq 'ntpd'
            $ntpRunning = if ($ntpSvcX.Running) { '运行中' } else { '已停止' }
        } catch {}
        $ntpKey = ($ntpServers -join ',')
        if ($ntpKey) { $ntpSets[$ntpKey] = $true }
        $timeOk = ($ntpRunning -eq '运行中') -and ($ntpServers.Count -gt 0)
        $clusterTimeRows.Add([PSCustomObject]@{
            '集群' = $cl.Name
            '主机' = $h.Name
            'NTP 服务器' = if ($ntpKey) { $ntpKey } else { '未配置' }
            'NTP 服务' = $ntpRunning
            '状态' = if ($timeOk) { '正常' } else { '警告：时间源未就绪' }
        })
    }
    if ($ch.Count -gt 1 -and $ntpSets.Count -gt 1) {
        Add-Finding '集群' $cl.Name "集群内主机 NTP 源不一致（存在 $($ntpSets.Count) 种配置）" '告警' '' 'ClusterHostTime'
    }

    # ---- 集群 HA 状态 ----
    $haStatus = '正常'
    if ($ch.Count -gt 1 -and -not $haEnabled) {
        $haStatus = '警告：多主机集群未启用 HA'
        Add-Finding '集群' $cl.Name '多主机集群未启用 vSphere HA' '告警' '' 'ClusterHA'
    } elseif ($haEnabled -and -not ($das -and $das.AdmissionControlEnabled)) {
        $haStatus = '警告：未启用准入控制'
        Add-Finding '集群' $cl.Name 'HA 已启用但未开启准入控制（资源不足时可能无法重启虚拟机）' '告警' '' 'ClusterHA'
    }
    $clusterHaRows.Add([PSCustomObject]@{
        '集群' = $cl.Name
        'HA 启用' = if ($haEnabled) { '是' } else { '否' }
        '主机监控' = $hostMonitoring
        '准入控制' = $admission
        '故障切换级别' = $failover
        '隔离响应' = $isolation
        'DRS 启用' = if ($drsEnabled) { '是' } else { '否' }
        'DRS 自动化级别' = $drsLevel
        '状态' = $haStatus
    })

    # ---- 集群网络端口组（覆盖主机数 / VLAN 一致性） ----
    $pgHosts = @{}; $pgVlan = @{}
    foreach ($h in $ch) {
        try {
            foreach ($pg in @(Get-VirtualPortGroup -VMHost $h -ErrorAction Stop)) {
                $pgName = [string]$pg.Name
                if (-not $pgHosts.ContainsKey($pgName)) { $pgHosts[$pgName] = @(); $pgVlan[$pgName] = @() }
                $pgHosts[$pgName] += $h.Name
                $pgVlan[$pgName] += [string]$pg.VLanId
            }
        } catch {}
    }
    foreach ($pgName in ($pgHosts.Keys | Sort-Object)) {
        $vl = @($pgVlan[$pgName] | Select-Object -Unique)
        $visible = @($pgHosts[$pgName]).Count
        $pgStatus = '正常'
        if ($vl.Count -gt 1) {
            $pgStatus = "警告：VLAN 不一致（$($vl -join '/')）"
            Add-Finding '集群' $cl.Name "端口组 $pgName 在集群各主机上 VLAN 不一致（$($vl -join '/')）" '严重' '' 'ClusterNet'
        } elseif ($visible -lt $ch.Count) {
            $pgStatus = "警告：仅 $visible/$($ch.Count) 台主机可见"
            Add-Finding '集群' $cl.Name "端口组 $pgName 未覆盖全部集群主机（$visible/$($ch.Count)）" '告警' '' 'ClusterNet'
        }
        $clusterNetRows.Add([PSCustomObject]@{
            '集群' = $cl.Name
            '端口组' = $pgName
            'VLAN' = ($vl -join '/')
            '可见主机数' = "$visible/$($ch.Count)"
            '状态' = $pgStatus
        })
    }
    foreach ($h in $ch) {
        try {
            foreach ($vs in @(Get-VirtualSwitch -VMHost $h -Standard -ErrorAction Stop)) {
                if (-not $vs.Nic -or @($vs.Nic).Count -eq 0) {
                    Add-Finding '集群' $cl.Name "标准交换机 $($vs.Name)（$($h.Name)）无物理上行链路" '告警' '' 'ClusterNet'
                }
            }
        } catch {}
    }

    # ---- 集群共享存储 LUN 状态 ----
    foreach ($d in $sharedDs) {
        $visHosts = 0
        try { $visHosts = @($d.ExtensionData.Host).Count } catch {}
        $dUsed = [math]::Round($d.CapacityGB - $d.FreeSpaceGB, 1)
        $dPct = if ($d.CapacityGB -gt 0) { [math]::Round($dUsed / $d.CapacityGB * 100, 1) } else { 0 }
        $lunStatus = '正常'
        if (-not $d.Accessible) {
            $lunStatus = '严重：不可访问'
            Add-Finding '集群' $cl.Name "共享存储 $($d.Name) 不可访问" '严重' '' 'ClusterLun'
        } elseif ($visHosts -lt $ch.Count) {
            $lunStatus = '警告：主机覆盖不足'
            Add-Finding '集群' $cl.Name "共享存储 $($d.Name) 仅 $visHosts/$($ch.Count) 台集群主机可见" '告警' '' 'ClusterLun'
        }
        $clusterLunRows.Add([PSCustomObject]@{
            '集群' = $cl.Name
            '数据存储' = $d.Name
            '类型' = $d.Type
            '容量(GB)' = [math]::Round($d.CapacityGB, 1)
            '使用率%' = $dPct
            '可见主机数' = "$visHosts/$($ch.Count)"
            '可访问' = $d.Accessible
            '状态' = $lunStatus
        })
    }

    # ---- 集群存储适配器状态 ----
    foreach ($h in $ch) {
        try {
            foreach ($hba in @(Get-VMHostHba -VMHost $h -ErrorAction Stop)) {
                $hbaStatus = [string]$hba.Status
                $hbaConcl = if ($hbaStatus -match '(?i)online') { '正常' } else { "严重：状态 $hbaStatus" }
                if ($hbaConcl -ne '正常') {
                    Add-Finding '集群' $cl.Name "存储适配器 $($hba.Device)（$($h.Name)）状态 $hbaStatus" '严重' '' 'ClusterHba'
                }
                $clusterHbaRows.Add([PSCustomObject]@{
                    '集群' = $cl.Name
                    '主机' = $h.Name
                    '适配器' = $hba.Device
                    '类型' = $hba.Type
                    '状态' = $hbaStatus
                    '结论' = $hbaConcl
                })
            }
        } catch {}
    }

    # ---- 集群内虚拟机状态 ----
    $vmConnBad = @(); $vmToolsBad = 0; $vmSnap = 0; $vmOff = 0
    foreach ($v in $cvm) {
        $cs = ''
        try { $cs = [string]$v.ExtensionData.Runtime.ConnectionState } catch {}
        if ($cs -and $cs -ne 'connected') { $vmConnBad += "$($v.Name)($cs)" }
        if ($v.PowerState -ne 'PoweredOn') { $vmOff++ }
        $vr = $vmRowByName[[string]$v.Name]
        if ($v.PowerState -eq 'PoweredOn' -and $vr -and $vr.'VMware Tools' -ne 'toolsOk') { $vmToolsBad++ }
        if ($vr -and [int]$vr.'快照数' -gt 0) { $vmSnap++ }
    }
    if ($vmConnBad.Count -gt 0) {
        Add-Finding '集群' $cl.Name ("集群内虚拟机连接异常: " + ($vmConnBad -join ', ')) '严重' '' 'ClusterVm'
    }
    $clusterVmRows.Add([PSCustomObject]@{
        '集群' = $cl.Name
        '虚拟机数' = $cvm.Count
        '开机' = $cvm.Count - $vmOff
        '关机' = $vmOff
        'Tools 异常' = $vmToolsBad
        '有快照' = $vmSnap
        '连接异常' = $vmConnBad.Count
        '状态' = if ($vmConnBad.Count -gt 0) { '严重：存在无法访问的虚拟机' } elseif ($vmToolsBad -gt 0 -or $vmSnap -gt 0) { '警告：部分虚拟机需优化' } else { '正常' }
    })
}

# ---- 主机存储设备（SCSI LUN）运行状态（对应"存储设备状态"巡检项） ----
foreach ($h in $hosts) {
    try {
        foreach ($lun in @(Get-ScsiLun -VMHost $h -ErrorAction Stop)) {
            if ([string]$lun.LunType -eq 'cdrom') { continue }
            $opState = ''
            try { $opState = [string]$lun.ExtensionData.OperationalState } catch {}
            if (-not $opState) { $opState = [string]$lun.State }
            $lunConcl = '正常'
            if ($opState -and $opState -notmatch '(?i)^(ok|normal)$') {
                $lunConcl = "严重：$opState"
                Add-Finding '主机' $h.Name "存储设备 $($lun.CanonicalName) 运行状态异常（$opState）" '严重' '' 'StorageDevice'
            }
            $storageDevRows.Add([PSCustomObject]@{
                '主机' = $h.Name
                '设备' = $lun.CanonicalName
                '名称' = $lun.Name
                '类型' = $lun.LunType
                '容量(GB)' = if ($null -ne $lun.CapacityGB) { [math]::Round([double]$lun.CapacityGB, 1) } else { '-' }
                '运行状态' = $opState
                '多路径策略' = $lun.MultipathPolicy
                '本地/共享' = if ($lun.IsLocal) { '本地' } else { '共享' }
                '状态' = $lunConcl
            })
        }
    } catch {}
}

# ==================== 6. ESXi 主机日志分析 ====================
$logRows = [System.Collections.Generic.List[object]]::new()
# Min：该模式在单个日志里至少要命中多少条才登记为问题。
# 通用 error/failed 噪音极大，阈值调高，避免报告被"一般错误"淹没、把巡检结论带偏。
$logPatterns = @(
    @{ Name = '硬件/CPU 硬件错误(MCA/MCE)'; Regex = 'MCA|MCE|Machine Check|NMI:';                       Sev = '严重'; Min = 1
       Advice = '属于硬件级故障：立即登录服务器管理口（iLO/iDRAC/iBMC）查看硬件日志定位故障部件；检查机房温度与 CPU 散热；偶发可观察，频繁出现必须联系厂商报修，MCE 反复出现常预示 CPU/主板/内存即将失效，建议在维护窗口更换硬件。' }
    @{ Name = '内存 ECC 不可纠正错误';     Regex = 'ECC.*[Uu]ncorrect|Uncorrectable';                   Sev = '严重'; Min = 1
       Advice = '不可纠正 ECC 错误 = 内存颗粒物理损坏：在服务器管理口日志中查 DIMM 槽位编号，更换故障内存条；更换后运行内存诊断（ESXi: RunMemTest 或厂商工具）验证；多根内存报错时逐根排查。' }
    @{ Name = '存储路径故障/设备丢失';     Regex = 'Path (is )?[Dd]own|All Paths Down|APD|PDL|permanent device loss|reservation conflict'; Sev = '严重'; Min = 1
       Advice = '先确认是否单一链路抖动还是持续故障：检查 FC/iSCSI 交换机端口、光模块、线缆；在 vCenter 存储适配器里确认路径是否恢复；APD/PDL 反复出现需检查阵列 LUN 状态、多路径策略（NMP/ PSP）及 HBA 超时设置（与阵列厂商建议值对齐）。' }
    @{ Name = '网络链路中断';               Regex = 'Link is Down|lost network connectivity';             Sev = '告警'; Min = 1
       Advice = '检查网卡接线、对端交换机端口状态/光模块；确认链路聚合（LACP）配置一致；若该网卡承载管理或 VMkernel 流量，确认有冗余链路且已切换到正常网卡，避免单点。' }
    @{ Name = '一般错误/失败';             Regex = '\berror\b|\bfailed\b';                                Sev = '告警'; Min = [math]::Max(10, $LogPatternMin)
       Advice = '按报错时间点前后文定位具体服务（hostd/vpxa/vpxd）；偶发可观察，持续出现需在 VMware 知识库按报错关键字搜索或收集日志提交 SR。' }
)

# 只取日志尾部：通过 DiagnosticManager.BrowseDiagnosticLog 让 ESXi 在服务端截取，
# 避免 Get-Log 把整个 vmkernel.log（常达数百 MB）拉到本地后再丢弃。
function Get-EsxLogTail {
    param($DiagView, [string]$Key, [int]$MaxLines = 2000)
    $head = $DiagView.BrowseDiagnosticLog($Key, 0, 1)
    if (-not $head) { return @() }
    $total = [int]$head.LineEnd
    $start = [math]::Max(0, $total - $MaxLines)
    $tail = $DiagView.BrowseDiagnosticLog($Key, $start, $MaxLines)
    if (-not $tail -or -not $tail.LineText) { return @() }
    return @($tail.LineText)
}

foreach ($h in $hosts) {
    # 动态枚举主机上真实存在的日志（避免 key 名称写死导致全部失败）
    $keys = @()
    $enumErr = ''
    $diag = $null
    try {
        $diagMoRef = $h.ExtensionData.ConfigManager.DiagnosticManager
        if ($null -eq $diagMoRef) { throw '主机的 ConfigManager.DiagnosticManager 为空（直连 ESXi 时常见，将按常见日志名回退）' }
        $diag = Get-View -Id $diagMoRef -ErrorAction Stop
        $keys = @($diag.LogDescriptor | ForEach-Object { $_.Key })
    } catch {
        $enumErr = $_.Exception.Message
        if ($enumErr.Length -gt 150) { $enumErr = $enumErr.Substring(0, 150) + '...' }
        # 静默处理：枚举失败时按常见日志名回退，属于预期行为（直连 ESXi 常见）
    }
    # 优先分析有代表性的系统日志，避免一次拉取过多
    $analyzeKeys = @($keys | Where-Object { $_ -match '(?i)vmkernel|hostd|vpxa|syslog|vmkwarning' })
    if ($analyzeKeys.Count -eq 0) { $analyzeKeys = @($keys | Select-Object -First 4) }
    if ($analyzeKeys.Count -eq 0) {
        # 枚举失败时回退到常见日志名逐个尝试，让报告能看到每个 key 的真实报错
        $analyzeKeys = @('vmkernel', 'hostd', 'vpxa', 'syslog.log', 'vmkwarning.log')
        $enumErr = "日志枚举失败($enumErr)；已回退按常见日志名逐个尝试"
    }
    foreach ($key in $analyzeKeys) {
        try {
            # 优先服务端截取尾部；DiagnosticManager 不可用时回退 Get-Log（代价是全量下载）
            if ($diag) {
                $entries = @(Get-EsxLogTail -DiagView $diag -Key $key -MaxLines $LogMaxLines)
            } else {
                $logObj = Get-Log -VMHost $h -Key $key -ErrorAction Stop
                $entries = @($logObj.Entries | Select-Object -Last $LogMaxLines)
            }
            if ($entries.Count -eq 0) {
                $logRows.Add([PSCustomObject]@{
                    '主机' = $h.Name; '日志' = $key
                    '分析行数' = 0; '错误数' = 0; '警告数' = 0
                    '关键发现' = '日志为空'
                    '处理建议' = '-'
                })
                continue
            }
            $eCount = @($entries | Where-Object { $_ -match '(?i)\berror\b' }).Count
            $wCount = @($entries | Where-Object { $_ -match '(?i)\bwarning\b' }).Count
            $hits = @()
            $advices = @()
            foreach ($p in $logPatterns) {
                # 排除 hostd 中常见的 info 级噪音消息，避免误报
                $m = @($entries | Where-Object { $_ -match $p.Regex -and $_ -notmatch 'New error before the previous is handled' })
                if ($m.Count -ge [int]$p.Min) {
                    $sample = ($m | Select-Object -First 2) -join ' || '
                    if ($sample.Length -gt 300) { $sample = $sample.Substring(0, 300) + '...' }
                    $hits += "$($p.Name) x$($m.Count)"
                    if ($p.Advice -and $advices -notcontains $p.Advice) { $advices += $p.Advice }
                    Add-Finding '日志' "$($h.Name)/$key" ("{0} 匹配 {1} 条（{2}），示例: {3}" -f $key, $m.Count, $p.Name, $sample) $p.Sev $p.Advice
                }
            }
            $logRows.Add([PSCustomObject]@{
                '主机' = $h.Name; '日志' = $key
                '分析行数' = $entries.Count; '错误数' = $eCount; '警告数' = $wCount
                '关键发现' = if ($hits) { $hits -join '; ' } else { '未发现明显异常' }
                '处理建议' = if ($advices) { $advices -join '；' } else { '-' }
            })
        } catch {
            $msg = $_.Exception.Message
            if ($msg -match 'not found') {
                # 主机上不存在该日志文件，不算失败
                $logRows.Add([PSCustomObject]@{
                    '主机' = $h.Name; '日志' = $key
                    '分析行数' = 0; '错误数' = '-'; '警告数' = '-'
                    '关键发现' = '该主机无此日志（跳过）'
                    '处理建议' = '-'
                })
                continue
            }
            if ($msg.Length -gt 200) { $msg = $msg.Substring(0, 200) + '...' }
            if ($enumErr -and $enumErr -notmatch '^日志枚举失败') { $msg += " [枚举报错: $enumErr]" }
            $logRows.Add([PSCustomObject]@{
                '主机' = $h.Name; '日志' = $key
                '分析行数' = 0; '错误数' = '-'; '警告数' = '-'
                '关键发现' = "日志获取失败：$msg"
                '处理建议' = '-'
            })
        }
    }
}

# ==================== 7. vCenter 性能 ====================
$vcRows = @()
$vcDiskRows = @()   # 虚拟磁盘 ↔ 挂载点对应表（仅定位到 vCenter VM 时填充）
$vcVM = $null       # 未定位到 vCenter 虚拟机时保持为空，后续页面据此判断
$vcPerfSeries = @{}
$isVC = $false
# 用 API 判断（旧版 PowerCLI 可能没有 Get-ServiceInstance cmdlet）
try {
    $svcView = Get-View ServiceInstance -Server $vCenter -ErrorAction Stop
    $isVC = ($svcView.Content.About.ApiType -eq 'VirtualCenter')
} catch { $isVC = $false }

if (-not $isVC) {
    $vcRows += [PSCustomObject]@{ '指标' = '-'; '数值' = '-'; '说明' = '当前为独立 ESXi 直连，无 vCenter 性能数据' }
} else {
    $vcVM = $null
    try {
        $vcNameShort = ($vCenter -split '\.')[0]
        $vcVM = Get-VM -ErrorAction Stop | Where-Object {
            ($_.Guest.HostName -and ($_.Guest.HostName -split '\.')[0] -eq $vcNameShort) -or
            $_.Name -match '(?i)vCenter|vCSA'
        } | Select-Object -First 1
    } catch {}
    if (-not $vcVM) {
        $vcRows += [PSCustomObject]@{ '指标' = '-'; '数值' = '-'; '说明' = '未能定位 vCenter Server 虚拟机（按名称/Guest 主机名匹配），跳过性能采集' }
    } else {
        $vcStat = @{}
        $vcPerfSeries = @{}
        foreach ($s in @('cpu.usage.average', 'mem.usage.average', 'disk.maxTotalLatency.latest')) {
            try {
                $arr = @(Get-Stat -Entity $vcVM -Stat $s -Start $perfStart -ErrorAction Stop)
                if ($arr.Count -gt 0) {
                    $vcStat[$s] = [math]::Round(($arr | Measure-Object -Property Value -Average).Average, 1)
                    $vcPerfSeries[$s] = @($arr | ForEach-Object { @{ T = $_.Timestamp; V = [double]$_.Value } })
                } else {
                    $vcStat[$s] = '获取失败'
                }
            } catch { $vcStat[$s] = '获取失败' }
        }
        $vcRows += [PSCustomObject]@{ '指标' = 'vCenter 虚拟机'; '数值' = $vcVM.Name; '说明' = "电源状态: $($vcVM.PowerState) / 所在主机: $($vcVM.VMHost.Name)" }
        $vcRows += [PSCustomObject]@{ '指标' = 'CPU 使用率%';   '数值' = $vcStat['cpu.usage.average']; '说明' = "近 $PerfDays 天平均 / 阈值 $CpuWarn%" }
        $vcRows += [PSCustomObject]@{ '指标' = '内存使用率%';   '数值' = $vcStat['mem.usage.average']; '说明' = "近 $PerfDays 天平均 / 阈值 $MemWarn%" }
        $vcRows += [PSCustomObject]@{ '指标' = '磁盘最大延迟(ms)'; '数值' = $vcStat['disk.maxTotalLatency.latest']; '说明' = "近 $PerfDays 天平均 / >= $LatencyWarnMs ms 需关注存储性能" }
        # 虚拟磁盘 ↔ 挂载点一一对应表
        # 挂载点以官方布局表为准（确定性）；客户机分区使用率只在“容量唯一匹配”时才补充，
        # 多个分区容量相同（VCSA 的 /storage/* 常见 10GB/25GB 同容量）时留 '-'
        # —— 宁可留空也不猜，避免把使用率挂到错误的挂载点上。
        $vcDiskRows = @()
        $vcsaMountMap = [ordered]@{
            1 = '/';            2 = '/tmp';             3 = '/var/log';       4 = '/var/log/audit'
            5 = '/storage/core'; 6 = '/storage/log';     7 = '/storage/db';    8 = '/storage/dblog'
            9 = '/storage/seat'; 10 = '/storage/netdump'; 11 = '/storage/autodeploy'
            12 = '/storage/invsvc'; 13 = '/storage/updatemgr'
        }
        try {
            $hds = @(Get-HardDisk -VM $vcVM -ErrorAction Stop | Sort-Object { [int]($_.Name -replace '\D', '') })
            $gDisks = @(Get-GuestDiskInfo $vcVM | Where-Object { $_.CapacityGB -gt 0 })
            $usedGd = @{}
            foreach ($hd in $hds) {
                $diskNo = [int]($hd.Name -replace '\D', '')
                # 挂载点以官方布局表为准（VCSA 磁盘编号是固定规范）
                $mount = if ($vcsaMountMap.Contains($diskNo)) { $vcsaMountMap[$diskNo] } else { '未知' }
                # 客户机分区使用率：只有“容量唯一命中”才配对。
                # 若有第二个候选分区与最优候选的容量差也在容差内，说明该容量不唯一
                # （VCSA 多块 /storage/* 容量相同），此时不配对，避免把使用率挂错挂载点。
                $gd = $null; $bestDiff = 9999; $bestIdx = -1; $secondDiff = 9999
                for ($i = 0; $i -lt $gDisks.Count; $i++) {
                    if ($usedGd.ContainsKey($i)) { continue }
                    $d = [math]::Abs($gDisks[$i].CapacityGB - $hd.CapacityGB)
                    if ($d -lt $bestDiff) { $secondDiff = $bestDiff; $bestDiff = $d; $bestIdx = $i }
                    elseif ($d -lt $secondDiff) { $secondDiff = $d }
                }
                $unique = ($bestIdx -ge 0) -and ($bestDiff -le $DiskMatchToleranceGB) -and ($secondDiff -gt $DiskMatchToleranceGB)
                if ($unique) {
                    $gd = $gDisks[$bestIdx]; $usedGd[$bestIdx] = $true
                }
                $vmdkOut = $hd.Filename
                if ($vmdkOut.Length -gt 60) { $vmdkOut = '...' + $vmdkOut.Substring($vmdkOut.Length - 60) }
                if ($gd) {
                    $gCap = [math]::Round($gd.CapacityGB, 1)
                    $gFree = [math]::Round($gd.FreeSpaceGB, 1)
                    $usedPct = [math]::Round(($gCap - $gFree) / $gCap * 100, 1)
                    $fs = ''
                    if ($gd.PSObject.Properties['FileSystem'] -and $gd.FileSystem) { $fs = [string]$gd.FileSystem }
                    $vcDiskRows += [PSCustomObject]@{
                        '虚拟磁盘' = $hd.Name
                        '挂载点'   = $mount
                        '容量(GB)' = [math]::Round($hd.CapacityGB, 1)
                        '使用率%'  = $usedPct
                        '已用(GB)' = [math]::Round($gCap - $gFree, 1)
                        '可用(GB)' = $gFree
                        '文件系统' = $fs
                        'VMDK 文件' = $vmdkOut
                    }
                    # 归入“数据存储”类别，巡检矩阵的存储项才能识别（原先记成 vCenter 类别，矩阵判定不到）
                    if ($usedPct -ge $DsCrit) {
                        Add-Finding '数据存储' $vcVM.Name "vCenter 挂载点 $mount ($($hd.Name)) 使用率 $usedPct% >= $DsCrit%" '严重'
                    } elseif ($usedPct -ge $DsWarn) {
                        Add-Finding '数据存储' $vcVM.Name "vCenter 挂载点 $mount ($($hd.Name)) 使用率 $usedPct% >= $DsWarn%" '告警'
                    }
                } else {
                    $vcDiskRows += [PSCustomObject]@{
                        '虚拟磁盘' = $hd.Name
                        '挂载点'   = $mount
                        '容量(GB)' = [math]::Round($hd.CapacityGB, 1)
                        '使用率%'  = '-'; '已用(GB)' = '-'; '可用(GB)' = '-'
                        '文件系统' = '-'; 'VMDK 文件' = $vmdkOut
                    }
                }
            }
        } catch {
            $vcRows += [PSCustomObject]@{ '指标' = '磁盘对应表'; '数值' = '-'; '说明' = "构建失败：$($_.Exception.Message)" }
        }
        # VMDK 整体占用（明细见磁盘对应表）
        try {
            $vcRows += [PSCustomObject]@{
                '指标' = 'VMDK 已用空间'
                '数值' = "$([math]::Round($vcVM.UsedSpaceGB, 1)) GB"
                '说明' = "置备空间 $([math]::Round($vcVM.ProvisionedSpaceGB, 1)) GB（逐盘明细见下方 7.1 对应表）"
            }
        } catch {}
        if ($vcStat['cpu.usage.average'] -is [double] -and $vcStat['cpu.usage.average'] -ge $CpuWarn) {
            Add-Finding 'vCenter' $vcVM.Name "vCenter CPU 使用率 $($vcStat['cpu.usage.average'])% >= $CpuWarn%" '告警' '' 'Cpu'
        }
        if ($vcStat['mem.usage.average'] -is [double] -and $vcStat['mem.usage.average'] -ge $MemWarn) {
            Add-Finding 'vCenter' $vcVM.Name "vCenter 内存使用率 $($vcStat['mem.usage.average'])% >= $MemWarn%" '告警' '' 'Mem'
        }
        if ($vcStat['disk.maxTotalLatency.latest'] -is [double] -and $vcStat['disk.maxTotalLatency.latest'] -ge $LatencyWarnMs) {
            Add-Finding 'vCenter' $vcVM.Name "vCenter 磁盘最大延迟 $($vcStat['disk.maxTotalLatency.latest'])ms" '告警' '' 'DiskLatency'
        }
    }
}

# ==================== 8. 证书有效期检查 ====================
function Get-EndpointCert {
    param([string]$HostName)
    $result = $null
    try {
        $tcp = New-Object Net.Sockets.TcpClient
        $tcp.Connect($HostName, 443)
        $ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false, { param($s, $c, $ch, $e) $true })
        $ssl.AuthenticateAsClient($HostName)
        $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
        $tcp.Close()
        $days = [math]::Floor(($cert.NotAfter - (Get-Date)).TotalDays)
        $result = [PSCustomObject]@{ NotAfter = $cert.NotAfter; Days = $days }
    } catch {}
    return $result
}

$certRows = [System.Collections.Generic.List[object]]::new()
# vCenter / ESXi 入口证书
$c = Get-EndpointCert $vCenter
if ($c) {
    $status = if ($c.Days -lt 0) { '严重：已过期' } elseif ($c.Days -le $CertWarnDays) { "警告：不足 $CertWarnDays 天" } else { '正常' }
    if ($c.Days -lt 0) { Add-Finding '证书' $vCenter "证书已于 $($c.NotAfter.ToString('yyyy-MM-dd')) 过期" '严重' }
    elseif ($c.Days -le $CertWarnDays) { Add-Finding '证书' $vCenter "证书将于 $($c.NotAfter.ToString('yyyy-MM-dd')) 到期（剩余 $($c.Days) 天）" '告警' }
    $certRows.Add([PSCustomObject]@{ '对象' = $vCenter; '类型' = '入口证书(SSL)'; '到期时间' = $c.NotAfter.ToString('yyyy-MM-dd'); '剩余天数' = $c.Days; '状态' = $status })
} else {
    $certRows.Add([PSCustomObject]@{ '对象' = $vCenter; '类型' = '入口证书(SSL)'; '到期时间' = '-'; '剩余天数' = '-'; '状态' = '获取失败' })
}
# ESXi 主机证书
foreach ($h in $hosts) {
    $hc = Get-EndpointCert $h.Name
    if ($hc) {
        $status = if ($hc.Days -lt 0) { '严重：已过期' } elseif ($hc.Days -le $CertWarnDays) { "警告：不足 $CertWarnDays 天" } else { '正常' }
        if ($hc.Days -lt 0) { Add-Finding '证书' $h.Name "证书已过期（$($hc.NotAfter.ToString('yyyy-MM-dd'))）" '严重' }
        elseif ($hc.Days -le $CertWarnDays) { Add-Finding '证书' $h.Name "证书剩余 $($hc.Days) 天到期" '告警' }
        $certRows.Add([PSCustomObject]@{ '对象' = $h.Name; '类型' = 'ESXi 主机证书'; '到期时间' = $hc.NotAfter.ToString('yyyy-MM-dd'); '剩余天数' = $hc.Days; '状态' = $status })
    } else {
        $certRows.Add([PSCustomObject]@{ '对象' = $h.Name; '类型' = 'ESXi 主机证书'; '到期时间' = '-'; '剩余天数' = '-'; '状态' = '获取失败' })
    }
}

# ==================== 9. 告警与事件 ====================
$alarmRows = [System.Collections.Generic.List[object]]::new()
try {
    $triggered = Get-View -ViewType AlarmState -ErrorAction SilentlyContinue |
        Where-Object { $_.OverallStatus -in @('red','yellow') }
    foreach ($a in $triggered) {
        $alarmRows.Add([PSCustomObject]@{
            '触发时间' = $a.Time.ToString('yyyy-MM-dd HH:mm:ss')
            '级别' = if ($a.OverallStatus -eq 'red') { '严重' } else { '告警' }
            '对象' = $a.Entity.Name
            '告警名称' = $a.Alarm.Name
        })
        if ($a.OverallStatus -eq 'red') {
            Add-Finding '告警' $a.Entity.Name $a.Alarm.Name '严重'
        } else {
            Add-Finding '告警' $a.Entity.Name $a.Alarm.Name '告警'
        }
    }
} catch {}

$eventRows = [System.Collections.Generic.List[object]]::new()
try {
    $since = $startTime.AddDays(-$Days)
    $events = Get-VIEvent -Start $since -ErrorAction SilentlyContinue |
        Where-Object { $_.FullFormattedMessage -and $_.Severity -in @('error','warning') } |
        Sort-Object CreatedTime -Descending | Select-Object -First $EventMax
    foreach ($e in $events) {
        $eventRows.Add([PSCustomObject]@{
            '时间' = $e.CreatedTime.ToString('yyyy-MM-dd HH:mm:ss')
            '级别' = $e.Severity
            '对象' = if ($e.Vm) { $e.Vm.Name } else { $e.Host.Name }
            '事件' = $e.FullFormattedMessage
        })
    }
} catch {}

# ==================== 9b. 报警转发配置（已转发的报警） ====================
# 列出全部告警定义的报警动作（邮件 / SNMP Trap / 脚本等），并对"已触发但未配置转发"的告警登记问题，
# 避免红色告警只停留在 vCenter 页面、没人收到通知。
$alarmFwdRows = [System.Collections.Generic.List[object]]::new()
$alarmActionMap = @{}
try {
    foreach ($ad in @(Get-AlarmDefinition -ErrorAction SilentlyContinue)) {
        $acts = @()
        try { $acts = @(Get-AlarmAction -AlarmDefinition $ad -ErrorAction SilentlyContinue) } catch {}
        $types = @($acts | ForEach-Object { [string]$_.ActionType } | Where-Object { $_ } | Select-Object -Unique)
        $targets = @()
        foreach ($a in $acts) {
            try { if ($a.To) { $targets += @($a.To) } } catch {}
        }
        $alarmActionMap[[string]$ad.Name] = $types
        $alarmFwdRows.Add([PSCustomObject]@{
            '告警名称' = $ad.Name
            '告警状态' = if ($ad.Enabled) { '启用' } else { '停用' }
            '转发方式' = if ($types.Count -gt 0) { $types -join ', ' } else { '未配置' }
            '接收对象' = if ($targets.Count -gt 0) { (@($targets | Select-Object -Unique) -join '; ') } else { '-' }
        })
    }
} catch {}
if ($alarmFwdRows.Count -gt 0) {
    foreach ($a in $alarmRows) {
        $an = [string]$a.'告警名称'
        $types = $alarmActionMap[$an]
        if (-not $types -or @($types).Count -eq 0) {
            # 对象用 vCenter 地址（不是触发告警的实体名）：该问题属于"报警转发配置"，
            # 归到 vCenter 设备，否则矩阵「已转发的报警」列会被误判为通过。
            Add-Finding '告警转发' $vCenter ("活动告警「$an」（对象 $($a.'对象')）未配置转发动作（无法通知运维）") '告警' '' 'AlarmFwd'
        }
    }
}

# ==================== 4c. 单机明细（每台虚拟机一个章节） ====================
# 在所有数据采集完成后生成，保证告警/事件发现也能归入对应虚拟机
$vmDetailHtml = @{}
$vmDetailRows = @{}    # 新增：保留每台 VM 的明细行，供独立页面复用
$vmIdx = 0
foreach ($v in $vms) {
    $vmIdx++
    $base = $vmRowByName[$v.Name]
    $perf = $vmPerfRowByName[$v.Name]
    $rows = @()

    # 基本信息
    if ($base) {
        $rows += [PSCustomObject]@{ '项目' = '电源状态'; '内容' = $base.'电源状态' }
        $rows += [PSCustomObject]@{ '项目' = '所在主机'; '内容' = $base.'所在主机' }
        $rows += [PSCustomObject]@{ '项目' = '配置'; '内容' = "CPU $($base.CPU) 核 / 内存 $($base.'内存(MB)') MB" }
        if ($base.'磁盘占用%' -eq '-') {
            $rows += [PSCustomObject]@{ '项目' = '客户机磁盘占用'; '内容' = '未上报（需 VMware Tools 运行并采集客户机磁盘信息）' }
        } else {
            $rows += [PSCustomObject]@{ '项目' = '客户机磁盘占用'; '内容' = "$($base.'磁盘占用%')%" }
        }
        $rows += [PSCustomObject]@{ '项目' = '操作系统'; '内容' = $base.'操作系统' }
        $rows += [PSCustomObject]@{ '项目' = 'VMware Tools'; '内容' = $base.'VMware Tools' }
    }
    # IP 地址
    try {
        $ips = @($v.Guest.IPAddress)
        if ($ips.Count -gt 0) { $rows += [PSCustomObject]@{ '项目' = 'IP 地址'; '内容' = ($ips -join ', ') } }
    } catch {}
    # 虚拟磁盘清单
    try {
        foreach ($hd in @(Get-HardDisk -VM $v -ErrorAction SilentlyContinue)) {
            $rows += [PSCustomObject]@{
                '项目' = "虚拟磁盘 $($hd.Name)"
                '内容' = "$([math]::Round($hd.CapacityGB, 1)) GB / 模式: $($hd.Persistence) / 文件: $($hd.Filename)"
            }
        }
    } catch {}
    # 网卡清单
    try {
        $nicIdx = 0
        foreach ($nic in @(Get-NetworkAdapter -VM $v -ErrorAction SilentlyContinue)) {
            $nicIdx++
            $rows += [PSCustomObject]@{
                '项目' = "网卡 $nicIdx"
                '内容' = "$($nic.Type) / 网络: $($nic.NetworkName) / 连接: $($nic.ConnectionState.Connected)"
            }
        }
    } catch {}
    # 快照明细
    try {
        $snaps = @($v | Get-Snapshot -ErrorAction SilentlyContinue)
        if ($snaps.Count -gt 0) {
            foreach ($s in $snaps) {
                $rows += [PSCustomObject]@{
                    '项目' = "快照 $($s.Name)"
                    '内容' = "创建: $($s.Created.ToString('yyyy-MM-dd HH:mm')) / 描述: $($s.Description)"
                }
            }
        }
    } catch {}
    # 性能数据（有实际采集值时展示，无论结论是否正常）
    if ($perf -and $perf.'CPU平均%' -ne '-') {
        $rows += [PSCustomObject]@{ '项目' = 'CPU 平均/峰值'; '内容' = "$($perf.'CPU平均%')% / $($perf.'CPU峰值%')%" }
        $rows += [PSCustomObject]@{ '项目' = 'CPU 就绪时间'; '内容' = "$($perf.'CPU就绪(ms)') ms" }
        $rows += [PSCustomObject]@{ '项目' = '内存平均'; '内容' = "$($perf.'内存平均%')%" }
        $rows += [PSCustomObject]@{ '项目' = '气球内存（Balloon）'; '内容' = "$($perf.'气球内存(Balloon，KB)') KB（宿主机内存不足时气球驱动占用的内存）" }
        $rows += [PSCustomObject]@{ '项目' = '磁盘最大延迟'; '内容' = "$($perf.'磁盘最大延迟(ms)') ms" }
        $rows += [PSCustomObject]@{ '项目' = '网络吞吐'; '内容' = "$($perf.'网络(KBps)') KBps" }
    }
    if ($perf) { $rows += [PSCustomObject]@{ '项目' = '性能结论'; '内容' = $perf.'性能结论' } }

    # 性能曲线已集中到独立页面 data/perf/index.html（左侧导航"性能曲线"）

    # 该虚拟机相关的全部发现（Tools、快照、性能、告警等）
    $vmFindings = @($script:Findings | Where-Object { $_.'对象' -eq $v.Name })
    if ($vmFindings.Count -gt 0) {
        foreach ($f in $vmFindings) {
            $rows += [PSCustomObject]@{ '项目' = "发现 [$($f.'级别')]"; '内容' = "[$($f.'类别')] $($f.'问题')" }
        }
    } else {
        $rows += [PSCustomObject]@{ '项目' = '发现'; '内容' = '无异常' }
    }

    $vmDetailHtml[$v.Name] = "<h3>虚拟机明细：$($v.Name)</h3>" + (New-Table -Data $rows -Columns @('项目', '内容'))
    $vmDetailRows[$v.Name] = $rows   # 新增：保存原始行，供独立页面复用
}

# ==================== 4d. 虚拟机明细独立页面（一级导航） ====================
# 为每台虚拟机生成 data/vms/<slug>.html，与设备明细页风格一致；
# 同时在左侧树「虚拟机明细」节点下挂链接。
$vmPageInfo = @()   # @{ Name; Slug; Host; Ip; PowerState }
$vmSlugMap = @{}
$vmSeq = 0
foreach ($v in $vms) {
    $vmSeq++
    $slug = ('vm{0:d3}_' -f $vmSeq) + ($v.Name -replace '[^A-Za-z0-9_.-]', '_')
    $vmSlugMap[$v.Name] = $slug
    $baseRow = $vmRowByName[$v.Name]
    $vmPageInfo += [PSCustomObject]@{
        Name       = $v.Name
        Slug       = $slug
        Host       = if ($baseRow) { $baseRow.'所在主机' } else { '' }
        Ip         = if ($baseRow) { $baseRow.'IP' } else { '' }
        PowerState = $v.PowerState
    }
}

# ==================== 生成巡检报告包（SmartKit 风格：框架 + 统计矩阵 + 设备明细页） ====================
# 输出为一个文件夹：index.html（左右框架）、data/（封面/统计/矩阵/左侧树/样式资源/性能曲线）、devs/（每台设备明细页）
# 输出位置优先级：-ReportPath > -OutputRoot[-Customer]（按 yyyy-MM 分目录归档） > 当前目录
$finalDir = if ($ReportPath) { $ReportPath -replace '\.[Hh][Tt][Mm][Ll]$', '' }
             elseif ($OutputRoot) {
                 $root = $OutputRoot
                 if ($Customer) { $root = Join-Path $root $Customer }
                 Join-Path (Join-Path $root (Get-Date -Format 'yyyy-MM')) "vSphere巡检报告_$($startTime.ToString('yyyyMMdd_HHmmss'))"
             }
             else { Join-Path (Get-Location) "vSphere巡检报告_$($startTime.ToString('yyyyMMdd_HHmmss'))" }
# 防误删：目标目录已存在时，只有确认是本脚本生成过的报告目录才允许覆盖删除。
# 原实现无条件 Remove-Item -Recurse，一旦 -ReportPath 写成既有目录（如 D:\巡检资料）会整目录删掉。
if (Test-Path $finalDir) {
    $isOurReport = (Test-Path (Join-Path $finalDir 'index.html')) -and (Test-Path (Join-Path $finalDir 'data\leftTree.html'))
    if (-not $isOurReport) {
        Write-Host "目标目录已存在且不像本脚本生成的报告目录，为避免误删已终止：$finalDir" -ForegroundColor Red
        Write-Host "请改用 -ReportPath 指定一个新目录，或先手工清理该目录后重试。" -ForegroundColor Red
        Disconnect-VIServer -Server $vCenter -Confirm:$false -ErrorAction SilentlyContinue
        exit 1
    }
}
# 先写入临时目录，全部生成成功后再替换，避免中途失败导致旧报告被删、新报告不完整
$reportDir = "$finalDir.building_$PID"
if (Test-Path $reportDir) { Remove-Item $reportDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $reportDir,
    (Join-Path $reportDir 'data\head'),
    (Join-Path $reportDir 'data\summary'),
    (Join-Path $reportDir 'data\perf'),
    (Join-Path $reportDir 'devs') | Out-Null
# ---- 内嵌的主题资源（Base64 Zip：css/js/head/image，report-theme 目录不存在时解包使用） ----
$themeB64 = @'
UEsDBBQAAAAIAM5sPV2yOhzZgQAAAKkAAAALAAAAY3NzL2FsbC5jc3M9jkEKwyAQRdeZUwjZJoumixLdFu+hGZNKxRE1kLbk7tWGlNl8+Lz3RxO+2AeamXzuk30bzi7XsAlotJqeS6TVYz+Ro8hZK6UUsANkpZ3pMnb5UVlNEU3ph7CxRM4ia0czzmoQZ1cNToVU7Gc6RAf/Xyob91u9QgaFaP3Cf9/s8AVQSwMEFAAAAAgAzmw9Xa1K8t4OAQAAdwIAAA8AAABjc3MvY29sbGVjdC5jc3OlUstOhDAUXQ9fcRNiogvKS3QoW8N/lOkFGittSieihn+3wHQ0ZnQxtpvm3JzXTYkVViJ8BODOq+C2p5AmyU21Aj2KrrcOyfZ62qCGHZ47o44Djw5KKkMh5Pe84EUVzEFA7GR/E2ulYk5LYmt/SlEwixEcjbwlJO6R8Vi8sA5jqzTRQ3cHg4oMamT2YjJv3acnd804F0MXOT6FrPDpPbyEoJAnHm/VYKNRvCPNi7Oe0k5sd6FwUzQPTVm5mTIcHZLpCUYlBYewxLJl2Xm2cCTTI1Lwr1Xd9qv2dfzd982FT4/LdeipnOvlK2wa/3Cag0bxt9NOv5YEaf7Hf6jremESNEaZjbqNQtznZeqizp9QSwMEFAAAAAgAzmw9XTH12FUPAQAA5AEAAA0AAABjc3MvY292ZXIuY3NzbZHLasMwEEXX8VcITKGF+JlAGnkXB/+HHI1t0akk5HHitvTfa7lxSUjRZjSPc+9IMSlCYF/B6qIkdZxlafpUBKsOVNsRZ5s8teN0r8XprXVm0DI6GTSOs/BQHo5lWgTfQRDTSI+MBo2YEAgN3RE4cx7OBofPcZx0IGSi3kULycmcwcVWty9Mm8iBBUGPZhbBLvOaVkipdBuRsZNy9mt3SXptzravc7IxmqJefQLf7K4cEjXCmro1Sc+qjZPg/IYobA+cLVGx1DjL7cjCPewbkbPeoJJTjWCkSKBq9TQCmsDdul5MS3X2Iv81+5VqHKAExNnIzWOFx50/ywKXK7Y2KOfB2siP+5m/L6qqamr5AVBLAwQUAAAACADObD1d/aziiYUDAABxDQAAFwAAAGNzcy9qcXVlcnkudHJlZXZpZXcuY3NznVfvb9MwEP28/hUnTQiYlqxpWTe1Eh9AQ+IrIL67yaUxuHFku10H4n/n7PyokyaBdpu2Jr579947J+eFRiHuOT7fQlh/hJ2A3zC5KliS8HyzhOlqcrVlasPz8rPg2gTavAhcQi5zXE3+TCbt9MnVmsU/N0ru8iSIpZBqCc8ZN9hABUYWS3hXHDrZIUUxhayNsYSdEm/4lm1Q39WxQYIp2wkTbnj6FoIFgUEwu6ffuQwUFsgMlcuQbzKzhGhha10988RkzVXFRWBKEUF1MxWS0aW9SVfxTmlLv5A8N6gs3bsbSPkBUqng89MCbu4mN5CZrWiRT7guBHtZAs8FtyZVuD2OCe4M9z1uzJ+TnGlh3N+SXyuVhRoFxgaTftOvEctq1zYllrlR0ra3rhXhlupBQ9axg05H5B4V5VSQCpMVdF2BU0H/2b3AulO2cErfx9YRpI8YUnnBCs3WAv3dSit4KFie2IVW2aCQmhsuraXU3AfrXkfaMTNoWtePEDxO7faan2BQfcG0Ga9MpbtybNLHQUl29WlAljPy308E8QQYrTnGOYr6KQ+R8pyaz6xTiwcH4CEkfN9lULvuq6/Dnv67N9N2S2gDJd0tOGYahR83YWvbOaTwlGNVYaSHfsQFfaTspoe+srWg9HO0uYQhdSVan766zpjCVswFGl2+t1M9YhvFXs5RaeOHRDqsPo1VkTGJfsgFCm16bxtTti1/zhHZJA0pPaL2yfVrjmk+ibtAeIPRpx5CGjUxZlIkdqwMjnn2gx0CGpkU1Tce/jHZm4m2FjL+WU7NlAu0LErX2yMWZvWAtZ42kZq0h6mjSiZ1bnNnSYMTOZyowelQGMIdHpXl+tBs9NT4E/AM5CAWUldvmrECvtohQFodwLFfYUKtj/Hbqfkzd745tO33ol3t2J5AyP/u/fK6Z8GeFehUdGZ3essOa3bLYZFvTkSXWzF6IGGrXtya3SCyC7gEu7wehi7X+5CpU/YQewtrmbzA7+rpiqbTVys4Hk3B+7cAqpT3ZQadcOl8GWj+C6vHEFq3Fo/hw/0rehSBDtBfUKOBD0wjfKIQ+Eoh9iQ9aWHRK4QL6tF3VAnL6X2Wodij4TF9ZIozYqtZrgONiqer3mqt18t1mtqw+nA8n8/dmyGLCHlGprWKvqbNv97FGfHc6te3sK9JuMqeE5HtxdEjsiWLarCSjKA1tHb9BVBLAwQUAAAACADObD1dDPeSMcgBAADfAwAAFwAAAGNzcy90YWJsZV9pbnNwZWN0b3IuY3NzfVPdbpswFL4uT3GkqtIWxcEhidaQq2rTtPs+QHXABqwajIwpZNPefcf8pEnRam7MsX2+PztcwffnZ/hh0raUlQNIzoAaS1iFQRHBn+AuNdrYGO4556fgbxAUO1+tUQhV5UzLzMWw53V/Cu4yUznWqN8yhu3+vdJJlRfDLj6XMiyVPsfwZBXqNfyS+k06leIaGqwa1kirsgHNYaKlByzR5qqKgQO2zlCfTglXxHB8fKAfJ3vHUKucdnhKVNKqkqyYoKORYGKskCQmqntojFYC7o/ymGF0WWMkV2PdkIR55tcwfc2taStBRvwcxmmmxBLjnCkvGANjpvFsWgLOVC/FqESsXbEw9Maz6N2zDwZdu/KpiqURHppwIVwBjdG1wUJK+GZ7SvlLe6OWzVzFN/997hIBJUacvcRrUbvR+WXPwUQ6tHHKjRlPkW4595nO2W2jx/+1EHtxEIepS++WPTJt0F2uxHWM1jeH1uovm01YSBShKjGXoTP1pq7yr1AZZmUt0S2pzHDF9vop0EnK5DBwvX0eOz6f6l+a1JJjC6YwjRL7+dLu+HihzJu0pKOLp5vv+yRW4mtHWbw4MfSiKessEoNhifkCbf0HUEsDBBQAAAAIAM5sPV3w2T1z0gIAAE8DAAAaAAAAY3NzL2ltYWdlcy9hamF4LWxvYWRlci5naWZz93SzsEwUYBBg+MLA8P//fwYGhh8/flhYWLS0tLCxsampqV27dm3FihViYmJlZWVpaWlPnjyZMWPGsWPHPDw8wsLCGEgBiv+knItSE0tSUxTKM0syFBKzEity8hNT9DLz0vIZFH+yMHCBVP3n9nMNCXZ2DHA10jNgZgQK6YB0gxzJwBqgoNCXkjlvqYFIjqJWS8KqtTNEjk2UMm34wHazoyG6l8WGKbM1YKJAK2Nn66K+NZo6DZ5RPxapJH3Y5TFpgkXLClM12YpO02wFG2GRT5WyR9/3O0HtZUS2JENBocv9Uk+GltTRBytWOKi41h44cPDaUSaOnikNqRkiQjwHDyg4CHL5HGj4kBzo3szktOXptgDTGQo2q0xDUwK3ab9Q2rc4fYrBCrF1ixb2O2YLnFd2ZOC2CTA3YLfhZGkw4Itks9Di5WxXVoRazoRseQLQh8qfJ2jcEvHQ4joSIMKpu6Td8L1xI5eV82lD7y0eLU0P2Tz0Zqjc3FjJwCGw7+IZ1htZ3HqN4S4Od/giGRYZeHCKteoY9Dld4erLFvB69pYn1N60nJmlRiWbN0aTn6cbZikzsqVBkGBtUJjCZChy1GFFs7Mc2xrxY9ndTXMYFZ2eJNgzNG5n2jdB2bXJosopMKIheXfuojJuIaWFCi8PLU5oTGjjDXVbJll0R5JvacFrzc9p/xtg1rCg+w1ozQoHHldDgUMnJXJjJY7vlPDoudB2Q4NdoIvFhEnhuYaOxDI3xUQPhojgGRyNuaZLtjImuXhsYWNYtTMxSYerT7WhwFgs+YjyBvUfvG+U2E3MzAPUtCL0GzR6elVglrIiWxoPtdQD6DGOZQ4mDIc2HXNU8pzIsWHWwgQOu7xWVk8DlQ6JXjlv8028HjrsBzt1S5q1mppdpUQElhzWvZiwoiPhANNPAcNODokN0x36+ZzNMzj0DVnSWGM0u3vUFBms4SkcAFBLAwQUAAAACADObD1d2e20MCIMAAAdDAAAFgAAAGNzcy9pbWFnZXMvY29sbGVjdC5wbmcBHQzi84lQTkcNChoKAAAADUlIRFIAAAAQAAAAEAgGAAAAH/P/YQAAAAlwSFlzAAALEwAACxMBAJqcGAAACk9pQ0NQUGhvdG9zaG9wIElDQyBwcm9maWxlAAB42p1TZ1RT6RY99970QkuIgJRLb1IVCCBSQouAFJEmKiEJEEqIIaHZFVHBEUVFBBvIoIgDjo6AjBVRLAyKCtgH5CGijoOjiIrK++F7o2vWvPfmzf611z7nrPOds88HwAgMlkgzUTWADKlCHhHgg8fExuHkLkCBCiRwABAIs2Qhc/0jAQD4fjw8KyLAB74AAXjTCwgAwE2bwDAch/8P6kKZXAGAhAHAdJE4SwiAFABAeo5CpgBARgGAnZgmUwCgBABgy2Ni4wBQLQBgJ3/m0wCAnfiZewEAW5QhFQGgkQAgE2WIRABoOwCsz1aKRQBYMAAUZkvEOQDYLQAwSVdmSACwtwDAzhALsgAIDAAwUYiFKQAEewBgyCMjeACEmQAURvJXPPErrhDnKgAAeJmyPLkkOUWBWwgtcQdXVy4eKM5JFysUNmECYZpALsJ5mRkygTQP4PPMAACgkRUR4IPz/XjODq7OzjaOtg5fLeq/Bv8iYmLj/uXPq3BAAADhdH7R/iwvsxqAOwaAbf6iJe4EaF4LoHX3i2ayD0C1AKDp2lfzcPh+PDxFoZC52dnl5OTYSsRCW2HKV33+Z8JfwFf9bPl+PPz39eC+4iSBMl2BRwT44MLM9EylHM+SCYRi3OaPR/y3C//8HdMixEliuVgqFONREnGORJqM8zKlIolCkinFJdL/ZOLfLPsDPt81ALBqPgF7kS2oXWMD9ksnEFh0wOL3AADyu2/B1CgIA4Bog+HPd//vP/1HoCUAgGZJknEAAF5EJC5UyrM/xwgAAESggSqwQRv0wRgswAYcwQXcwQv8YDaEQiTEwkIQQgpkgBxyYCmsgkIohs2wHSpgL9RAHTTAUWiGk3AOLsJVuA49cA/6YQiewSi8gQkEQcgIE2Eh2ogBYopYI44IF5mF+CHBSAQSiyQgyYgUUSJLkTVIMVKKVCBVSB3yPXICOYdcRrqRO8gAMoL8hrxHMZSBslE91Ay1Q7moNxqERqIL0GR0MZqPFqCb0HK0Gj2MNqHn0KtoD9qPPkPHMMDoGAczxGwwLsbDQrE4LAmTY8uxIqwMq8YasFasA7uJ9WPPsXcEEoFFwAk2BHdCIGEeQUhYTFhO2EioIBwkNBHaCTcJA4RRwicik6hLtCa6EfnEGGIyMYdYSCwj1hKPEy8Qe4hDxDckEolDMie5kAJJsaRU0hLSRtJuUiPpLKmbNEgaI5PJ2mRrsgc5lCwgK8iF5J3kw+Qz5BvkIfJbCp1iQHGk+FPiKFLKakoZ5RDlNOUGZZgyQVWjmlLdqKFUETWPWkKtobZSr1GHqBM0dZo5zYMWSUulraKV0xpoF2j3aa/odLoR3ZUeTpfQV9LL6Ufol+gD9HcMDYYVg8eIZygZmxgHGGcZdxivmEymGdOLGcdUMDcx65jnmQ+Zb1VYKrYqfBWRygqVSpUmlRsqL1Spqqaq3qoLVfNVy1SPqV5Tfa5GVTNT46kJ1JarVaqdUOtTG1NnqTuoh6pnqG9UP6R+Wf2JBlnDTMNPQ6RRoLFf47zGIAtjGbN4LCFrDauGdYE1xCaxzdl8diq7mP0du4s9qqmhOUMzSjNXs1LzlGY/B+OYcficdE4J5yinl/N+it4U7yniKRumNEy5MWVca6qWl5ZYq0irUatH6702ru2nnaa9RbtZ+4EOQcdKJ1wnR2ePzgWd51PZU92nCqcWTT069a4uqmulG6G7RHe/bqfumJ6+XoCeTG+n3nm95/ocfS/9VP1t+qf1RwxYBrMMJAbbDM4YPMU1cW88HS/H2/FRQ13DQEOlYZVhl+GEkbnRPKPVRo1GD4xpxlzjJONtxm3GoyYGJiEmS03qTe6aUk25pimmO0w7TMfNzM2izdaZNZs9Mdcy55vnm9eb37dgWnhaLLaotrhlSbLkWqZZ7ra8boVaOVmlWFVaXbNGrZ2tJda7rbunEae5TpNOq57WZ8Ow8bbJtqm3GbDl2AbbrrZttn1hZ2IXZ7fFrsPuk72Tfbp9jf09Bw2H2Q6rHVodfnO0chQ6Vjrems6c7j99xfSW6S9nWM8Qz9gz47YTyynEaZ1Tm9NHZxdnuXOD84iLiUuCyy6XPi6bG8bdyL3kSnT1cV3hetL1nZuzm8LtqNuv7jbuae6H3J/MNJ8pnlkzc9DDyEPgUeXRPwuflTBr36x+T0NPgWe15yMvYy+RV63XsLeld6r3Ye8XPvY+cp/jPuM8N94y3llfzDfAt8i3y0/Db55fhd9DfyP/ZP96/9EAp4AlAWcDiYFBgVsC+/h6fCG/jj8622X2stntQYyguUEVQY+CrYLlwa0haMjskK0h9+eYzpHOaQ6FUH7o1tAHYeZhi8N+DCeFh4VXhj+OcIhYGtExlzV30dxDc99E+kSWRN6bZzFPOa8tSjUqPqouajzaN7o0uj/GLmZZzNVYnVhJbEscOS4qrjZubL7f/O3zh+Kd4gvjexeYL8hdcHmhzsL0hacWqS4SLDqWQEyITjiU8EEQKqgWjCXyE3cljgp5wh3CZyIv0TbRiNhDXCoeTvJIKk16kuyRvDV5JMUzpSzluYQnqZC8TA1M3Zs6nhaadiBtMj06vTGDkpGQcUKqIU2TtmfqZ+ZmdsusZYWy/sVui7cvHpUHyWuzkKwFWS0KtkKm6FRaKNcqB7JnZVdmv82JyjmWq54rze3Ms8rbkDec75//7RLCEuGStqWGS1ctHVjmvaxqObI8cXnbCuMVBSuGVgasPLiKtipt1U+r7VeXrn69JnpNa4FewcqCwbUBa+sLVQrlhX3r3NftXU9YL1nftWH6hp0bPhWJiq4U2xeXFX/YKNx45RuHb8q/mdyUtKmrxLlkz2bSZunm3i2eWw6Wqpfmlw5uDdnatA3fVrTt9fZF2y+XzSjbu4O2Q7mjvzy4vGWnyc7NOz9UpFT0VPpUNu7S3bVh1/hu0e4be7z2NOzV21u89/0+yb7bVQFVTdVm1WX7Sfuz9z+uiarp+Jb7bV2tTm1x7ccD0gP9ByMOtte51NUd0j1UUo/WK+tHDscfvv6d73ctDTYNVY2cxuIjcER55On3Cd/3Hg062naMe6zhB9Mfdh1nHS9qQprymkabU5r7W2Jbuk/MPtHW6t56/EfbHw+cNDxZeUrzVMlp2umC05Nn8s+MnZWdfX4u+dxg26K2e+djzt9qD2/vuhB04dJF/4vnO7w7zlzyuHTystvlE1e4V5qvOl9t6nTqPP6T00/Hu5y7mq65XGu57nq9tXtm9+kbnjfO3fS9efEW/9bVnjk93b3zem/3xff13xbdfnIn/c7Lu9l3J+6tvE+8X/RA7UHZQ92H1T9b/tzY79x/asB3oPPR3Ef3BoWDz/6R9Y8PQwWPmY/Lhg2G6544Pjk54j9y/en8p0PPZM8mnhf+ov7LrhcWL3741evXztGY0aGX8peTv218pf3qwOsZr9vGwsYevsl4MzFe9Fb77cF33Hcd76PfD0/kfCB/KP9o+bH1U9Cn+5MZk5P/BAOY8/xjMy3bAAAABGdBTUEAALGOfPtRkwAAACBjSFJNAAB6JQAAgIMAAPn/AACA6QAAdTAAAOpgAAA6mAAAF2+SX8VGAAABOElEQVR42qSTvUoDQRSFv8gkmY0xFra2kkoIVj6EkEqFQDBa+LO+gY1a+ACJEEGxcSGN4kPY+wjai9gIyQrunWtjdjdqTKIHBoaB+917Lmcyqkqn02kDe0yms1qt5qOqBEGgk+qzBgPgnENVmT+YJZ+zPBw9sdxcZGa6NHCKXhHPFjhcOsE5B8AUgIjED33gb3LOISJfAJoC6AiAJgCTnuDx+DnucOffjzWBAYiiCOeEZquFMYZ93+cqCLDW4lmLtR7WWvL5PLlclkqlQhRFiYU+IOkgI3YggwARQSTxnb7/JJEhFnZ3tuMO62urY00wADi/uMQYw9bmBtc3t0N3UC4vfLfw/xz8EWDSQWo06nFQqtWV8YPU63aD02a7PslXfAvDACCjqpSyXgGYA7wx60Pg5fU97H0MAP0zEM9sVSNzAAAAAElFTkSuQmCCUEsDBBQAAAAIAM5sPV2qEG4/4g4AAN0OAAAUAAAAY3NzL2ltYWdlcy9jb3Zlci5wbmcB3Q4i8YlQTkcNChoKAAAADUlIRFIAAAAQAAAAEBAGAAAAT2MjIgAAAAlwSFlzAAALEwAACxMBAJqcGAAACk9pQ0NQUGhvdG9zaG9wIElDQyBwcm9maWxlAAB42p1TZ1RT6RY99970QkuIgJRLb1IVCCBSQouAFJEmKiEJEEqIIaHZFVHBEUVFBBvIoIgDjo6AjBVRLAyKCtgH5CGijoOjiIrK++F7o2vWvPfmzf611z7nrPOds88HwAgMlkgzUTWADKlCHhHgg8fExuHkLkCBCiRwABAIs2Qhc/0jAQD4fjw8KyLAB74AAXjTCwgAwE2bwDAch/8P6kKZXAGAhAHAdJE4SwiAFABAeo5CpgBARgGAnZgmUwCgBABgy2Ni4wBQLQBgJ3/m0wCAnfiZewEAW5QhFQGgkQAgE2WIRABoOwCsz1aKRQBYMAAUZkvEOQDYLQAwSVdmSACwtwDAzhALsgAIDAAwUYiFKQAEewBgyCMjeACEmQAURvJXPPErrhDnKgAAeJmyPLkkOUWBWwgtcQdXVy4eKM5JFysUNmECYZpALsJ5mRkygTQP4PPMAACgkRUR4IPz/XjODq7OzjaOtg5fLeq/Bv8iYmLj/uXPq3BAAADhdH7R/iwvsxqAOwaAbf6iJe4EaF4LoHX3i2ayD0C1AKDp2lfzcPh+PDxFoZC52dnl5OTYSsRCW2HKV33+Z8JfwFf9bPl+PPz39eC+4iSBMl2BRwT44MLM9EylHM+SCYRi3OaPR/y3C//8HdMixEliuVgqFONREnGORJqM8zKlIolCkinFJdL/ZOLfLPsDPt81ALBqPgF7kS2oXWMD9ksnEFh0wOL3AADyu2/B1CgIA4Bog+HPd//vP/1HoCUAgGZJknEAAF5EJC5UyrM/xwgAAESggSqwQRv0wRgswAYcwQXcwQv8YDaEQiTEwkIQQgpkgBxyYCmsgkIohs2wHSpgL9RAHTTAUWiGk3AOLsJVuA49cA/6YQiewSi8gQkEQcgIE2Eh2ogBYopYI44IF5mF+CHBSAQSiyQgyYgUUSJLkTVIMVKKVCBVSB3yPXICOYdcRrqRO8gAMoL8hrxHMZSBslE91Ay1Q7moNxqERqIL0GR0MZqPFqCb0HK0Gj2MNqHn0KtoD9qPPkPHMMDoGAczxGwwLsbDQrE4LAmTY8uxIqwMq8YasFasA7uJ9WPPsXcEEoFFwAk2BHdCIGEeQUhYTFhO2EioIBwkNBHaCTcJA4RRwicik6hLtCa6EfnEGGIyMYdYSCwj1hKPEy8Qe4hDxDckEolDMie5kAJJsaRU0hLSRtJuUiPpLKmbNEgaI5PJ2mRrsgc5lCwgK8iF5J3kw+Qz5BvkIfJbCp1iQHGk+FPiKFLKakoZ5RDlNOUGZZgyQVWjmlLdqKFUETWPWkKtobZSr1GHqBM0dZo5zYMWSUulraKV0xpoF2j3aa/odLoR3ZUeTpfQV9LL6Ufol+gD9HcMDYYVg8eIZygZmxgHGGcZdxivmEymGdOLGcdUMDcx65jnmQ+Zb1VYKrYqfBWRygqVSpUmlRsqL1Spqqaq3qoLVfNVy1SPqV5Tfa5GVTNT46kJ1JarVaqdUOtTG1NnqTuoh6pnqG9UP6R+Wf2JBlnDTMNPQ6RRoLFf47zGIAtjGbN4LCFrDauGdYE1xCaxzdl8diq7mP0du4s9qqmhOUMzSjNXs1LzlGY/B+OYcficdE4J5yinl/N+it4U7yniKRumNEy5MWVca6qWl5ZYq0irUatH6702ru2nnaa9RbtZ+4EOQcdKJ1wnR2ePzgWd51PZU92nCqcWTT069a4uqmulG6G7RHe/bqfumJ6+XoCeTG+n3nm95/ocfS/9VP1t+qf1RwxYBrMMJAbbDM4YPMU1cW88HS/H2/FRQ13DQEOlYZVhl+GEkbnRPKPVRo1GD4xpxlzjJONtxm3GoyYGJiEmS03qTe6aUk25pimmO0w7TMfNzM2izdaZNZs9Mdcy55vnm9eb37dgWnhaLLaotrhlSbLkWqZZ7ra8boVaOVmlWFVaXbNGrZ2tJda7rbunEae5TpNOq57WZ8Ow8bbJtqm3GbDl2AbbrrZttn1hZ2IXZ7fFrsPuk72Tfbp9jf09Bw2H2Q6rHVodfnO0chQ6Vjrems6c7j99xfSW6S9nWM8Qz9gz47YTyynEaZ1Tm9NHZxdnuXOD84iLiUuCyy6XPi6bG8bdyL3kSnT1cV3hetL1nZuzm8LtqNuv7jbuae6H3J/MNJ8pnlkzc9DDyEPgUeXRPwuflTBr36x+T0NPgWe15yMvYy+RV63XsLeld6r3Ye8XPvY+cp/jPuM8N94y3llfzDfAt8i3y0/Db55fhd9DfyP/ZP96/9EAp4AlAWcDiYFBgVsC+/h6fCG/jj8622X2stntQYyguUEVQY+CrYLlwa0haMjskK0h9+eYzpHOaQ6FUH7o1tAHYeZhi8N+DCeFh4VXhj+OcIhYGtExlzV30dxDc99E+kSWRN6bZzFPOa8tSjUqPqouajzaN7o0uj/GLmZZzNVYnVhJbEscOS4qrjZubL7f/O3zh+Kd4gvjexeYL8hdcHmhzsL0hacWqS4SLDqWQEyITjiU8EEQKqgWjCXyE3cljgp5wh3CZyIv0TbRiNhDXCoeTvJIKk16kuyRvDV5JMUzpSzluYQnqZC8TA1M3Zs6nhaadiBtMj06vTGDkpGQcUKqIU2TtmfqZ+ZmdsusZYWy/sVui7cvHpUHyWuzkKwFWS0KtkKm6FRaKNcqB7JnZVdmv82JyjmWq54rze3Ms8rbkDec75//7RLCEuGStqWGS1ctHVjmvaxqObI8cXnbCuMVBSuGVgasPLiKtipt1U+r7VeXrn69JnpNa4FewcqCwbUBa+sLVQrlhX3r3NftXU9YL1nftWH6hp0bPhWJiq4U2xeXFX/YKNx45RuHb8q/mdyUtKmrxLlkz2bSZunm3i2eWw6Wqpfmlw5uDdnatA3fVrTt9fZF2y+XzSjbu4O2Q7mjvzy4vGWnyc7NOz9UpFT0VPpUNu7S3bVh1/hu0e4be7z2NOzV21u89/0+yb7bVQFVTdVm1WX7Sfuz9z+uiarp+Jb7bV2tTm1x7ccD0gP9ByMOtte51NUd0j1UUo/WK+tHDscfvv6d73ctDTYNVY2cxuIjcER55On3Cd/3Hg062naMe6zhB9Mfdh1nHS9qQprymkabU5r7W2Jbuk/MPtHW6t56/EfbHw+cNDxZeUrzVMlp2umC05Nn8s+MnZWdfX4u+dxg26K2e+djzt9qD2/vuhB04dJF/4vnO7w7zlzyuHTystvlE1e4V5qvOl9t6nTqPP6T00/Hu5y7mq65XGu57nq9tXtm9+kbnjfO3fS9efEW/9bVnjk93b3zem/3xff13xbdfnIn/c7Lu9l3J+6tvE+8X/RA7UHZQ92H1T9b/tzY79x/asB3oPPR3Ef3BoWDz/6R9Y8PQwWPmY/Lhg2G6544Pjk54j9y/en8p0PPZM8mnhf+ov7LrhcWL3741evXztGY0aGX8peTv218pf3qwOsZr9vGwsYevsl4MzFe9Fb77cF33Hcd76PfD0/kfCB/KP9o+bH1U9Cn+5MZk5P/BAOY8/xjMy3bAAAABGdBTUEAALGOfPtRkwAAACBjSFJNAAB6JQAAgIMAAPn/AACA6QAAdTAAAOpgAAA6mAAAF2+SX8VGAAAD+ElEQVR42rSVb0hVdxjHP/dmzJmERIi4EJcSNuwiJC4kltykiYRUhA27uJuKbW60EjMT26IierFFinPNVmsRjhmMVlFrhBCMETOGjIheDAtf3AkbUUzNdX7f5+zFudZl3I2xtfPm8Pyew+/7ef6c5wn5vu/7Ppw+fWrk1MjAhwDwZhv/6/PRQDzeFG2Ktr0VmgP4NOdk9GTU99f8sGZwzeC/vzq3Yc/P8V1/7T93p/a9bdOw7UHzSPNIKJQx5zBni23xf4/NOn7/drbmb/xxW2zXn9pPAJ4/k/Ug6wG8mCi6U3QH/GF/0B8Ee9farA38equyKrCIn+/ngy20KZsCu69bugX2o122y6Cvz35+7RTYkI7oCFi/dVon+N/4I/4IhPMvDl/00wBYh47pGPilfr1fD9ZtrdYKfsTyLA/2bu3e170PgGaagUdz5JzgBPByYHbv3Lth7wZQn1ZrNdiElVophAkTBlSjVrWmAVCFbbbNYOstalGwl4KS+GGbtEk4eO7AigMrwCZtzMZAN+2CXQC7rOM6DnbWDtth0DG1qx2s1pbZMlC3GtSQApBlJVYCwDjjqQBZKlEJ2FJbaAvBHtuETcCh5w7tPrQbZjfNNsw2ADCPecBnbGQjAFe5CrzKSlYCV7jOdWiv2lWwqwC0SrnKhfkz85kP6DsllEiXgfvKVjbYY7tn98BuB5F3Hex62PUQ7Hut1VqwCzZgA6BB9agH7KjttJ2gA2pSE1hXELHatUmbQOeDXmAdTTSB+9KNubGnAOEnAD/JZGBjdskugZ1Xn/rA+tShDlCXxSwGalG1qsFeU4UqQLXJzFWpQAWgSsu1XND7Lu7i4NV42V72U0EN6YZupAOYUFjhFOFk96oniMjeCIS1WeUqB61L1vgVLdESULlylAMu5iIuAl61l+llgmv0ir3iFIBLuq3b6QBmglppLqUdqlc9WDxoStUpoghYtQpVCKoMvrc54VUu02WCq/VyvBzwWr1SrxS8fi/mxVIAbmlGM+l6ID9IqXVpSlOg46pSFdivVmZloHUqVjHYNeUrH7QqmeocN+7GwVvvLfIWgct1Za4MXL9rdI3gyl2GywAqqKMOFNZSLU0HUBf896pQv/rB6ixiEVCPYorBB71HR4+OAi8wyijwBUUUAa8nL/iKXnqh8eLW7Vu3g6t0O9wOcG8rrjhgSZ0ataglHUCfhjUMmlKe8sBuWqEVQkY0Y3/GftgT7aTzn8zi3X+evZzhTEoJPrYrdgWALWxJAUg8SixPLB9q6f2lL9GXaPiEd5IT7jfucvfZ7cHpBdOV05VDLSwI7CfbMBQKhUKhBS44zpsN3tnu2a7hqWTAk5mB7nTGHwMAjnBiV+b7OoAAAAAASUVORK5CYIJQSwMEFAAAAAgAzmw9XRiRcZUSDQAADQ0AABUAAABjc3MvaW1hZ2VzL2RldmljZS5wbmcBDQ3y8olQTkcNChoKAAAADUlIRFIAAAAQAAAAEAgGAAAAH/P/YQAAAAlwSFlzAAALEwAACxMBAJqcGAAACk9pQ0NQUGhvdG9zaG9wIElDQyBwcm9maWxlAAB42p1TZ1RT6RY99970QkuIgJRLb1IVCCBSQouAFJEmKiEJEEqIIaHZFVHBEUVFBBvIoIgDjo6AjBVRLAyKCtgH5CGijoOjiIrK++F7o2vWvPfmzf611z7nrPOds88HwAgMlkgzUTWADKlCHhHgg8fExuHkLkCBCiRwABAIs2Qhc/0jAQD4fjw8KyLAB74AAXjTCwgAwE2bwDAch/8P6kKZXAGAhAHAdJE4SwiAFABAeo5CpgBARgGAnZgmUwCgBABgy2Ni4wBQLQBgJ3/m0wCAnfiZewEAW5QhFQGgkQAgE2WIRABoOwCsz1aKRQBYMAAUZkvEOQDYLQAwSVdmSACwtwDAzhALsgAIDAAwUYiFKQAEewBgyCMjeACEmQAURvJXPPErrhDnKgAAeJmyPLkkOUWBWwgtcQdXVy4eKM5JFysUNmECYZpALsJ5mRkygTQP4PPMAACgkRUR4IPz/XjODq7OzjaOtg5fLeq/Bv8iYmLj/uXPq3BAAADhdH7R/iwvsxqAOwaAbf6iJe4EaF4LoHX3i2ayD0C1AKDp2lfzcPh+PDxFoZC52dnl5OTYSsRCW2HKV33+Z8JfwFf9bPl+PPz39eC+4iSBMl2BRwT44MLM9EylHM+SCYRi3OaPR/y3C//8HdMixEliuVgqFONREnGORJqM8zKlIolCkinFJdL/ZOLfLPsDPt81ALBqPgF7kS2oXWMD9ksnEFh0wOL3AADyu2/B1CgIA4Bog+HPd//vP/1HoCUAgGZJknEAAF5EJC5UyrM/xwgAAESggSqwQRv0wRgswAYcwQXcwQv8YDaEQiTEwkIQQgpkgBxyYCmsgkIohs2wHSpgL9RAHTTAUWiGk3AOLsJVuA49cA/6YQiewSi8gQkEQcgIE2Eh2ogBYopYI44IF5mF+CHBSAQSiyQgyYgUUSJLkTVIMVKKVCBVSB3yPXICOYdcRrqRO8gAMoL8hrxHMZSBslE91Ay1Q7moNxqERqIL0GR0MZqPFqCb0HK0Gj2MNqHn0KtoD9qPPkPHMMDoGAczxGwwLsbDQrE4LAmTY8uxIqwMq8YasFasA7uJ9WPPsXcEEoFFwAk2BHdCIGEeQUhYTFhO2EioIBwkNBHaCTcJA4RRwicik6hLtCa6EfnEGGIyMYdYSCwj1hKPEy8Qe4hDxDckEolDMie5kAJJsaRU0hLSRtJuUiPpLKmbNEgaI5PJ2mRrsgc5lCwgK8iF5J3kw+Qz5BvkIfJbCp1iQHGk+FPiKFLKakoZ5RDlNOUGZZgyQVWjmlLdqKFUETWPWkKtobZSr1GHqBM0dZo5zYMWSUulraKV0xpoF2j3aa/odLoR3ZUeTpfQV9LL6Ufol+gD9HcMDYYVg8eIZygZmxgHGGcZdxivmEymGdOLGcdUMDcx65jnmQ+Zb1VYKrYqfBWRygqVSpUmlRsqL1Spqqaq3qoLVfNVy1SPqV5Tfa5GVTNT46kJ1JarVaqdUOtTG1NnqTuoh6pnqG9UP6R+Wf2JBlnDTMNPQ6RRoLFf47zGIAtjGbN4LCFrDauGdYE1xCaxzdl8diq7mP0du4s9qqmhOUMzSjNXs1LzlGY/B+OYcficdE4J5yinl/N+it4U7yniKRumNEy5MWVca6qWl5ZYq0irUatH6702ru2nnaa9RbtZ+4EOQcdKJ1wnR2ePzgWd51PZU92nCqcWTT069a4uqmulG6G7RHe/bqfumJ6+XoCeTG+n3nm95/ocfS/9VP1t+qf1RwxYBrMMJAbbDM4YPMU1cW88HS/H2/FRQ13DQEOlYZVhl+GEkbnRPKPVRo1GD4xpxlzjJONtxm3GoyYGJiEmS03qTe6aUk25pimmO0w7TMfNzM2izdaZNZs9Mdcy55vnm9eb37dgWnhaLLaotrhlSbLkWqZZ7ra8boVaOVmlWFVaXbNGrZ2tJda7rbunEae5TpNOq57WZ8Ow8bbJtqm3GbDl2AbbrrZttn1hZ2IXZ7fFrsPuk72Tfbp9jf09Bw2H2Q6rHVodfnO0chQ6Vjrems6c7j99xfSW6S9nWM8Qz9gz47YTyynEaZ1Tm9NHZxdnuXOD84iLiUuCyy6XPi6bG8bdyL3kSnT1cV3hetL1nZuzm8LtqNuv7jbuae6H3J/MNJ8pnlkzc9DDyEPgUeXRPwuflTBr36x+T0NPgWe15yMvYy+RV63XsLeld6r3Ye8XPvY+cp/jPuM8N94y3llfzDfAt8i3y0/Db55fhd9DfyP/ZP96/9EAp4AlAWcDiYFBgVsC+/h6fCG/jj8622X2stntQYyguUEVQY+CrYLlwa0haMjskK0h9+eYzpHOaQ6FUH7o1tAHYeZhi8N+DCeFh4VXhj+OcIhYGtExlzV30dxDc99E+kSWRN6bZzFPOa8tSjUqPqouajzaN7o0uj/GLmZZzNVYnVhJbEscOS4qrjZubL7f/O3zh+Kd4gvjexeYL8hdcHmhzsL0hacWqS4SLDqWQEyITjiU8EEQKqgWjCXyE3cljgp5wh3CZyIv0TbRiNhDXCoeTvJIKk16kuyRvDV5JMUzpSzluYQnqZC8TA1M3Zs6nhaadiBtMj06vTGDkpGQcUKqIU2TtmfqZ+ZmdsusZYWy/sVui7cvHpUHyWuzkKwFWS0KtkKm6FRaKNcqB7JnZVdmv82JyjmWq54rze3Ms8rbkDec75//7RLCEuGStqWGS1ctHVjmvaxqObI8cXnbCuMVBSuGVgasPLiKtipt1U+r7VeXrn69JnpNa4FewcqCwbUBa+sLVQrlhX3r3NftXU9YL1nftWH6hp0bPhWJiq4U2xeXFX/YKNx45RuHb8q/mdyUtKmrxLlkz2bSZunm3i2eWw6Wqpfmlw5uDdnatA3fVrTt9fZF2y+XzSjbu4O2Q7mjvzy4vGWnyc7NOz9UpFT0VPpUNu7S3bVh1/hu0e4be7z2NOzV21u89/0+yb7bVQFVTdVm1WX7Sfuz9z+uiarp+Jb7bV2tTm1x7ccD0gP9ByMOtte51NUd0j1UUo/WK+tHDscfvv6d73ctDTYNVY2cxuIjcER55On3Cd/3Hg062naMe6zhB9Mfdh1nHS9qQprymkabU5r7W2Jbuk/MPtHW6t56/EfbHw+cNDxZeUrzVMlp2umC05Nn8s+MnZWdfX4u+dxg26K2e+djzt9qD2/vuhB04dJF/4vnO7w7zlzyuHTystvlE1e4V5qvOl9t6nTqPP6T00/Hu5y7mq65XGu57nq9tXtm9+kbnjfO3fS9efEW/9bVnjk93b3zem/3xff13xbdfnIn/c7Lu9l3J+6tvE+8X/RA7UHZQ92H1T9b/tzY79x/asB3oPPR3Ef3BoWDz/6R9Y8PQwWPmY/Lhg2G6544Pjk54j9y/en8p0PPZM8mnhf+ov7LrhcWL3741evXztGY0aGX8peTv218pf3qwOsZr9vGwsYevsl4MzFe9Fb77cF33Hcd76PfD0/kfCB/KP9o+bH1U9Cn+5MZk5P/BAOY8/xjMy3bAAAABGdBTUEAALGOfPtRkwAAACBjSFJNAAB6JQAAgIMAAPn/AACA6QAAdTAAAOpgAAA6mAAAF2+SX8VGAAACKElEQVR42nSTQUjTURzHP29b+09h2Ba1Q0rd7ZSHGqWjQCqIoJOaNLKTQuEuI0Yjiupil4LK0Qw71OhQDYKy0Wm2cEJ4MsjEQwa5AjNBsL33/vt3mPvPv7Pf7ffe933e7/f9vSdGRkbYHN9/rT83TfOsaZpetoTX6y237Wny1fJ4PI6nlvz8YwaBG4Z3R8+d29fYLmJXbhpb1zwApRV9Ehg6Gu44U5j6BMDc/AKlpR+2MNLViWVZDVDP0m817DOMu93Hj7B/317yhenqhttNa2sbCFFXbwdQSl0tl8tMfpwmX7DY2eIHwOVy8W7iLYuL32xxsweWl9e1EGI0GAxergF2p+7daiB/nfuCaWqSyaRjvVKpuNPp9KVSqfQeeG2bmJ/84BAWi0V6e3tQSjXAI5EImUxmyAFob293iF69fEEgEGBhYR6o+WDhcrkJhUJorcP2FABmP88iqBumtUYpRSr1CLAAwcoJg0CuTCKRQGuNA9BxsAMsC7HheubZU6SUDAxcsG8HEBddSCkbATMzM44WtNZIKUmnx6oHBayeaqJl4i+xWKwRED58qD5qAY/H0kgpiUbP2y0AiKhAKWWbawOmitMNFSilGB9/YrewdtqP/80ag4NDmKbpBES6Oh2Ahw/uo5Siv78Py6o9SAHnqnC7BSXLs4PDyQNbZ621JpfL8b/w+XweAOH3+JqBXUDTZkFn97HrXsPoq3+DjSlUS1kFRrPZbOLfABi45wp7HRhIAAAAAElFTkSuQmCCUEsDBBQAAAAIAM5sPV1HlX5ObgAAAG4AAAATAAAAY3NzL2ltYWdlcy9maWxlLmdpZnP3dLOwTORn4GNoYmDMyknq2b5wZY/jlb01lp0l/4Egt6C+Jl6HAQhAapiYrSNU76wJ6FxxbIk5X3fmTRkTySWCqd3q81wfyLEqbMziOphSyLBJ7qDpAiazAlaOlofrn+02bN3VXOIVqsLAYA0AUEsDBBQAAAAIAM5sPV2J/gLPagAAAGkAAAAcAAAAY3NzL2ltYWdlcy9mb2xkZXItY2xvc2VkLmdpZnP3dLOwTBRg4GM4xMwwPUr+wa6K/4/mrS3W/Q8El5rnZ6gcbjfRYQACkBoGZjOPXXf+vT/BfD1BXO6gN8fkIwGiK3NiVjHNeMU102hPlo+E67r3bMxvDjBlM0qwlB5uTTyZEzavhYXBGgBQSwMEFAAAAAgAzmw9Xa+DWnJrAAAAagAAABUAAABjc3MvaW1hZ2VzL2ZvbGRlci5naWZz93SzsEwUYOBjaGJgnB4l/2BXxf9H89YW6/4HgkvN8zNUDreb6DAAAUgNE7O5x647/96fYL6eIC530Jtj8pEA0ZU5MauYZljtKfDh0Vy77GiqiOX7/5IO79ljGNiOKB0+kGOlHeDExGANAFBLAwQUAAAACADObD1dn+ZOOk0AAABFAwAAFAAAAGNzcy9pbWFnZXMvbWludXMuZ2lmc/d0s7BM5GTgZPjOAAINDQ0Mo2AUjEig+JOFkYHhP4MOiAPKEwwcSgzMHDIeH+YfbP7PomSzoiDxEFDeY8qPC4mu7bziQnckFBQYrAFQSwMEFAAAAAgAzmw9XVz0TTlSAAAASQMAABMAAABjc3MvaW1hZ2VzL3BsdXMuZ2lmc/d0s7BM5GTgZPjOAAINDQ0Mo2AUjEig+JOFkYHhP4MOiAPKEwwcagzMHDIeH+YfbP7PIsdSELDQsY1NlGmGhWFiQyuvvt2ZDgNlxyZGRgZrAFBLAwQUAAAACADObD1dAMUzCJMEAABVBwAAIgAAAGNzcy9pbWFnZXMvdHJlZXZpZXctYmxhY2stbGluZS5naWbt0/lXEgYAwHFm5jEVj60ybR6oy+u1suypyMsj5zye+DKPJx4FqYETm3gQKDQFz9Q8WjlvyCtEVJaigCjeqLBZ3ifNIzUPzNQSZa+/Y31++/4BX1e3n21s72oAdhQOAF999b9m+En+GwBABrD8El+eACjJADLlC4fqgK4UJTVQUMATsRMZqOz02PQByCVL84rdmwGNR/25+vq3Cm1iDFzzTHSr7YsuVwnyLdX7jNtGlz0LrmPGZ5V9IqBlRtF+e+cL37lQz+ehb0/nmQnKvbPkIHbWyLEq/+LwJHNrc1+GXxf8DO2p5QQj+DUlWNcvCtaCmOsjw/zQwe0RC+ul7AP0Aifx1NEZVWyjmJ8OQ/v++kfTXI9VqV0f+FN0GP+ZekSqJ/O3pd5ySAKB0xZ7f7TGrKaFo4OJHGHY/isPCYyLGm8NXk3lwva9p5kuiq5zM7GSyb60Gb+c4jb0KqfyiOA2W/VxY5IZuSDk4vcW+F3+snO8kkTMB9E/xJqQsuOHB2tixjlzot3xUX7exg1hKC7m4/7yhP4j2Zi/AaFTk1VOVDG3qfhdzenQIFnsNrBIkguprUzRDRwQp+ml/iLGgsKV3qZvVh6WZUqabMozTH7URpAvKZgishX56QgSGI6l5jicmBpnO2rZGmdA4p8vZbiApu5lQhu0w7J8OrDGhf7uRSZPYYHIpWde8Uij5wH5dVVFQZS1sOeonMGV4jD+w+oS5GhbeAlWWBRRip+vWy1PlFuPqCABUbXFSSDzWgrZCnc/B+40Xf0i3g5lVpUBb6+tzo75bJrrG/It6gXVKxBVVZa5Tq2jUXCoagZaphNZwyRMm9e3Cv60oLOnX96rrVOA0V7y8qctmjx1YJa0oXZcfaMIqBLFZN2i0V5x4BuRzcMxG/UtA8JDeutYPp7eNkVh01nLzfgG9hqfvZW/m+qxze10p0X/JU0G09v3V2Z+6pSNwy53CLQ4DJ6KhX1jl5qz9DJ/zn14p0cutL6pWxc2LOnXS/OUsEARqrsDmxRpg0DSbM8YNLl4AdN7SdESM6LY/RjTA0YkMoUOMstrI47fQa4NQhJK9gZdjOZiBVDGhbghH17itTf+HqXWYzBY1N6EV0LU1cmAAvqrqSDqZtwkKndkfyasO6llFvmaGz+LFZUmzOEXZPSDhcRTWwmLJHU0aybJ6BLrLfkqASuEO8+3LMWD0bbLGYgO1ko25sRG5BsKxC1RoSG45bKsLeYajUrArTCi9fCrTOK83fvWoTLwJnumIfZdnWIoe51XMA+WeOqG2m8MsQmcHZG6etIHlg+D/ZGD2MbvDmO2OfsDIin3YKyAyP00ReVxD5eZxI6jtW7eyehuGlR23OnBIO5JU25wP+8PhcoAh7zPZzSIAqPFE2mrw2ng34/USIunNCchylYPkuU4FQo/sBxVYnZS9FQNT/df5KsmPyBtOouPbmvfOCsUkUw876havOMDBI2piiRDoBHLWXXeO81BWqlhhdS+CQLmkSDv72hBA24aX79Chgbd/R5m03tOTzPTvxB+to7lYqEjyfJ6T1FDKmk9kZcHgP8DUEsDBBQAAAAIAM5sPV2SnDKY2gEAAMAEAAAdAAAAY3NzL2ltYWdlcy90cmVldmlldy1ibGFjay5naWZz93SzsExMYGhl+M4wCkbBiAaKP1kYGRj+M+iAOKA8wcDxn+E/p4zHhgUHmzmEtWJOfJBvaGcQccrx2LjoaDeLctKdExsXu/bKOXeJcBYtOTlZI3iVDefGp4enGnjK6Uhufna8USHz1p2dBup+8xwk3Upebki9sFiynutK55cV55f6LnYyPRHyym+629qotatENa+vc9zf9FSzbM3ZTWnJi3ylJ72M2iZ799BRi8BH3quK9fe57jDPv7+ngZmbrXvru4TJRfzK81ZWGN47ZtQp1LrH0PDpjh795Lo1O4se7p9r2T7NskrlxaVFgcU2a6MysxfOjP/eI3vL4P5u1sjZV98KmObfPNDMLf7np3nK6cPFu83u/ch8/6RCNb313Zydj15dCPY/2/fZ+Pv7B4e758rvn73n27XL6Y/Y+uZU/37zfuVls/9zago/fpyczL9f/k/A4sknt88tbf/6Pbbu8F33+008Zi8SarmFbsxs2b12uVxrcqLHzLbjti8etnP9MpevUeZaIVPv6iuyoE51U8W8bvVfz++2m1zLSM7lK7oxp07s2bXFnYLPNFKardjEHjXqqs1YUsBhNPORt7bWz0VTDJUsVScb31vxdFpM2cun0xOkRAQYrAFQSwMEFAAAAAgAzmw9XdU53UoKBQAAyQcAACQAAABjc3MvaW1hZ2VzL3RyZWV2aWV3LWRlZmF1bHQtbGluZS5naWbt0/07EwgAwPHJW3LkJUIk3NXTFJdRJJZhcT0ROqLZJVZ32oy4mtwceY3TsGLGZmYvd6N52YptWS/LW8jbhYnV5qXa8hZPjLbd099xfX77/gHfU8FQT684E8Cy3jrgq6ysLMA33/wvOSh1tAAADeDQ1/j6BGC7BqAxsA1qpvhlaxkDYZgfHUQFhnaQmqCzjoFFBiD1KKYlrrvYEuz23cFwh95yvVBqY/u1hL5C1zNda54cyovKYxfmYTxzxGA5OFBP5cmNDyv1QO1H8HbFRTBDcZf+4Jex/r0d5XAZ2/4Kca7h4uMi1KTF/AQdgSCfIVbsFzejx8eQ1WYuMQLkystX3nh2OA+r7Frrc2dLBVn6hl2881fiyTgsVO949K8IauU/iZJ+Hmi8P8gcZLlAcE8YLQ+LiERVeVweh/qF5tltJsMnOailzpKfr6MlMVh9fXVVe9R0dkl1IPs8L2a+vq6yIpN4M1HR0NI2piZmIN8lmWZomg4Lvyys8AaWoJpqVfJ6p9Q+qhamvrY5sADutidp0jSvtDCkLLFpOyl72mGDlCklMfelG0PbJTkfgs/b5y3EbZDzV1I8a/OU6Rj7QlXZRu1tLaonpUi3FUMpNnjWTinc6t0uzT0aWThzZ/c8oQ63Z5u4rtT+k5VjmZNNNLX8gFsVFe8MEVPvuoZb198DOUY7VRz73EO/A89Pn60El1vTqvyp0TTC6VYxrTr0mTW9JmIkmk6KklXRicFy8Rwh85bBewrKbJNRl+J4nEn93e0msz4dwr9CQYTfZNB/u8Rn0P60lH+oq91vI6fWH42R1zOhRDmtZgc/kUnp0gBZjbSRRNb9v2UsFrtRKAc2Nb8EIu+LJDFIdvciEdn0RM1HNj+HXm3k9oQ3ND7o91UcejgUokA9eAPfk/RwKsk7qe0tw5nNnyVfdRG8ZzujBctCb/SjNclVtPCLTLEk1EROsp4IzaYan046wtjPFt1gTaJNyJTrk12nbZfp2vGw5i791JrmbsOcqeaenXjbll7zC7AjL3ZfIbb07RFNtfTbj9q2DjjNwFpfHlitcetz3pr6xDhi7sMZ9nDCcka8QB2cUR9/FWfI77RPWq3rhViPscBULHc8OKeDO3EGr+KKw+p9HowB24y4r8+JBj6/TuuOXZ+6/q5kXZL4i6aDzsCiVTfGsvtiN6YLFCTPNzk3pjfGcQV2ygl8ZaxSXMkkKSeLbwh5b4w+KXlv67R9+VKmE5kvawDBj0vvZ6j5Mxx/uGC2LYIsmBPESwTzj1P3bi0/zYHvxnSDCCdKOvHCRxUD9Xs75KMceIdisDiz46O4WuizMi1Sqzako3DhwrsZsnBRsSoRLi1p2z9entXQH6n6B9En1EOKpROaydXaNZ0gn20xg1kT2pR1kx4f3SJc9ttUivL7Qt8drMFbH0WULfftYOMXgzlrORdVO/Bgk0Vcrgok1Zy1OmlhPJSnmyvVQhBOWrqU5htxpdopVn52IUMFFjoyXUYewc8xaajQLkCmf88KsvdO8r7cbGry5Z7n5j+ZpofsqrPk9HQC2ctF66syw04rf7dw079+cI83GiZAPOZLSw6nxe+UYvy9fE2BcbQZ44X2QN/rYTiwToKJrlcAxHK49FRAgpkFLwB6dBhXmkazWCFAgzPLylHcWSuPaGgI2RSfsjZr4xd9KkxYdjfDfc42zDoo0njkXl7unAOiKijGZeSgTW/QSQDA+z9QSwMEFAAAAAgAzmw9XYLpazflAQAAxgQAAB8AAABjc3MvaW1hZ2VzL3RyZWV2aWV3LWRlZmF1bHQuZ2lmc/d0s7BMTGBoZfjOAAINDQ0Mo2AUjEig+JOFkYHhP4MOiAPKEwwc/xn+c8p4bFhwsJlDWCvmxAf5hnYGEaccj42LjnazKCfdObFxsWuvnHOXCGfRkpOTNYJX2UguWOo9XTu5i6dgwrIzs6VzrWRWCC8/32bl+O2Pp4iibwf//4sxUVs0Dy6wmetVaxXw4spqZ9a0vb8+Lw1fl3C4K9Rq25rI5dHnV8VaG+lGT8rvntYjtf2hS6fn66I53RfX3ltVz8wtd+bqa+9Ditt/uZ4JMHzc1yf/vKRjik7wSRHl5G0rKoufzZpnKZ0nuWvLlaPLgte7rN211fPasp+74jSky+7s5ixcPe3sTeP3Nw80c/dbz/pSsIs1t71t1VeLotXnTir1ngj5mfwsZXHy9n07P394dGdx92J5/317Krv2L15+PMay/N611/3XxeTrf/z5/GOqmPj72B9l/xpMl8umCod+j224afn9fgNbq7pkxU9XjYct566qz2k9mOgxI4+9UCK6ReqcmFKryjY2xeaTjDcWdGnyWcxN5WS6Hl9gfIpjVtnvqSse99n8M1WqUWB6nuj2/uuKWc1uRm0pk+rnrnjQ67+uQylULyxtQX2AXPjjnOhdz1QmJ7RpPpuRMs0y2oHBGgBQSwMEFAAAAAgAzmw9XVvL44AqAAAAJwMAACYAAABjc3MvaW1hZ2VzL3RyZWV2aWV3LWZhbWZhbWZhbS1saW5lLmdpZnP3dLOwTGRkYGT4zjAKRsGIBoo/WRgZGP4z6IA4oDzBwMHC8J+VhcEaAFBLAwQUAAAACADObD1d39B0M3wCAAAABQAAIQAAAGNzcy9pbWFnZXMvdHJlZXZpZXctZmFtZmFtZmFtLmdpZnP3dLOwTExgaGX4zgAChtkSlsWKTsWKQS2GxXOS9zox7PViuBbFcSxK8V624vdihu/VEi1bk3v2Jk/ZWv2+xen72uIpW3uW7p2z9dqUrcfW7ry05N7Sludre55vnfJ+65Rrz/f+v7T1////DKNgFAx6oPiThZGB4T+DDogDyhMMHP8Z/nPKeGxYcLCZQ1gr5sQH+YZ2BhGnHI+Ni452sygn3TmxcbFrr5xzlwhn0ZKTkzWCV8Wc3LT09HSD5FNzNC84NTKxqF24M3ODEzOXtIxAxYHNGo5MIholBQ8cGi4u97D2WCrwYOVFRj6pkowLV7ICOVlkAgS8rmj7czIz8UxI2Lb29vaCx6fmem/XOzupLPrR2ejCRUfaa8zf8fYUGTw83CGsHXdmx8bbPJw8KjsezEhmY5WycAmYsNDoGIuUgkECg2Lj8242C4+3Bw4cyOzmVDKI2MDQ+PK6iKHKjN4HDKl3RBS9//Hu2fHx8YnJ2tN3zFn48FSdsBv7vz07D7y6tjn7/rm9u0NnW5QW3f3OOUWnfInXTKu7cqVZV99GbC2KXS+7JuLznYurUl/v3Q/M2mwWAmVnBXdIuFz1bZ/deMpwxpzmE44aD1pE5Njj/O5OFL8S8Fx1a0j4G82ncuUfc1mTahN7jybWZa4NfdhtcKxiRsuxixFzems0Myb0LX+4Q6HB7pTGkwkun1TupNyNnXYzbW4u+6yMJXeXxWat3nosNmfzVbXUsl0fn0VPmqgY+WRGyrSVQRNsmSQVEy5tzHw2u+CY5vM5PbKec8q8so7dnLqwN0yqPMQrdenkTRfTpMtjr31TLS+79PLF4gluWi+XsLOyMFgDAFBLAwQUAAAACADObD1dOmg4NJcEAABVBwAAIQAAAGNzcy9pbWFnZXMvdHJlZXZpZXctZ3JheS1saW5lLmdpZu3T+TcbBgDA8Qx1DHFsSjFtg9X1WlX6EHl1VLuqJ17V8cTRJkUTEyaONCEx4i6to2vNndTViCArIYkQrRIkm9Z9pnMUdUTdUtnzd6yf375/wPfmrRu2dvfVAZvye4ATSUlJgG+++V86fyD3HQAgBVicxMkTAEUpQKqkv38J0JWiqAoK8Hsqck4FKjk/NokCuWZrXLb/0GuZ9O7J2bN3Cm2jz93MM9ardiiyrOLnW6j1GLUNLbgXXMWMTCl5hUHLDCN9ts8UfnKlnMlD353IM+WXe2bLQOxtkMNVvsWhiWY2Zt50ny64FvWZxSg98D05UM8nAtaCmO5JhfmgA9vDZldKWXvoWXaC7JGWCrZRxMuAob1//aNp+o1VqX0P+CAyhPdcLSzNnfHb/NtySDyB3RbzcKjGtKaFrYsJH6Tb/SsH8Y+NGGkNXErjwHY9JxiuCjenJ2PEYz3pkz65xW3oJXblEeHWVNXO6hgjfFbAwW/P8rp8pdrckgTMF+E/xJqgsq+P9pZFdG0zov3Xo/y81WuCYFz0zu7C6Nkk6bDvOUKnBrOcqGxmW/G7qvP+uWTRrd45kkxQbWWKnn+vKN0g7RcRFhSq+DFjrXK/LEvcZFueafyzDiL1orwJIkeBl4EggeFYSq7jsYlRjpOmnVEmJO7FfKYraPxBFrRBJyTbqwNrVOjrVmT8DOaPnH/uEYc0fOGXX1dVFEBeDnmByu1bLA7hPaouQQ61hZZgBUVhpfiZuqXyBJmVsAoSEFVbnAgyqyWnWuEe5sKdJ6pfxtmjTKsy4e211TnRhyZPvIO+R72kePijqsqyVih1VDIOVU1HS3XDaxiECbP6Vv6f5jTWxKsHtXXyMOorbv6EeZO7LsyC2t+Oq28UApUjGMw7VOprNnw1vHkgerW+pVewT2sdzsfT2sbJLBpzoRnfwFrmsdbzt9Jub3A63aiRf0mSwbT23cXJS53SEZhlB1+TTecqmzs0dqm6SCx5024Dm29kguubuvVgA+J3BunuYiYoTGWrd40saeCLmx3ofcYX9DFvLypYYAYVuh9j3oARCQyBo9TCetDpB4h1HyS+ZLvP1XA6hg+l68f2e3ETrD/43i61GYbBIrZHPeIjroz5FdBejwdQ1mLHUE8GdydDuhNbppDvOXFTWGFp/DR+Vkrbm02QXY+fI6mhmZOJhheZH1OvELACuMtMy3wcGG23kInoYC7mYI5thd7BQNw8BRqEWyjLXmcsUykE3CI90gC/xCDO2H9u7S8Dr7EmG2I+1SkEs1a4BTNgsbtesMNqP4vA3hSqqSV+YXrRWTtsxAZ+awCzwd7tFUo4e8MFRM7BOIXL2V9gEDuOlru5x0Nb6VDp187bdOK2JOUa53C3P1gK2OceaqkT+YZzx5JWx1PAv5NUSXOyGmMQJauoZBl2hfxPTCfl6M0UA5Xzp95d4KkkR5HWXERHd3WunRYIScbu91TMP/EA/MY0BdJ5oCHTRWXGM91RUqluhdS5DgLmkSCf72lC/a4bXb2cCg24/yPM9q22gUaWbyH8dB3T1VxXnO3xmayKVNR8KicHAP8HUEsDBBQAAAAIAM5sPV0F0wMz7QEAAM4EAAAcAAAAY3NzL2ltYWdlcy90cmVldmlldy1ncmF5LmdpZnP3dLOwTExgaGX4zgACDQ0NDKNgFIxIoPiThZGB4T+DDogDyhMMHP8Z/nPKeGxYcLCZQ1gr5sQH+YZ2BhGnHI+Ni452sygn3TmxcbFrr5xzlwhn0ZKTkzWCV9lILljqPV07uYunYMKyM7Olc61kVggvP99m5fjtj6eIom8H//+9MlFbMgLm+S6WqtGasDJkuen6rNhfQauvr4o/3CT6+6pW5Jr07ctCd39L81yRm7pPVnr7I5dOz+XX/kpcenOvufg/l5yPhW74jFb3qK+zbzx6dMx4s9O3CpGVl9ZN1rc7d6bQOL1nnr213ZkIk8OXlmku8qudVRp/fUpieQyvtUHu9W3B9313zH7wdm+j7Otpvnt2fHwc6qk8PeZDedYqr+mvRTVCqorbp02Pan93x6T89b6ZzavV78ru+fn5xeXV5pIytdWXp1U+1533u6b28/eDz+Pla20rvyzMNQ8ofV4brlAmnKk+t/GZocW8ituax++3iIRlPPQT3dd+v3Avo5l8odSr9MQO8WkRC1p4nXYs6DrNukMpSFDzhlL3iZ0Wj0t4F2U86rP5NkOy8xLjzjkTJpdGTJhoHhQhV+h96ppKjn/Xt/uNFnYRSxvC982QTfNsc39aGl8183Gi3bTMZzMzlq18NouDlYXBGgBQSwMEFAAAAAgAzmw9XTW80AeYBAAAVQcAACAAAABjc3MvaW1hZ2VzL3RyZWV2aWV3LXJlZC1saW5lLmdpZu3T/TsTCADA8R3ycpiXu0o4L8Pl7SkpPZg9RHLkMU/y8piX2pI2ZzrTrI2tY/Ma8tKV877lrZnRLsY2Y0oM251S3lnnJe8mrxm7p7/j+vz2/QO+Xt5XHJ1uagM2lHcBX21jsYBvvvlfMt1X+g4AkANsv8bXJwCqcoBczXDvLKArVVUTFBbySOJOAaq5P7S8C/LM1jnn/K7X7sGbPGPja0WO8SZe+RYGNS7FdtXCAlutHvO2oTnfwouY9xNqAdHQcrO4oK1TRZ88aafy0dfH8q2EFf7ZChBnB+RwdXDJ7WRrB+tAZlAX/Dj9se0HZvhbarhBUCysBTHZQ4EFocPbo6eXyji76GlukuLBcQ1ck0SQAUMH/vpH8+Qr+zLnHvB+XJTgiVZ0mi/rt9nXFZBEIrct4c5QrVVtC1cfEzPIdPpXCRJ6L/Z9a/hCGg+24z/G8lTxmhxPkI70pI8H5Za0oRe4VQdE74nq7eURVsy0iEfYmhZ0BctP8kuTMJ/F/5BqI8oP7+8uSpgnrUnOhwcF+cuuokh8/PbO3AfjB/LhYBNipw67gqRu7Vj5u6b7nkmKxLt3hqwQUVeVahDaK0k3SvtFggPdVv2YsVq1V54lbXasyLT4WQ9BOaNsichREWQgyGA4jpbrdmRpnnNJ18k8E4J9OpvpCRq9lQVt1IvKDujAmRcF+xRbPIaFImef+GGRZk9DCuqri8Ooi1FPUbl98yVRgvs1pcihttulOFFxdBlhqn6hIklhKbqSDETVlSSDrOuoFHv8nVy4+1jNM6wzyqo6E95eV5MT/8UyLzDie9Qzml8oqro8a4lWT6fiUTVMtFw/ppZFHLNuaBX+acPgjD2/VVevDKM/5xeM2TT76sNs6f3t+IYmMVA9lsW+Rqe/5MKXY14MxC83tPSK9hitwwUERtsolcNgz70gNHIWBZy1gs20q+u8Th963F+yFDCjfWd+/Gyn/D3MrkOoy2Xy1W1cmro0PWR2gkmfgY1XCpENzd0GsAHpG6N0XykbFK2x2btKlTUKpS9cmH0Wpw0xr8+o2GIGVbofYl6BEUkskZvc9sLgpR8gF/ogiaVbfZ5mkwlCKNPwXn8AP+nCu+CrZQ7DMFjs1ge/xNjzIyGFjJejYbTVeyOovMGd8aju5JYJ5FsedgInLkucJEzLGbvTSYpriTNkLTR7PNnsDPsj5TwRJ4J7TLXMYsFop7lMRAd7Pgdz5CgOjATiZ2nQCPxcefYaa5FOI+LnmXFGhAUWacp5pbW/HLzKGW9M+FSvEslZ4hdOgaW+BpEuy/0cIndDrKWV/JkdwORscxHrhM0BzDp3p1cs4+0OF5J4+6M0Pm9vjkXqOFjs5h8NbaZD5YedV5mkLVmqK+/LTn+kHLDH/3JcmyQ0mzmStbodA/79QJM8o6gzAlGzv5uiwK1U/ol9ST1+I9VIw/TYm9MCjZS75FUPycF1PdcTIjHZwveGhs0nAUDYlKZCNgWasT00pvzT3WRV2vZIvcsgYD4ZsnJDFxpy2fziOQo07OaPMMfXJ410soKL4Cfq2Z42+tJsvxWqJlJV95GSEgD8H1BLAwQUAAAACADObD1dJgvjdu0BAADOBAAAGwAAAGNzcy9pbWFnZXMvdHJlZXZpZXctcmVkLmdpZnP3dLOwTExgaGX4zgACX8vKGEbBKBiRQPEnCyMDw38GHRAHlCcYOP4z/OeU8diw4GAzh7BWzIkP8g3tDCJOOR4bFx3tZlFOunNi42LXXjnnLhHOoiUnJ2sEr7KRXLDUe7p2chdPwYRlZ2ZL51rJrBBefr7NyvHbH08RRd8O/v97ZaK2ZATM810sVaM1YWXIctP1WbG/glZfXxV/uEn091WtyDXp25eF7v6W5rkiN3WfrPT2Ry6dnsuv/ZW49OZec/F/LjkfC93wGa3uUV9n33j06JjxZqdvFSIrL62brG937kyhcXrPPHtruzMRJocvLdNc5Fc7qzT++pTE8hhea4Pc69uC7/vumP3g7d5G2dfTfPfs+Pg41FN5esyH8qxVXtNfi2qEVBW3T5se1f7ujkn5630zm1er35Xd8/Pzi8urzSVlaqsvT6t8rjvvd03t5+8Hn8fL19pWflmYax5Q+rw2XKFMOFN9buMzQ4t5Fbc1j99vEQnLeOgnuq/9fuFeRjP5QqlX6Ykd4tMiFrTwOu1Y0HWadYdSkKDmDaXuEzstHpfwLsp41GfzbYZk5yXGnXMmTC6NmDDRPChCrtD71DWVHP+ub/cbLewiljaE75shm+bZ5v60NL5q5uNEu2mZz2ZmLFv5bBYHKwuDNQBQSwMEFAAAAAgAz2w9XSHTXPvoDgAAQRAAABQAAABoZWFkL2ltYWdlL2NvdmVyLnBuZ01XeTzU+f+fy5gcoWJyf0pbOpArxPDRWqYSos0qRluz0SJyH8VoVklpJh1yK9eSyDjKMXy3kkmOmJgQckTOiRjn8Ht/pt3H4/fHPOb5fr+fr+freh8zNxzsbKQllCRQKJT0YbKVIwqFJoOPAwEPZnrvjNaDrw1+ZJcAFEpyM/JBo5JTt4JJnIflMUsUquT25ZXjd8EYOkd2PIZChf+EQtHoKNTSOvgeQ6GC9qNQ42dQqIMPUSiib4J7vTUKJfP8sJXlidDuyV43X9eGMPFvec0Kg1dPaR92eUxmzylvmcp7EuD0Ah7opN05+pO2rHysnCZRAmeywdYqMl/+CPnPt4+13umcdWtrbJfN93tEJrTEbMh2xuHOyn8sMf4utbRyJbrUY/QzQ98jPWzEty98pW5d5YShhQVxfY6x7vf3Oj1lfU29ZGZWxkwqe/b52tXltSKe6YcFi9rqnSpyTNvgQL85h/71p1FrtddR6A0RQn7O0Zm850XLGrJM2wPG4cb9UEiVdiclrANLow13hbP5qo0ra8OrUfW8kE4zFIEc2r04faqwbjHBAoN+635AZaNML6lfOMOQNsNsEnS/CCZVtKQt2EDQ0rtlYf7PQXWmbsQMdsGIHPqtkQRn7VFV//yXP/4gEci1Sa/KbuYqM+7PA+7IRq52crmkhVMnnfYX+x4y1TlyXsbmBoOlhtth+6y8qqBQHP32uRGJdOUzf0ZQt5YSbQ3PTs1vXNwjWC4u1pywBCPVue0zaUU37de//ISNpw0Xb+DQ3XbU1tYUIrbuikwn8QVpx+PGmAQ+dRxlXyIfowHN4JduPbf5ZQDE06M8/OEONsw9o0aQgSei34YEDKNqLQ++lEe//R5GN/P/1gf57LaCZ9NUXytxZnoNT0vIMc0YNLNQQ2afGoBEOrZTvN1En0BOT6FXiPeIUL/ycBv9O77y0lTVtS1gPKo8vFBDukqjJgx8OxO4aUEQSxs2qSOppfIZIhFnfX2sLwOCkoYzDfK/IauVpgSflhrSdqiLKP7odUOPBiZBGEb3rmlOem6D27GSO59FYYtWn4bMzAADqjqWNaVtjqhNpjyoXgyNsIJZdb5MaR4cjsDi22o+AdFvEJ0rvHGJCpFKUb21vMiiemnJROQ/u15MyZdBIMd5lhyu5/eHvvrfNqgrKqDUJ0gupMUQk3D2tsGB+mAE+TtNakwFAt8EDOth58lnfOHqKF4aPaajmZUjP3nR7HZ84n0BjbYvO2envBcx8vz/YPgBt1ENWZknuuudgaB3F/6QESzrRP3xDFmamE/+SGdzg0oip23wUjiqib4+/UCfWmLi0ISpl2giIKD02GqLTtSsE10MwypUOHLZIAeFdvlFcvSM1wU8hhU3sD/kbhxoEZLJuxTFYffMtnsYHFW+K+S9mWK8iGwj2Fm5oO0VK4lhJTQd8/fZi0O7/DqidU2Zz/agwXBnG98+p/fsCxCGoPEJfgOO+pQ2mSf0SVH/xHoqi6OSkp5v3SMljnbp+OzZskk9ZgCCnqTYde9w/t2YwCkIZ1ManaSqZ35DRlUsAS2wT4rAGdfTfj8Z6OZdUzSqQeA0gtGtyNLHZeI46hVFomft4oAXHo+jugFccdIZKVmhzhCmed0lFY1OsqwQU8ohQRCXUwFnISZKSQqe9wDHNqs/40g5nOUlQ+AYsFTbc0Tg9s6D2Ud5arLMfOpB+vnAL3FooGHzQN8zuKol2hWCvj9UlGpPtSytrfGGYXhElzwnnHmXoTkFWOQHqgYCNzrNdtQzATPTX3chXBqjlyQladAbqqKs8+QKDp3EWV11jesvmemLwGNxVG2XWosi9mzBPyh00tFrG82VeUU9IcAmY8Avd9k31K+j0ZDAoYLLYFxsUMEDhnMNLJyjot8Mgorc05vMLAkASR8pvW+6+NEEi9HLoRQ7s+FPLYqyzN0d5oMdCK3sT2LsaaQKRtDeqKgyY0B7OvCMAp9C5k5ObZZSd62+KAvDO9Mora0nqyv0gZeRjZyucLTJcnMcGsTl3IyXX9ChGKAgKKCgK3PwrecWhrarHuHH8OxcSzUehaNSDCVf81qFHBSN1uT1Wz7syvMDFZxfcdINGibf95pQ2ojRKz/Vr26YCyQpT/mMFKOLy98t4ZGTEytDRIvLzRkyGL1iQMi4Za3kBESenqTHRST2fxulA9y50BDPm0fq5xqPrQIt7jC/ikyj3TZ+waCT+kqWZucZpm55AjkcNbKBUeewmrwMGN6H4pdtrqhbwrnOWWslygyRgnu8kDdRt3rfQg1wDcfV66oCu9SB87r2fvWGEJ63lojDZ2TtdV6dAe1+MiNs6zwkyzymKfwBmo2DvWu/zqu5Vk/bi6OT+pvOOMytToDLExzJ2QY6zftMOMk9OJy99I9W1EECxxrjX+ENHywHO1//2qukx1yvtAgYPvB7ZGTR1wUbBFfos7Vd+7ICwO4LxrA+Cw6JCFm8iXq/37QhI99Pc3lA9eexIXnbYksRe1HYNqeEo572Zeqo7A3Wir9kCfiBEfo/ADWidFfWnTcvIKjn+Gwor82Uv/wK2GUNCw5xvUD8ml19TSJz7sTmXB6NlqrCFHsXgWiLnM7NlY0ZQtDCnkr2+39pV7+QcnkQlKK378MPU6fzePrZHsljiE3O8FiMaNWxoKZBtHgkWMaIjUd33Uv4YdeTTCHu4esiU6mO/0o5sv4j3194SAH52eXPqiHhHdvt0ncOHBzWbsldt4mVdkZqKcjyu0+fvO9MePe9GDuMRXc9ONcwctN1dK3+ZrqBLHNKM8jY2UitIUsy0ewCcFdSFtg+pyTLvNuk0E36oSVcO3HnVSU4wqKMRkYbA/ldq58f7AJ34ukjQfwwv1+nwMXy5p4mv2us6mPoknj6fkS3POL86tJourYsM5e3OY/HK4qoAv3KORHwKZ4XNT6GQXfddmy+9PykM3LBIjSRyUpWT/o+WabP7vIIa74NklJ5xJs2CZB1wGOHsNaRFX5EASLzoUvfnV05mS+S8Wj9KgTPgElO8A/AHgt61KvfYyS2A8QldV1/JVK6eTfYFyZs7UuCWyNbIOhYcYZlgARo6O6gsifIRIrjuCcPtB7BPY4FJvVf00JIhyFIOYVC7CZ99/uj/i4Ow3o6FnSjjxHcSqN5t3xaBUX9SMICvzd3EeNcG6YVkXA7VnS3T6ajQZ0d2eogO5Il4m1XSQQelz02r292eULVXhbs1qbWZvnK26XgzjiQ9xu/wd58fg6o2hTz9namDiLNURM1p+ylHa8LOGmfC09olrkY5g/DyRR71tM1OUSOmjx0lWbATocDXJEytz5bWltJV0Lg3cvzI6w8kU9KI3ImPIxTd+uzT/aBeMtBFnclNe4t0IBt5M5eZDnnw3j5NElUGEN2J1tcpC7TF9nDxSC+i8EZfRowStJCGAtKUWuVu8QQyo4e9V5BNgj852LezZiYzfVFCx0579K3gNhti4+OvTn3RaS5q6vmEtcJg2GljQXld0zExk6lYDYh9lanE6MGdqPRF8LZvMXp5OkBERs/nMYgbRPBNpIKwsNVXcc246gzY+VTMaL5CL+pqjzwDCi3pJr8OhcOlo/hqHUW8lwut77II2Lbe1s4XdOMrRa1nLQL66kBEe21t7D76E/61KLBUz03d/Cl4FDmHdo+EjtST6mLQiiTY+bZJ7qxg8O3vbeCW6TwyOXb5nWQLeu5HUp8YKdQl8uVjN6Jmf0o2RBH8b3Me26TGU0r1GV39kkBRms6yW01uTsFDaJ420KSAygeN/zyxlDbxHyjXXG5EfYUgZMQfynEJyqwh4sa3sihFBMlJXfFuS8MNMbloTmqzBzlIevFNYLBJqZhLq/WAjOGZfVn7KkNVx0IFQOuzI7//h/c17vV6OWMBIxFu2TpXvxrSJ6Gx8zyW9Pz/XunOn61RzNNoaMh011fVjSYB6HR0dG4kOkb34RynhCUqGB/srKIz4CXaYXHV7YOAIYZ5BX4H5e491jxlSicozi1mPfkAFsglCOrMvPstMDjBmzGaYUl5X6JAHXTCsvL978Ev7fD4M7uU//p+GjdAm7IKszyCoXpWYCUEYQktWMjJ7mcIQeyuoFljXS+JPSrR79GV7544TB/DXGIR1r3auBZd/N0YBpw0EJzPXWqMLy0pQ7fjh9+ezcojwc22oFBuJaWqihV0GlubWXm6qKLjM0iBIEdyr1jVaGBAwly4v5i1KnuBkQ/G+1SLdBFgrwAdxZduRW7OJRmaq3MkWeWe6mH+KSZ+pZFu4o4289eDmkmY5cwrOCpc1avF1sarJUQ2or59PIr3yiPbIRXyh/iXgahilGvdTfExoKr4jje/9/BlL25YSNcRDMLGDkRp/ypNoyriQ3DsEaSeBE+bmsxx/GzOGqzfnFGZ3zDzLyqIRN+TCsMG5nnqrwXy5bgxGxucPpgbm2cKUlWYN48/Ke6xna1K4uP5PD+OOoDkIu0fzQVHTb+4WyyMhcikuXBRs04EnCOwe/Vr4Jv05raH55NxMvDyTTXI2XGmx9ZijF3QPpaLVaeTMkdEpx98buDSRR3I9b/o8YhVWw3yP04/zXq4laXzEhYW+vLqdSxN0OL3NPO8fscLCCigl121TbpPbQt6LA/L+h2DNpavR7Sqd1fAAtprq6u5JCfZZxP3trjYAStCPO3brw+dpFMl8gMh8+PKa0ZiA0CF00VxpvldGu/l8iJjeOpb+qTYmMtInPrFR1MIIZ61LYvzcb/yP6txASvS8GbLdWpZwgnZDg5OfX3jB7DKn+rMXfZa2fXyAGlDlpTYPYEReJ1dAG68mGh1yJ3Syy2A6M3MWj7F+ZSpj983i31xntLlb9VmC5Ej+2BsuJ78NSR+iSC6uvoOHRS2CVr8UuZp+DzlNQbsaH+67XHceM4ZD02tmFhWvGXTDs43bz83jJ+7VtPPxhehs/7eAnKwGUXv93BHNJPN/leBpoth2sUp3aCf7+CxaOSBnAMrSl0pInS8+SJtaymOlOxNbVrou26upJlpjdc8Qx0gS7jsA0q1Wmx+voZe4LASfoHEoJ4NSjREugwweTYzsgXAAsF61iUo1TGM5Nr95bA333U4V/srIoOnbn6f1BLAwQUAAAACADPbD1dDO7CAZ4GAAD7BgAAGQAAAGhlYWQvaW1hZ2UvbG9hZGluZy1sby5naWZllGtUU9kZhs8Jh+QciDE3MIQEAo4xCYIRiQYpMwQUCISLEhGYOIYohkHQQLiLQi4mkCACZiCjkRpFGy51rDgWceEkcimD0DozSqmdjsbLQEHLWrqsWmrtYXXWKtP+2HuvtX/s93m/9/t2gjheGJnLAlhAHwC8f/++r69vcXFxamrK7Xa/ePFiYGBAo9FERESAIOjv7z88PNze3v7u3TupVAoAQNB779Rt0ow4Ufq28DC+B7h09Rby9ETPdegClp4FoBnimJib3Ds3+aukJAHxjC9j57kdyUQL1c4hXGBT3HS+IGT910UK1Yrqk0P4DX4YbNQHnhviQNslQMxD/pkYly8XkQ6BIBS8sVgqGJB9I8x1kJoexrr+dvXKPiqhojIhOhvEKqmgriJRYWCWw6LoVj6UKbPJ6qMgbzyu84Ltl1EXuk8nOkznenrP9DGt/Gtflq5pSVQ3mEuyf5FYG6ahjDT8tg262ar4ipJDV/wubZtyC2itTcjeHeaMvi96kLbdpjb8CMzJFEP5YZHPotXKV7Udextf5j1iwtM88okpw35g89b/8U4DVqHeS1DvPV6C+QZqN66vwaLYkdiaP7arg3yeV3hAwg7lztk3hOII5dYioMmXi6M5yJ0pt0dKHbLJIbfh1o595gZRDzMRC0+0kFlGeH7S+dx8aNR4+Z3jh8XHEBbU6WsBrf5YraZBZzjR3NJ6MqH6MOm/GEt5MAHCTxjKGMH8CkZJtjNFtz2I85QzzmEahXYr9fIrOHDIlgS3JSum35b02/XgRjAfwCQHnSZu8ni8sUyuYRu3akUwrZqyX/JdDm8Y+UR+sD9+pfkbDJh211etrko6IqVCWE1qWG5xljo/jtCSlcRYhoFDNz+AhGJ8ShxDprIj5icJtx9giXHlNj9tvaguZUbUFXwHCzUmNdELdG2itR58aRPdeYcHKsj3ksT94rNATrwdTvdNSQHcDLWPQjlZnPnBZ6f/bnl0zP96+Zug9oVFAaLRen10RGtEaoF6RL9MHbUPkNE0AChPdRnsHhTy8finwOpPJorr3FkrfkRMH9+jc2R+oadGn79uAjN6b8Ww0s0erkf8YAPL9NLRI2Fe7X7V9bz6K59jlZJ7x/9g4uVo4LpB3J7XzYn9A68GMKatTyh5O/FeVRU5pcjB/1MOQJXrmmmY7sFpSLfqpggOn9h1zLXtIrvAs/OPJmdsG/shpuKoaRO2RyFkYC+6VPKIkhoo/mXdy5QTH96+9fkI/sbDdQpJec1HTyJie8v1D3zHT9vTnfNlw5F/dYZ8z8Yh4SBcySYgyIFVBjZkQnbu1iLlh7xMuENgiwo2leRK2cugVgIgGkUgCnUYDQNrp31BvLLW5s7Dbm68SzxHXSUrHAnl4jI2x1jYN65HWELkY1VSTYbknGxLtNFhIemTvnAcsPzj2RYPGBryI0R15A3X288Kx/eOi+zCtNGCGMV6e8iWgMMIpbTKT0uBS1fX683GGgrhBO14aIAXUpSKR4qTl/HAaH/S0DIBUCHaoyGw0F+xOHHWXcW6djzfhOUNMIzTOaroCarrLm4jrt5f7jwJ+jbE4TQOmjwWCG5RAdQspC9SkU5h9MbekudEe3W/OPWZ0PohvWwdKePamdLg319MszKlsrIiSo1PlA/spRMGHuUtA8Cg4v8ZksqlWfV8/K37KlPUvDuhlRGQp9eI0jWKU9wvL7uCg9Ta2Y4RtyerN1bXKnY1461tTvcdGz4TMiCCYg6Vo88Kj25cNyx+dsPfA//0PuQ6uJrd2CUivPnheWaxoNQLVB8kV8m4e5jGWgpWGWDwIcBNNSXNAtLyj2PlT6OibO7aGtIvnP/48H05u2pPfsesmMHt5ki8gxdClKm/Fs4SCwXDC8Hfv8GYJc6LIlaYcXZNzJqztrQYi6eQnkpQSkIGaQ4dcehrXRsIzanaytTrvQvGuv5UgM0soONxezfTvXFi/5/9FjCqvDQoMn5nad3gm47PqbdZdSrkip52vjn/2vaiTdLiogeVlxY4OtYm3ePXPSSNrm1hpp9IWHtnQZ3LIIAxcvOp3aF/Lpyt5tddZ3m8JQfsOan8jbf5Ux22xBwkv0nCQz8zi0HrzkQF1WgrTtuzWi3pozJyzXcu7pNO1a5xvW5uOzzjMGkbna1XyQlhM/VHMPVBPM+xDVYAY/FTsS5N48ujzkuv/6XL2h7OIHh/+3DiX1nTeO5ozf7ONWCk/Ag/3RcE4wMhzb5ArEbn56E5mqepTgAruJCZBET9G1BLAwQUAAAACADPbD1d8W41wroBAABuAwAAFgAAAGhlYWQvaW1hZ2UvbG9hZGluZy5naWZz93SzsEwUYRBh2MzB8KOM4f9ko2NJDDtjGBb7MbyqYLiaxfC/X+z///8M2IDif24/15BgZ8cAVyM9A2ZGkNBPFlYuBg4GHZA8yFgGlmCBk56r93YInNn67LKBx702loOqXUs6F12zCsuXOi/G826Kwof2w0eeM7M2Cz3qLxZRm+6m3p9ukMDQ4L0162CSbrT2ooAJFZsTDGfmuDVfe/qyRXe6O5I9jAyMDEJAyMDiJ3BS8/gCi+jZKwWuqgmyfKt96DHtMmeS9u19kjfvzk18ECygYCV7/jn3u4Ij8ye0fzCc2XrobcEBl8WSWlOLpioxMHRuO/W16WDSp7cydV4X5nLgsqIVbIXhVTVeZlQrYgMfCDuiWcFwQFcAbgUfO5FW9C4EWpGpeVWNkwnVClmGB5cN0KxoP9zrALeCiZFIK7xBVmgyXFWTZEO14m7hg8kKaFY0Hsg1gFvBwUKkFYyggHppeVVNlBUtoAQeTE5Es4LlkK8C3Ao2ZiKtOA8OKI6raowMaAHl+CA4EM2K5oNnE+BWsDBhsYITixXOIF9oKl5Vk2VHCyiDB8IMaFYwHVwbALeChw3dCmsAUEsDBBQAAAAIAM9sPV0Jn70GghAAAI4QAAASAAAAaGVhZC9pbWFnZS90b3AucG5nHVZ3PNT/H//g4o6MzJAdKSurjMhIjqxsZ4+sI5Kz9y4ZZZ69L7pDdUa2IuqM8HXVkS3pnDPisn/X74/35/l4v17v5/M1Pq/H+/F+Ymaiz8zIxwgAALMB9I45FXeoKxdMS/1KoJaxVIAEQu0eAwDLwL9FkyfFwg8AjMY+urpmZt4BwQGPvQMChQ10dYUDgwI8ffweAEAYodQi1DaHwq05T3nAaq3zbet1gV88ICqGBg+z2VWxvQBck9jYtQaT0xitObkulECtBhKmGaGlaUsVku1e2k/TYOlWDiqbQrOolugIMol09PWoa61k7XgsfJw17gK7xPOfVb6AqnnyLbVvQlmm0IFP3XG0XNAFkDDbT9x7r3ODALBFFx4WE9x8+5imKQCgBQKnZS+zDy2eJXaYSdgAws+BBVH2NSaabHNgWNZymBMYvgg0W7z1YARyAcAvPEpHFGhgBjb+GGieA77V58zyAN+qLtWDgQwaACmpf5lWqxNwsYo3l6btew9UoLVEZUF9jTRxdq0K+rRx3eeAkEzbbFYtFyAOqSM9Agir0AK6ghyjdMJGdBXXJ3sX6p0Dk9uhNEAfLm+04N6kImd73he+0J2thSWRpfd+r3Vcea6yeUJWREsKisU4oGt0RmPnAYDvYKL/VOV29trPlcWfnmt+5D+DVafwrQBRTZHt+dOuZ7QggM1knExwXl3F0wUO0TQjeuH19gDBGvCeP3BUnIFUwBi/RBykh6scawmWVZoN3xK4xMjERBJ3q+y+vpyueaa4GLCQHrNP9Z7ORGwBj4q0kJi+6sSTR64PQxrNM9dwIB35h5Q1sdOh5NiTzKsTS0qvHaS5nm7bPmk3EzUeCn9n/vyOyKe8Jfb1WIVtofwTSE4oM4BOMe0zaWVowfn1xWzS0Kaz2E6GAFoxuzLP+JieA2xeSgrhFADI6T3I0pKiAUYLapYBoOvXRYeXuTxGH8EAcKci/lqzNsP5fk50H0tJv0BXHw+tK/0drfOX+26x6dCvxF1irLyYr81r2af2DdTSTMdXcaFokQ3bL6/CvLbA7hBPDOShd7lY9v5iVwoEpD0M5nAVUUu74Jb5TXQMzIPMBIm6QpVexNUIr6dx3hcdHA6qoa3X8X3uCBXbkQniVM1w0DrMnhkWVnh6/LRLXz43/s19uv9oEVrvXgrxPf1Y8XgiWInVMS6/Cj7BhxXUiGutQk3c+4UIBqKfZrrHTcizeD777urwLFXP5Yktn8QQt/uqrbJ1lrK7gO3NEC7+vjJXMvgybXocxwbYKYntvV9Cdra+rZGt7kvxDTEsewfYBpKYJP/+imjOS1OseAT7wUCYm9rrbNu7aIlNEUGRMnGnKywczjnQyyyfXqyYMIqIZysYMBnAoTNQmRqLGs1JNp8SIwlitv+nuRXwmzi0cMHztmzWbNMXR58+rLRxqg2mLRlBqi6b1+SyGyo/uL0Kqi1X0EFWNNwfrS/7D9yQplYOM/CvCDGTs0it51BCFImPFnPr4mpkqqe/FPl4+VC85daDOyA/EgX1Cr4UTMJ/MayvrSf+CT3PnMKcOAR1k+SF80byoi628cohjerOTRUghy2vf1XgR3oVshYGWNle278WxfX8M3ueWp51XkzeWoOl1WOr29PhDUyWr6xYXzlZR9fdtXprtlwP+Y/71XS9gFVn/Y3GMfNQ8yyz8fvO1T3OJwmH7sxvUpLvVqRAqy3d2z7yZohwf1R4sG2rgw+ypiNKwwuN3ezfHGwYhZw74g+RizSy0H3c4In2fO5Z+vPRKA3Lx9cLW6rfSwzHRMaYxyJl6GRuy7zG+2I8MTGYm4QIQg/BjRRE4iYRCWREYKlWqXTpnpq/GgUB6bjRcb8juWMGMf5bc8qdGL4O2fu8x7L+Y0J/z/9P9R7PbzKePCF087oS+EY2r5+8ivvWSLb7L3ihT/vEVtLiyws4747nA97VEwbVV9olNlO9lpXDeDQ90QGX3NBKcw9m4bdc3XwUZmoGagZXeq6O5sKLPDsmsFPBIyPD0rPob+hPG5mq0yXwMtee710zxxnJtXolg4bpN9KH8gn5Ubhz+cb5FHShtaZ1uPWe9Ve0Ad6BKE30x9v4mfHbFJ8vVivGtb7EFGMGQor95zmXOLOuTl7ds3hIkN843mDcKNqgJ6nuu+6L7/vvjwuMXGIXwKsHq0cFBSNGQvwCu4g1i0of6gfqP6zbePF7VT4u3VXmqbuXjWMvCCngsfBHPUU9LI/A5a3ybXZMtkztVRd3Fs9ivvv/92NEYzD61ZGxbDH/J8cPGmTtP1sU26VHI8ulqGLU+93sNTmnECc7p6NuQdO3JRJl+Ov+wzMD9gvduEgXNU2NB4dj63SaHzVpyyPKU3vqekTnNXrEYvAxyBiG47Ij9UPcSdbf3sXwHe5tk3MuNP00qzTd8Xzxb+ngdEIgJKiWQflcxrlOernzmlw65yHMdkJBOQF9PDv8B+6Ks17SRRNcn8GlXDD+w+sjEkaC+AuZKePgebaYgLoDo/WRVnDagr5fWruQDy+S5yCa8+o1hQbZ3/exFsGPginSePSK3ZFXd+Z2Vv2zd+ozvq1BIV5oXz9zP/eN4va49ob2+LDUv3rbBezBHJchpCcrA98GNJ4sP6Zd8ytSLFkpsswPdm9cna16x/NzfQxXFnrLTtkuO0oluZC94M3t1URhHTO5i6arqIfGAhw7ScXJpno9VRlV91+3tRveevGz1DpvX+WHerTuoXeK6V3ER0WIqblU+HPeF+/Edo2t7+Dn0OPfH32XUc0tyS2pNmf2ycdKfb3eJtlm6ikllcO8Ev7T/zN/TupnyorYwePdGS6/ZKOJaqx5oxkLt5HcS6kw+4v2Ye3QbijsP8V5z9PfB2JMCdxR3dnNZu3Nb7+1h9ltL4j26nVyi6Vb8ITKyjuad3iE+WxNRuO8cW/yT8yWbM2tdnzDZ3cyzRMna2t1pRJslPLqcz/hHjb+gb1z53LN87Ai+xZM21vHXuPJc0YHol82/m2+2/5zycbEeTpqL9yfQJgzbPtMIkKJNcSHaIpdb5Nht6/29JeULWYM/3bGKr+zv+FccGWE717mKHb08yidsqsyyX6kFT2zU3mjej+iNNYRZ32CedXW812CgO/9ERq5y5IowKU+R87d6GqRCrOBd+tF7z2c3Ez4kcXnxt/R+zPmR7t+qOlgWVZkbSTDvh6Z6Bsc4Dfb1Nv7BuJvfiNDEKoWuFocF0AoJhWFtgTCrrG8117tvzJfFxW5bParcuzD7IfReWRs2x6YCA2XmlTrRaBlqv0rNCq7yb+eVZcKOAno97SdxZDll90RQ8pZNmUVpZIa2wcrCTnLKA9UWanJbY3/kLPhFKNjJNzxvmO3l+542W2e4E2jNmfKp925tSzHra7AP6IUtxnxtnsYjUYN/ZjAk0Vok30A8QEFR7K51Rj8x5ioPkGeij307Zt+/PXvV1nH8vBu8scN/raHEj8utYt37P0N2SfxhDJuGs06RmSFNR33EE5+Mxyy/o7Fnr5+0Oe/8Nelz2X8gx0rmQWSWnaaezaVujipP6I/LXZXLCOrVEiIn5mve8djLGcR9QbFMf45xvosnPj41dr8ydLRvXHb429bTAfp472N4fW7QeRX9U1qQ2JDQl1j4RrbdceYsZlocju5Y36oWwgpeax1arY7ceg+hPpiStFcizo9lqMk7R6JT5YrUl+bwu5Qc2MAiBAHgLhEADg4o+I6ACCuA8BvFwBQKwQAnoAXzoN3AeBcp8Edbcswwkapoym/PmcKihcjL916cO3sbAj727hYklnpfaGc7nG8MbgGVo8sdvpi/W4X2SI+ph5dBnfTU8/KnNPw8txPzZmaWkhZXl4Wysq8cVR8++QYNz2q0nf25Gbj6c29sTHP2MDXUX0+WNkM59hIHF/1npSF1TR9LMnzlpNmlGfGRMcljIUheS7WJX7iMG/dD2vJqs/j3Hv6ibZ6D17w28Qrsfbwzx+xV+l4PSvi4q+lpoB5W0esLAp203h3/0dkPjcmvQF/ZYAVG2KJuVmJmFLyWhPDc2G6m6dJ5g2VSpjlYsSZYq7vVi3C8Wuur6Qx8aJYLZ/hVEdnSHOdZaI65uvG5v2G/mo8PIQiOb1wn1iqzMJm9s8gYKici9pT69Smmi2JiCL8JaukSR3wUUP/I7DPK2UqNuExM8K5voENCOLB0miYUT09ChZKaNVWsWWptSIO7sQnri7YEEN4ck9OF5MG6XphbSqcU0qjHmru2331ePmP3KluhfmJcIw9iJjLPhUUiEGkvz4IDO5/E0/27W7JOzIdm+BjZBK5uSwfrUF1ohqCQhOfyTbaKlI3oZHqRPI6MT4Bj4R4QOlAx/BSZWejq8zj4XYgCsyLpF9qhNr4SkeGrUlk39Ysew1bcCSSLmHKy8oOPHnA3tTDt/jL3loKV7Ro2KJyG1WdWE5bMuUJDPJd0gkpeDtIUoEe2wShRKuobvHBBSVsayilUDrhGX6foieRXlFJJZnWKTpxU/srJ/c9hfEabIYdavhkxkz7Lty92RNEpwCb4Rj+tfRiNb4KW+fIbE71g0m+ZpMEPvRQG5rZ29vfSHg2hfGcbzQCMfo+7hm+22k8V8ubFP8UL38XN+1xfkTbAO5O+67zaKAhLhOfIgguOE4oxOe7aCBN7NizJwhh6SskGQgoGNsKgrduxBfiL7NJmhEFdFsk4uNe4BGOTcclPBDQH6xEvJYPzD5BGQLKxbaOjBgIC9chygXBuSiEMSvo81REqNU/BlUZLwgBDVDViAdR/QpUifxFUS9XLQOiiRXGj/SIm34Au0k5kjpLeXtduK5l1ZCNHSzpI+DuoKoYGxHx/5j5gsPTe8pMgCHMPiV9FkrvBmu6JHvD+EOGR0UNonfeWdXhWMm1HQyD8Sfs/d3PRLEawpr8SLW5ElO8pkIe2M2QTqkmkGskR5pPd29b207AtzmQG8zeRFbBASSOkYEkLYqm+fgT5pSQW7PU3tyj5VV0AIlgZPjRFoZRgReo1V1mg0UK1+3F4QU561rE40GwyIpaKn4h0Mn/4+MFJX2oXcfua/1jV7YwUNXZh90O+pbpeTEZkCQpbWq1Hz7o4sqNPUv4AQGMzJGWSjYTtZyQqhQ2bpz4OJ8HtrUkGRIVAGCp0bLZaBmCtO8SOxqp4kjV/4tTmEJI8Zn4zlaQQvn8boW2LhyX4SG3JSL3ZYJg3YBEJj6jjn2/i1ZzShX2Rv5v6rP9xtrVxBR8ZKsgtMKd+RostOHzzjuxBGWqmqqSVjO9PIaVhQWMN8vFf5SJBMHNJiPmj99Am6kZM3hiIHjqJEa7mPzbUvxy9BKUh739D56p9vNRf2SvNDuamp12Jj6rXCi8nTr+D9vg75ZTXJgNYV7ibCxy1DGnS1DmrENYd6olbf39m3yFaa5lzNeGoXGG7uxfInONLA5tDOwwMonsdbJUgPISlGr/qqYYPzv/WAr8F08IE/hOMfq+CBr7x+rtY3Dra8Hv47ROEwVMqNG4a4u0z4d9jchuUlYvoXreRRY7uaRytOMPh/dPGsk+RSnUYzbEi8sPxzy25yl6PZGgzJZNSoRdZPEpBL8RSDsOE1q5kt0nTH8L/mPzgfz1NBqqpeXa9Hm3PtZYVqBO9OZdTWwIH/XKBwz0TO406rgk/A9QSwMEFAAAAAgAz2w9XeKlvRnGBgAAJxoAAAwAAABqcy9maWx0ZXIuanPdWF9v01YUf++nuHTV7JSShmovaxZNUIE2aVIfynhB0eo6N42FY0f2dUOFKpWppZQV2sEQbSljZRQqVlokBJSW0C8TO84TX2Hn3uvETuykjcT4s4em9vX5+zu/c3x9+3u7UC8a0guThjKeI0iUY+gHSypiBZ3Dck7TVX1cwSZIxPvQTyQTRwOJgW9O0J84OqWqiKmZyMAmNiZwJg7m+ru6ioqW0YtxXVN1KYNSKGtpMlF0DYkxdLkLIRUTZGIVy2S4QNeTsKZkkZjRZSuPNRIfx+SMiunl6ckfM6KQVVSCDSGGjqVSSLNUldtBDVbA0aEGqKcphFUTd2iAy3kGuuCnv7eXGuhF9tqm/Xrd+Xvaub5h/369vPvs/dsF92DO2X9kz+2Vd29Up1fhtrI6U11/A48qv76x5/brAs79DXhE1R9sgID7+oVb2rKvPXd3Hlf2r1bXX1bvPwQt7qsy88peusktOC8X3SfX7JVNUHcP/rDv/ekszFdvbYOAH8DKJsTjLL+rPNqjXpZ3+Ho4qnLpauXOAvjiwuW9q878tLM2Xw+MBdDf1YhYXGf/zAuJdJyvY1pvYliYAtUjCl9hLSPE4jklg0UAbyoZYMcYzuoGtlqxBLTH9MwkaBs4r0/U9etyijni+RQnJNXCXK2/H/HQITdeGIgeErYXZu2lf0wiGcS+tQBhgawMsRMkAZFTLFj2FBxq+BL5WSOKWksgWReGW0/Ye8AihWs/SY/NxwJBURlwE4vLOUXNGFgTY3EzpxfFMCPDggG7LL3q9DxUNZgee8Lj42XgIXrwZQFwcTSjTFzQpDzuTXX3XGahTXWnR5l/Hm+PyHVjcRVr4yTHmi1Ri58GVnvuR94Uex2KBgnWMtA0ELpp5fOSMclZ6FeSt+ehVezjNeS1o0MEkKrNDkg3j4kE6UqEGKJAU4WBkYIcoHlly1DI5JCuZZWhHJYvCrW0ArWHkGGk1fASiDE4TsSBWMTQOEzpZCwwKFrQpg1HguA1USuaKw0ECdFglBifsvB1CMalgskx8AKCG1hLe92Vs7SLIpXpg+DJecVUxlTcBy8c2vaMPPb2vD27WZ29USltc04080jRzAJml2c5o3gS3D8n2XkKwEmvFvDeslRyov56+T5qlQ43BhsaRIKQjLI34Nnz/TfbjHjSbPd/w+kGoL/+GgUXBj4o1/2NBOL7Ap/URwoCteyToHqgXbyIItM8koOMRKQTZLIQ8jIQ9tJhjEe0/cW1ffXhjPvsMbyz7Qd7lb2D5p4vFM+G3h7gDF53wGAsyTmxeWMBiBYVIucoBCSnmLX2UoDEfvqyBGkKQ3o+r2vCoLdIk6ILDS6T9YdjBpYuJhsMnPk2kUgE9DG9P7r68EhAVzePopjBWQnm12DUU1YbjmwdlYiMQq9gXoPK/DVnbSti3+Sh5E8MVuhjqW4o7C/cfnc6OEWaB0i0gVQ3SHSnhUP2VO1nCPwFGBveJDX5bvm2bDmEPm4v8WjbwsYbzMPd67NCcajWaVypD5ZGGhquDwmyZ6+RIGHKdsoP3gTR9BjTJQOKHFxiDtsTJtLiB+FLx/urpmA+o+3WaQptO8A8prASpINAwypTOIIyK1aYZcx3JMmYt5A8cxEpj7nzRk42jcJOCQljtQUbLbORi3KInbrZnpph2x+clxEc9L1+7hPstGW2RKpGSMtspuOQT+WWanIEjYdHDtPSzQj2WmY0dy0zPE9bEV2O4vnwSKSsbgr+hmd6yXm2YV//yy2V3r9dgGv34F55d88kuBB4bTOLkmFIk2DR0GVs0j0UyPCiwW7qnJLHukUiNkAcHvjQIaeoAUCCGYqbBVWRsZjwDPESesbFungsSXvNfve0cnOnXLrtPr5iX1ml50u3b5RLa3VK1eVbUCoQoWSMs3M3My4DPTGgkgjyp0NoanBHgUN/jf8cIe7lk8Hkbq9Xtu/yGagQnLcXd9wnV8B1efepc+e5/eaVu/0OvqINvWgWJC2InM9MPloDeHFIIEgAgz3zAmZpugcr1bkFyNF5senMLNprm878E3edHkRWNn+jp5B3nlf2Z5y1aXuj5Czv0BO5xWUICQxndQOJ9FsOuhNfAuuJpHf5HXXn3Rw/3lgb+rnDepvFcoHJpINnd6ONfd5zGTKZgkkY946bhMEJnqnggcjtyrql0alK7dcyrJ+9eWepW1vl3WkAEzhYXV1y7y7as6/KpRWeDp2DVLk+jzO1MPwQ/MEelDZMIrbT4t8pXtWEPh5qx1YCB48NfClIBnALdUQYs4kuXyZTQp+mH5kigl8mXoS0cASKRGp1TJFIK40U+RdQSwMEFAAAAAgAz2w9XQ7GMl3ReAAAnV0BAAwAAABqcy9qcXVlcnkuanO8vXl720ayL/z/+ylETI4GMJsU6Uxyz4BC+Diyk3gmq+VsQzF5YLIpIaYABgC1ROR89lu/6gWNhbIz59zXMxGxNHqtrq69Tp70jn77bivz+6ObD4cfD0dHuyN/ERx9s5HpP86PPsu26TIukyw9itPlUVZeyfxokaVlnrzZllleUPHffsfnwyy/PFknC5kW8ujJyf/XW23TBT70pSiDB29Ljwv6bFF6Ey9785ukiygq7zcyWx1dZ8vtWh4fH3gxlHebLC+Laf02ksNltthey7ScltRMbxSEVavBQ7Lye1WRoLzKs9ujVN4evcjzLPc9Pe5c/r5NclkcxUe3SbqkMrdJeUV35ksvmOSy3ObpEbUS7EP+63s0M3KVpHLp9Ux31fdT9ROWV0khbIfOhGxMw02cH5XRbC7y6Bse9/BSlt/mWZmhum9WoojKYYE5FZd0tVrH5dQdn+kUvxku4vWau9dZhNZsQYXizWZ971OTVFBsqdLNtrgSCV1Ql+UdtZlGD3uRRemwzM6pn+mluKGbq7j45jalvm1kXt6LOLqp3q+jWDWuBhGIe1RxHbX74ZlH1QJj0dPt9RuZV7Moh2m2lK/phl7aT5zXSSmv9+Kuo4WjdLte9yL6UEYRwYdaib14EZ1ZQBCL6AFVhb2RKPIFflKaHakuvmIQo+v9xFR/9AYwLNLgASuWi4Tmx0+jdLd7EQwXuYxL+WItUbXvFYs82QBiCPiyYSnvygjwvyJ4y4+S9GgR+DTbs3y+2/FyPyvVVqIe1+/9PAiOj7NhUXsmkmBCqyHjJZZSpsuzq2S99LNguIlz6sDXNHHDXF5nN9K82dth3DbmiSZoKvueF7a2ndztutZqms4yA2c0APNZaN7vMT+ryGNE4onzqI4DTNO0A8+Hq5RALin5jTPVG/RRbYxeD+u/lulleeXR1GFRh+qWoBSD0duyd03Xx8e9O/7xvTjP43vqNlZoRD8ldVXDmB1LeXw8OqU/5WCMZaHtgC5F58ON2X/Rg0Js4UrQ5qE9u10QwgvPhepCOBJl9gwtVRvODrFQswQEQPuMlrVrU5olcAuH8nQ0xdVM9vGjxzsP1bP5XmDDnpfx4m2tSjVj58NrmV9KrmrodNoPhKxwGA1R3qi9GjGKKvdCxourrj6eD/GGK2SUcR1vqmJphV/QoO2ZT/2IN34d/dUgQAMRbSqqNKB6Gct1TGSj4kIjMK46zi95PxeoYJXkRXmoAvm7P6Iy6/jRIoMxlZE3Mn13P86Hl7l8ZIR+2R8H//WUh5Ytl//zCo9KXZv8vWPdHUihndGXfZ/BKBxVi15vbnQapcfH6Wk5nTFgpfN5OJuj+vRwZy3UEOpqAZgCzHArCjqZQzq26EcUG15WuuOLvSBwuiupjYj3v7522sNwGNUKxrJ0zthFno0I49C5UkRjOrjsYzPsddQbT4BlvTdZtpaxg7Ziwgl0RtUqK3Rl/X4gWtgv3u2u/TjY7fyYTrKAmoyiLVUSq+1SDAbBpDjdTvA1oXl15PiyVn3AKL9UuCWP5KycC+/XXxm7/PorHWYRIZ+YfnL07vgYP+fDpPh2HSepmmY6AagLScRIhl7xL46FYEqnT4wasyghvFcvkAbT2TxMdrtmdfQiDWnQCU2VwOeRWQ5/TXNNFYc3WbI8GulecRF6amAortbPfyASjAjCLNRElNf3V/2v4vJqmOPxtR8EdAxt1vFC+icXz08uhecFIile0cl1j4NWggSrgXKTPAO6SbNs48Ijdd4dUnsriNScCUT6EdqfqbU9UuXnmHd7guGs6PllhKaCrgOPZvlG42bhOdDuBTisnQd0r0mgNCBYWQfo54vrTXl/qJ8TFzpUh8em5yM6MdbZm3j94iZehy42AAkCWuRB0Ss4voZ8STMVtJA4sAcao80UjUCP4GwNHtByGpmTdJKf0pQpQO6NcVjq6SEShTYhfoLgDdE4b/dyTbSrJWTku78wgCNxbryVjcOy6h8O6Nl80qTgqL8acqnbU3O2pcIrmO506RI6GUMZhFu9CHSqBCKlRUjbbYq0cQCX08E4TMw6S55JbqrRVYxcdbdfGqxDE0vbqTWXcpb0+3Mm8+wc6DJRImg6gOxbvTIN5GAJEqo5szUT7uqlk+Q0m1DFQY9mZJZQmYDAmbBbzpidn9nNmjfO6hYBO6I6adINWPC6ViPJTvNJRk1p3EYkK1WfEcKhShjauUUiRi1QZAoo3vmB7t8lIViah22yDMei2G7A0IX3hGw76M7z++s32ZoR5CqdqTvwAHlMew/T3HwUCE23eJ+qw+Doayb/jhTHcvSZoTYZPI6eEwF/9EpevrjbaEShUJBu2OPji2j7I0JhdZhIZxbDeP2y78096g5xRl9mtzI/iwtJB2PAfJ5zzKXmnFuKNzQ/ibgSK3EpbsVWrMVrcSZi8ULciEIsxD3R0F6R/PHHWnr98RMgR3RWbIgls+zMW1pLAOJ1tKX2iC3in2fq52v181s3KQ4mqeTjkXhnQYjnOR14TWaPWdTfwStmG/Gl4Rm/MBffWCb12+jQjkEHLWylBFupwjiSKA90ITA7UoPHYLwXryJvcSUXb+VyV8g1TTFdxMV9utjF2zJb0egLvqJD5n7HIolsXeyIJZf5bpkU8Zs1fXCVLJcy3SUFbYbdmk6T3fV2XSabtdzR6NIdoalllq7vd1oIQG0t6MXSE19F3uzi4u7p6OKivLjILy7Si4vV3BMvI8+fhhf0j14v48Hq2eCz+cNYfLz3+l/1vemOX/1SfbKjcrcD+vnlYjSgGv/Pah70PfFj5FE5/uaJ7/Vf9r2A6tX3sye/fLDr/Xs+jQL9ZBr+1dftDlEV/fvrPHgS/HV34TVfXHh4c+HtdL3BTtdycUED+CzywqrBiwvf9/981cGu+cYPaJzz+c7r/0g1Pwl2Qyp3gabFpxEAV20wn/pBo/cuaS994D73fuE+9rniX3Sl88C0QjWq9x/oj3/t+PiJUD/0+o+u1/7sk/6/0UW6CWzR7xvd231CD39yH34WiB+a9dH8fUDlPo8eXj4Pa+/+omeX3p59+ez8vP6WxlK9f/3s8/pb9Wo3ezLH62evX78KG+3+GIhvz198//yb5gvq5NkXL79sdCb0GbyZPdqBAdql5RX+G+AmGPgLiAl22WoAZKshQs8WeKEdsS+0JLM+QXDgE8Q/CdJdBZT6hb6n131acQttvPpeQiMBUd4YKYD9FU3DB7pIKuWyOKN9TCRmc2yoTq1dWPVK/r67pDGpEVUDrI+BbmjTLYMpd93pmD+NZr9Q3z/QXdyLn6OTL15/9eUHJ4n4LjpBB5N0sy019tmhXzHhi92bbVlmaYBy/6ByVxdLXP6TLme/PMz7Fw8XxZOLWRqXyY08urg9Ef9Stf3FnwER0Az5F7f0lwBBP6C6hJTRyYxGeCJKWYO1d6Aa38U1gd4cqYy66CxvdOf1pcLW/jgYfPzRRx9+bFlEYjZSYhvVGTlc5dn12VWcn2VLIrr6XDQIO19+8sl4tPvoo6d//1iMR08/PE53H3384dMR2NWcRkWjJMR3N14x7tv9MpjSetDPBxol6jeDi+1n9A8zQuxC0hyB6eXUuxhBtiPpYrtarZZeaEY0EsTC92nCMMiF7t4zIkT0yUNvrdTSH39MRY+8UBUnNl26jOhrcLSxjN5Ivy0V6Y1YtmgOGQgpE7leFrLkjrH08uv4WjYIAfGwTPLQqwR1Hq0Twbq3lpfEU3lEKZT5/cMXRsYRfaOI0s2Q9yi+KAJRvytn7r2RFln56X4Rl0QGUc+/iB642tDQrtP69H6pW5VCt1oGNVFyBUTSIX4nt9S2xDGu6V36IZrQ0Lo4x/eV/JFmgQlsYjW5Lubwic4B3bMQK5baDrPbVObPDW2zgYjSDif8O+hVlrwSSWL4ACsYJgju0X9jooo3x8d/Vz9jvq0IDHAt4G5f06wIGRGTeCZeBKwsGOsv/W30L2J05QKTADIlibaz8ZzL/D1Cbaxa8GOai0tZatnvp/cvl0TgBrWm4mGypC8S+1DRwTHYEyadqcyKRQurjqqOj7EgMdPPj9eDDm1nT+fmvQEiYoWceotP71/HlwBNjExwD3lwH86pjWW95Bkh0wJlsSrdb97Zmi2J0VBXqb3l8PeCeJbe17MS+28OJvyGFu5mWMqiRL/oCS9EJWDuHd5VauUWUQn4EWBHsYDfm8p2uz9svcGDT2WkuafJJch15OZUWIJ9l5gKJgMJI/qFWuRKBu8lSyKppkVUWAlHLglfBcBDzYKiiM5p5FlEJPYVOmGIYLVxssEgWBObFPnF1PuL1y9CL+SWPUZO/Tvp43UwWUTr4W9ZkvqE4IM90ERr6ldDFlef82mV5c9oDy940i0O+Jq2H9H5+1WS0g6/f4Bc6xyrqxQGjSHSzrW8WmmH+oHwPhjTCaO2cbW3wWU8GO7VHCn2LTZ+xXdrfpXXP/jkDeEbIvS/5Hmhqaf+EzsmZ/mwuEpWpR/MhdSwEqUONgHeqRiZ2fk8gliper+QlYD0rKmmsQhb4VyN13vYF9V8GcGMnbDSgRbIXg7oXErCyxEYYae3K1nHoZql3NFU5sTM1aAiJ6h4M4xpOb6I0+WasOssnxN6rWrb1GojDk6iFkJ29vxR2jMlnqnuqd1smy/kSyj7BqV7B1yQmw2dM54NVHcI3w5xUJ0nb9aEb1nk6TBtg7GVcUzHIWF828slpvOhAQuONpDJq8eOTHSYVTHUmjOXV9JRPbSl4Ydq0930q3ahGFLUHN+57bmQdvmOcRCfe80KqqmsAUhvXKMTpt46fiPXqqRz7XxTq8B+iL6FrdukeO48INzlPCGE2YN8GVug62undYzZfeeM+0bSAWPGvXYoocw+zaJ+JtxXNaljzJpmQy9kgUiivA7qCYE6wXeUz5I5jgIWCPT8Ej+4JiIE/7Nduq9teqK8OpTw3ScejXMPgYSEnGoZFbQVlNQpYpF4gen76asvow54whSlVEWxIQz4/auXImXxZINWwelhhTK6eSPS/VkfOrsd1C4WPgn8wHGA+XjNPZKlqa3dDyBcpoaarYYbK/TrRWdE+NAy5s6mz5u9YnrDP4vyVn/Fi6iX+GdEZXJNtM/PhjS/8XZd/pDI2wCdLzN6CWTjp8N4uXxB7Fj5ZVKUkno1bT+CncQ6i+kozKTojYMwBWYjjM+lUKFz63tZWhWn00sfxNGiiw4/imtKcJp+97aF85fJDR3cohtkmmcn7d72Q1+fzkfm+DjiOjVI79Hd2ByixYE+E2diiKKI+E7Ra5IX9jWBBWrsAuaDdXdNwFl2rSYAo+8doAchCXHH0U3GRf9UgHx2iCBUX4J+fd8lI7r2XPQaFarN0fXUP292E41N/TfDVbIuZT58+bxrC1v6pSTCpdKFd85hm9pTeFGgjXRZbwHojg7ELqAqGxT98fELe2I3if2qS+mU0F44m+/3QfjoqNL3GpUa/0E0aQeqTqz2MzUBVkYAqucmXm/1Efm/NyVK4ds5MbCk4RoJHWUHOsiYyXTM8CVEOU+SWpUGiGTgcK9ZlCjG9T9rQlPJvGJmPl4/+zzq3rkNtltTEO+YKufz7sc0oJAZK3rfQlrS6HU7+XnhqJsOVo41IAzBA38wVGHGWq4ARE5aO26Yuk8dVZQhFiy8sFy0OUMOw/mngan++QtDxx4qwsrlAgO/wR/FlFbIrTmFzJM28JlS47bRWUpnHg71yDuNjwi5/dXrn/e9v35yehJ/cqpEidXjASR3fz26Loi9yG4X8YZ6LaO/Uulso0UmSvPBz07UQ7pQjz/xRNcZNatX9wt9O7fI/fj4Rq2PBx3DPKrUCxD3X7BUurNS05Oqqt3OVFUpMqYh75CdEu0eqitZ/jtS4++qjd4Fwu9g2hTdTjx0nc0GaeaxfUH9/CsPtI7ytTnpGAjXyVfvPUOh1lZ1VFu96vwy/gtPRv9Jx6fDvwz7EAsf+PTi4mJFr+yaOpoqUA8NmJUN8LzK5Ypm4sjS/381V3V47XyvgPHEgcbJAWZbr9ukbCwc9jEtnNLRdSxf9zo/PwRVvK7LLlCvVrNSrFEtT1mu1LGSMuVBdtRkXwkvNHNBNbXQgJ2x3uhwM1UF79tOVzVPRHjngIAYPgmx9gGw2jVEGbIw5Q2GW0SxebXbxcNb+eZtUn5VL4sX19kfHU+zrpJF4yFQZgP6lpiVRUYQCDzC5aOFsQRkTVx1Nyt62KI8skKPrBd54jNA9U10YyfM0ZTcaAnZDnQuxHMdZQq3TGnmIx4usmsw3oar+jYrEnQbtszEYjnF0jJO0iKYdpyk0d9r0pepbHJXIaQ0ZV1wZGUnYNqI5PV7uZJgVxwcnqa26Wl16eeQOR7o+vHx+OPjg2/ZjKxJD9A5W2qZTxm5nQRlVDpUT29kGNvxXvwWldNWPdLV6sO6QIwmapJ6B/s06JWHXlnieLfzx2BLu5jvKPLL5tMymB6egzIIxwHN7pKtFZ9LsKFQ5xzshpKmpFMa3RkELrXGWPJ872+EDGBRVHKZ8kAZ6tc43E6/9bdUfIAf6swo/Ntxim/HXUtzcEqtFVK1YEzLObdxNJNzEDwlW/z0Ehp1FlSgd2Z6TL1KcJ11dW/CqpAosl9qMeSEWJFJJSt04CYeblMlxU1RquwuVbilVIl4lsMwpIAxGdHmlpScbtQ7wW9CVWyDHhf6chyOCEWcEXknDY7r1iQW6DyktOpPGbifWIzZWgbWG7UwK9GcDZ0GYdZe4eo0GlqOAHJntSUs2iuZ0CYg70CVgDeDT7RWq3pgcYXVD7Wl/vrN6JTVcGdq1AQWlp/G8A1q6Zyyrk3HciKek3tlyo9aIARp1PDotxo11GTeDTOquRJwP1dT5ZYUjZLBVFm79V4YvsdAT2XdOs1DV1RDC/Ni2mD8CeDZIK7FDPJq5sNiIxfJKpHLaa64wpAl/hi+LIj0lh3eKT68LYKG2kh9Anuz2hctb6Xze1qauyMuKY62aS4X2WWa/CGXR/Juk8uioC/DI6+vq9ymCREL55BwdsgSldsR8AZva8InBHOyJHh7voWxNtFvhdhGGjeel6BAWH+gNO0gRfDC/y0Qa8MSlpEyfAz4rJgl2AdQbmjTv8BRb0htEu5DtSHGFjq3rDeBiWQGgShN/mu40HQNwPMs4jPQzwhKqXKhLN3t/q5+xnyrGMmW8Sg76bDdSWrRa+0h2+pKaoZtTJjEm8gJHrhakbQfZWArjVb3Q9X031ytrerpD4AWVa6aNxZAcB1lJQraC/+NkgsrLFNED46uLPxoJBSl/W0ht8sspL3AaCn8XFTbAxbf4Lnxm8s1W6WED94nXtg2R1BOFDBAhmVE6z097tvHubxJsm2hh1/79t+HCu33gh59xiKt8IGtm7okcLMxhP/jeUO8JeTswzmd/PSXsMfsb/z3I/ghOXtKFwUTyUD4VGkV6EPoU3HBWkdR2Yz8jbaLMpx6tC81HCO8tLxSDdArU9OHwVT3zuxouh3N0fG/zaO+j58puozLj6nYOAifPvE9WDSpyj5kr6rl0twF+PYj9e3/mVP3/7tVIMTP8XGzxb2xEuvaOj00T7uZZsfA2udDngN1PHEdU+zEkAc0RcmoPuUhYeOfVPEUx1sZXfkpDhp1kxqHQp8YZmEUnIMyGJjrgBdmhHpH1RyCaUdjqfPEXa0PiWwFQCsQgv3cu6W9nWpALc6qSNfKuqfThbLSKrI6qFPDqOXEyuqv3a/rmWTywLW4Kmu2Xv4v1jiRiiobNlioYVKv6VTrdO3kNejAawvXgMPe0Nq9UxjcFARrpYQX8F7b04ap712W3j6ikdUkAeitCrlp43uwdeB9QjA+ftkHXvfUoynOkSQ0JaZlj29/0bfJ8TF791lIS4IQ8hrzcjA+rb/7oHqnTZb9QWKgUTX1b12EvoW9d78yfPgUOJGtMoJapTv1BQM9Y/zSwqqpuz/m2vvewGPobWCbKwFy5VLcqOm6jxi50FivHKgX15EH60b3+eBvsPb2tO0mg7OZXRx4l2p+bjp8hns9l1vYH3YTMPZZ0T21ez31nBPP6zgEFnUuZBXdHd4sYhP1UnhtiiV8t2DFwyf0vSEniK6ILWMRR/FszSL6u2l8ePutQow8btLDVP82WtNUpWt2DL2idrfwPHaGs7fbH7ZU0ex6unBO/HAxxPTz9VxcHx9vgodl5BcRUTjEFPlZRF1cBLPzOdzGYI3ysA+CWazJsJfP8Txz71WBqzls2QLgwSh6S4QlDM3w83ROXFtxfLxw7PtmxdxOR79PL2P6P00LVb2MimhE+3MLK32frdbqM3F83O8TbxsrGX5CDUezt7S4y/lEufdYygUGVKjOHZn8XxqZYJuIZfD+o/iT662HyYNQvY//g55japbUWzVbNW8mfzmIbtD0JbFp/3UZRSN4EkfLk8v9vuPQFZk5dmPibzZMqMGRd7d7A/GmooXoQYPbcUgIQtfaUoEofVWBovKtXx6NbBr7WRCOT2Nj3UnYaCYJsRA2zebCbavh3uE3Deqmj5hzyEeNOL6l9zDkCKwJB9/tg67zFJXhcKe3MehCNTPhQ5qV4bqtatFaqhmkGCtfNu3R7GQUmIzGCGoWp1Fh2P5czHiJZX00MY2GIIfgYq5IlFgNh36SoD6YmjdZzrSMKPxcSxXoSBT8kG97iYJpaAlpBWpjfMy6yDDs0vLpkOtrNv1ALZDeNQjidsU44mp8zm4HBqY63Uru6zpOL2vNVCP+QZN/TBUcglj+nuA1DQTEPo9RZqJFOUyWGUslI7DnXFOTMLm7Xod4gQ4036nngXHJbnpmBU6EADvolE/pvQIF5vocQVXTwC6oxKA0U2WcNz39FflDFG+2iJVQtrrGPryqKdaNXT63kSyJX8uyzsgBEAXGRAXDB+rQ+7NhvACvV9n89M7Q5GfsOLWrrn0Ql72er0zfMItQC+12/6YH8Ru2DWTHcNZBhJfS740DYXQSfD8igFQKrk5i/FFrPMcYD72A3b7y+SI2Z6PdAM0ro4KEeENddRPqrg1ezaDOfMaDEtqMv6pVwmO3VuV7cf6QzVqQOP24y59X9aGjtz17Jgy5dVZMI7yHzLvG9g/Nn9k5hacxJrCr8HcdhZW14/9wmRybSQM0rhnlXrALT3szv7/Zp4caqvpha8bsAkQljU3OpC/7b5tvmtvcBIe4cZCYmSRCz4zjGq8doeesHIxRRv7eLFHh/hn8ZtJ+GaZcEiEkWrU5zpCT9LScpP3oaSCbthKSvkfAiEc+H7/j83VrKHXnYtPX8jSdUo8nRLwMBvnEVJbXKrt8z8rSSb+fU7c6ayHkaKGcWJvIgfnfxUMeL5MMIQF457/J7nBNDD7H49kQ23mb5UtcJ9fxJQfmCVxCKlqygYox7Xwotm+uEwiiRC6J6GmXv1LljUXpNQzXKwPTO2n2vdoXI1HzePG8Cc3bpOz3g7zPUR2U8LeydbE1vZF+ISz9tGVD4Jw4KYU8iFVaE51LLBI2lCNkIwBeEGvkKD00+pk2V0H73lAvtnND70tHa7gyYsdCf1GdVo8xfKB9N3NlAN5qo6OR42NTv9UOusLNx/rH+iQi0aUi0aUl0WWDRJd1El2sj4/XjyCQQDVKZ9nEOMcQM5PMFoq1cjmSyHEOiiF4Auel/GKoeBQHeNYeYHXu2/W+hZOLwb3j06TLz8pOdZS0Tf5ZMTfL543GnHMkTICvbIuvpaFuIX0xMMtLCDJ5JLYV6K4j5Zlf2sglPO8F07hgw1M/43rAKqk9nPE8Ky9vvwjcQCC2C2fSX4orCC/EvaiOnhuq8IZWk+q+iajMTRCIe3p2r57d49k9R2l4jFSH8AFD2eLPOrJRFxbw2jqMk0Ycz8yGZEg4JANr+xCQwRVB7f0rOjeeQD5ptfawvkyZM1hFPSJDEITqaroIabIXYJe5h7RBL6f3ANnpMqR9fMMxV+jMA+RcHh9f+iuxUSVviNmO6OON2NKNn1DV6kXWhAE4AxFLnMDhBxzsbEtX4D1W+iqmswzEhhKTEPtp5CXMF2XRprO+jaovUeu4grdRHEzu+USlcYCtgifPOz4Ht5BE99Nv2SEtLHQnoeVh7ihR3VM7f8MDxlE83RhFD7VlRG3hhqBhqntQ0kTlQWi9HsWmZvD/ooaPE6HN4K1PAR0mRqsxY0Ey6AGITjJw2PYVxK4ETFBrY1t0unUy2ZzsCepA0a67C9E8fEuLCFpKlVtEs+4d3suws3Y7SC1vsa0QFCOoAG2ri4drs+ENXCaKY8z3c9qsuQkzVNaHWuihBtQB6ilhnwWxIMG8wnj4QAnKneLGXYy1bHiqFdkBBDwmOEy/X7hRGmrtpqbdWogX2s/j0+L4WHWDL3GSWgFmAd9bFYPQf1DqUloSVmIUg6eqyintxNDz9k7oIONtVorilJDUi6rKAhMmqJPqaWSe26d8kAf7hfY1sxpG7qG5oYOjivdmZquoCJSa4IQl9ddSXEGeXWZvJZSvXX7Woi46vTNif+hZrWXqdBSurTZ1EkNyoHDdm6HVkRmJhFoXjrACVE1n2a/KPzUG4etzsKYo1rXhfDM7bbeLrf0UkAQmB9GfqIY/bA3s52G97YRGFHqVUsGhErlSZ1WO2LywatQqdZQJNDofoJ+fE55wugo8pgaAKxghwen8XY1nQgNpmB9olI1aUh2nyM6wEYaF8bRSjwXhHS1VEdi5J/YgKpSREE1253ricLsWd1hXhWlnwDDPnHXt0RopdQ5sLjDLZR2bpgqbEqyW7NYEMVVinHjDzFxNqMwzapqOTRp1NDqlszIxkh9xRw9uKmK0eXCCCtAUAECPDsJ15I1YKn98TF1eod+b6FYscYDeHR9X1uqw7oa86ip6248UrwVTmlpEr91uOBaX0dIMDDCZEPDcRtrWabdLggnRGNA86DhAWbSE2H6yJkwCpESNZhDrjwTETU3jKKrEfw26g4D0hTEXKKKbWazN8wsiUkp4bNM2f8gNmaIF2OjL2+gq2F9D9ptFvQKNHR9vBwMhIUjXxfkQ3fajNcT46O6We2Sbu1fNFXTerxTdbA/d0elWi67XtJ4LFlqvlOgaP9HvyjwFQdNWOANXwd4cbLlYEXjDrQjy4pU1Thyfbvv39q5mt0H1GGDWYxO3RK2KxV5cQ8ZJxybM+Kx5QCT3lkKjhbKGAy1AabnfR92RWSWBDpzlCaajtW0GpjuuHz7o+oXZipilp6c0+wuQ2QtHtRtUVq7ey+fA/QTrGTTNmsf/e8NZ9QUA1J48GSvh+eRR3vdl5FvvE9/as7p4Sos+4QWuFBGOb/6aFXY1I0dRnSKZQUiKuzOD2yfR50M3TomWsASEzLO2TBz9xBATCODtQArCX+4JiqN6G6mhaHqc0OOjIzJO7JkheJQze1l3Zi+1c3xmSLBEjAPRo7XM7UrQKZlVIQsqZ/Ic0QG0XkgDlU90Lu0DsQgCAmbYVxEoId6C6c2hXiASm2tGFJ0b72cvMEZE2iyXXa3ORdsUKer11uK1H4i6reYBJ7PxI4avj7iCd1jMWxa8y3D+L8pK3hPeX5SsqhITNoRUKI8Tk2ZQi6x2LGS9ksnlVbm7TZbllSeadKQ61Lr90krhGaVvQ95FaPtp0PBFbNlid46LBXMn7FXijKRuhM/7QXlbeO8YtCpqR62/7BwkoYR3SgWriTAeqWxHdWjJdHTdRp8qW3rdrVetDjH1PnHnXgmKZ+V82pjq/8hCkAgyuffPgsk5b/loyVE1N3m0rOy89KMZ0cMqSucmtyTpuWvZZ27o4+opFeHA00tjPyfOlXMzbQZ6yJf0yNp6Lu0l2mXjRWv/utQP2ETzKupmdVg1Z60r00mlPaFJC1QoFkdr0pIFMRTQEXfOHlQFiHjNXejIhvYczOEpfUgyOpt3SOebIRGkCr2ampodY7u3ZqoZ89YQfSUvfFYPoPeeVkGNUEDo79fRyS+n/iwe/DGf/XJxcjH6JORwc+VFfpFerOZPgln9/uJk+ok/DU+p7PiTHeJPVb36zddxdQxjg2ivOqiw7Iwo3OvVojDDKnYP52zLn3Z8XeOUU/1JKwxP+tinA0jGbJROXcW5ZhnwDLIIc38A3Eo69uyyQQgReWGaESqH0RTcs1TYC0th1fzhp2rbNQ246UijY3yWw/U2rBehxk145q65qAMYB2l2ohv7D2x82e3N78ZtTvhu4pioVsZZlmlsBI3GdtEz52g2OLQs0bMlcfCl4uCrze4niBvMscYraWag5Odp1GgAUjC3JjUvNB9cSSVIG5/mUxctEfCFqbXS6zJaq7fzmw4wzuRkbxxw5N9OndajH3LEsaRLI9rr6ZJtM7nj47eWisOEhrYXlb6dkd9z8buK43ZRPPFPZxe3Fz/O+58Es18+mT/Z/cUJ5TbxbXT7bgAWCR8vtWW1BPXzjj5qijenM1rJTEbERXufqOsquhk9/PDUysamMyXkYWuEefi7YsM51HEPku/jY2PuDCKuHKpo91MOUhHohQ7CVqTv0r7jiDEmLhbR0kcEXmWcLjhk6xSbNMTJU4WkpxsiyQoJcoO/FDqCsd6Zbe+d8AWvqvhaLZE2jmoGti6DKr9CGVxzW3APmeoLv2RnER4K2yHmLAmuBUc3RG4SvWi6oEMjoKxaUR1xNYlwNm5ENLVTgZO8Ymo/kPUP1PYLkbVgWp2aQ8QivZ/qX4ZE/xy40cZO9lU9AdRpVmoFWBPPo3P/hQLTLxWQKhq82MFEj26/T8tkvWNX5hPxRfTANmVUgvVuyvyj4PwX0NxC70af1XNgfKMOj+bRPu51GUQcyX0NB8Lgpa1zPjcDcsUl7kbvxm0cPJewkjxNJ7KF31RGA/i1OPhtLxbrrJBu+P96eGyNfiuxMkt42phY0Si8fS3aYOCzioYKkSL6Myw+QHBMGi5P2O2VzcB4DAkejE5jZYgCBNr0qz9wbnGw6+Ahs6rguhCsji/Hp4ZNrePrLAgzNiWgtjttKqYdQbf1OY4JERrSAxtIm9GywSlAWKFGJoy79IUb+UgvOPESfsC5BuDcanAwwkqJ2E2kUIsJ2cyl4IyslhKDNjaxkAx2AfwfUeWnzVQabqX03jdpOhpJEMLGvQFWCJ33NgD1Q4flhzG4aDuBGscuFydqtyK9n7t6egWHWUeDHNjSvOsP2as1P+PA52nTckMXxu6vWcsGe4UjDpVtmgbrumlRDw6ho/rHih9o4d1jdtvhQaOm95iqprEzPi3UTee6vPZr4QWRcCJwuGXWIVk83Pm9y1yjsEHUB9jdXqQc+KjMc+spSBDZfKh8YmuPQh98jVfK6806LqXHur2qOoj87FHOMb2cIKTskGF6xEJojtOezztj0Dq5YZIqK43H8++x37M2bv9IOZIAuRCx00Q/JWstLOPA+jMxPnWQOBX4gvMsNShT8aUmJjigCy2qzFm8IBpoJA0M5fdtdEIcmsuL9U8uq5PxlYsoK83lV5UXn/P0ZUMGy+EHJbw72IM3z66TgsiCxCSpGC6zVDLRFSdILxHasuWVTKuCSpVoEnwpqgLenUYpFDhxDdNWKRrq+fCMKnpDI3ecP3MTqj6d5FFrDfIpZIkqY5jGd9qB1v+WZa6taPklgjQSdkxB1xjiYE+TMTHa3abSfzAWi6hBAMRRvNvlQyS+gBadqpxsDfmAL2jao62R4GphRL+/PjWQEbARejFbG20oaFWiGZTl/bAos8036WfxupAcGt9SBWXUg6cibYPrLL9nbQ9sIVU+FSpaRCXMAOAiI1bRQ9yZ+KcAVB8f95Ja3TTMrdFUVnawR7zDzdQ2ZpPo3GCaa9g+Pl7BoJMjnhamIpUgxArdLTET3XL4U1gME2nkV3mUhO7YwmwHuAwirmXHOHSv7MeiY7PruYftAPaqTsdBm5W1t0FhnUAhmE5PI5j1DAZ703aTarTECFVY1QZlXjiyi9sy46zNPEDLVK9lgR0l42irTGhKeCPVSncsaY/erjOXimhWBM0YgYuqzzSPTzqr68VssSh/TMpmOhdTLcPeTCJKDudO0drMqbEhpqWfVwAlqHFnSVF3R19XQ9NoM72W811nf7P93oYec3MEPUcuhrzDKpjI65lHHH6yuvdwsGaXcF/2hIODfE/tMi848PTpXMw8+ixb30AeDTTZqAD44ai7lvqrkTAVLT1VK0cdFh5w7n9a6VjoelAp5KMeAsQw4RBHD8Qol12LAPOT9W18X3TBrzoLqnVRZ0JrnTxG9F6n0wWfGtr6A5RPsqn1grFwlcdqYve6WUrfPRo0Csi6tn50DUnT7G9ztj1SV5NiBiQ79xstSk5G1p3abcLnnXMy2ktmExTk+BDvAZr0cZkP9XrqKcI9p6YM8xlwfd8DmHtz1VjK6YOqJhFxVCgbHMVpq9b2AnNXzZZzim+JG7U4e+1rxWrbqcOG/0OzeTXPohZ7XidBYybTT063SouH/GKOeg5S5azqnJPcFGyDDhnw+kqZ7SOM2GrAc7JlJW8w4bCm/vsmflSRcak2wadOMTU5n8Ta39JoX9Fo9eVXdBmE/rbfF48Xsk8zvXhYkwDfIi3aK6bvNIWSI3xJIPwCNgN6abm0mgqiP8uomNYgmckq3yF6Khgm/LSQ7FvwRZa9BWPd/QbQTMQAbe7XebwgOnR7GiV9ZtWpg191dDDTcMZIVHdtkkxLaIqcVogNZRJTNe+7jUQHigF7n0EV9zq5ltmWZV42PnfX9qQRQzs8+3DOTOzaHwlJi5cTyRC+ErI25QK69WZJWuYyfMUvn7Zeciq5r4Kgvj/05SPsydQeDmxFCMevgqjHSZ2m6EYoJVwiIfz/aD6JFSKJONysyBl7LJcuXkmifE9d/3Ag5/SdicdlnnzoPhlxCRzHwkwZbogi4UpLPMDZF4iCscc86sDNbbwCElOL98LuA7X+EQ3GHMCwcrITS8WVBzf2UoGNQ5/eXsm2F0faTotYRhBvabILWE0nG3X6kjkw58O86l1uaaDiFf+Gq/Fps9Fpq41QisEgbWxeZhWxP1Y+kX7YVuCNMn3Icax8XdruK9Ej9s2eo4wB+SCFbRKfN3M+a+aKN7Ia40ydeoYVKAeD4KXSg6AZW7sVXjp41bCAP0Kqinx8u5fEEOcpXbyK00u5e4WZk3Ty71R8lh3btn//6mXAOPiDk8kh9NLgjs9Yyp4hyoq9HN7GOR2N9OhH68sDP55mEZPK2rZ0ZFtiV1HiWIoivpSIowCMwnF6zpWg+YUpWQuyUsM1LlrV/Gyw52n5rAY71Rn4KRV9oWPiN6JBP//mK+1v+GUWLxHh7lOgts6yKhD0p4Hpq6+y9KqbruzPn6mVlsFME0HzGkZsDhmKZbMZK7LVZqkcCy7+Y5yUob6u7TlfGQZMBwNdMZeEdoIrgG2jvUGCtR7nlhid1srvdp/VdsULAUNcJULkQjykSI0MaSivN0iQAOh/oQqcYwvQuY3Z0gye+4ZYuhfNSHR0f77Is/V6Wlto3SKdVi864ngfWLl2QbNsaut80GGnCAJJ4axONwXYEEARaqkT4lhTJWcvoOQBy08c5AdcIRFwswLaP650YrzYa6lM+YNrlVA15lx3a5a4+5ZEyU3OBhr8OipFW3WnQWztSL1TjrOo1U/WsQLxUwoY+cd01uYmOSY9KYR55ThTJES3rC09FYTbqYq/AhlJthe/EuIZXBeDE/FHdDJQ5gKBK336vi4KH5bZ95uNNTSwxX6qWf0Ye7JfhUd1O+Fz/hDfK+uEH7q2V9OD5++N+17fUYRXXfycEQeSLKukscrMAlf9z4fbZNnv7/k3GovP3fzbHOuoS3Q+c2trhFN52Isf2BTNccqcNr6IylAL7VUglMoXXrjlhDZDLiF5XSWX25zlBawwD5A1u5BlS2SsNbxKncQjMPGTWyLMIJn9RAcQnfyTem5V9SYP6ilEk2YmcWfdFbSzx0Wt4bAxcgT9qT1QPSCuc7GgM+KQALyqfrc7II21RdKp1bWgh6FSvRTqluoUlcqTiMgyaMuYaqq55mLXtjZzRvYWIka4iNbzIYOQZZnzT+hLhPEGCUIJEgEQljV5ZSM7D2y2dToa8I3pfL733ZkAcney/Poc9PQxsNPUoE1xU3sLNuYqLp7HZfz+MF+NndB8sz9w4GcU/DO7LnwuvtO//9CGDA/KiuHJxX53MTPXc2Sj+2d0Mns2+NfcxTT/6jBiqFa95RsP64DIW9JwBm4cnX8Kb/DBsdd0/W+CFKcortnuwdSZ2bo08sp8yycgIfaUUzdDWIuDD1JVD2gcbxMVwgohK/tJ3/Om/STUHtRJMP3H+TdfK3sExPFJHFZx/50DrsqjyXB6lbXYuavcbi2adcHWL32Ywv7s3O3Fsv5Nbb99N1T70fRBb5HnzU+Ch+805aSDL/76WK0/N2v99WC1P9eqZWLEUefXG4EGWhs16SD+SrsLJ6zj48wxQ61DjLIbqSlskug7RhyZsuHKHPV372f1Rnh6EgEZhcdAEcX1jQsKP2ZuAA0RGOJGkc5VWDIFmcrcmpCtlpx+RJj9X8oVkhNZT35mWGg260bUTPRFS5iiMSHztA4NraBLiZ4QT+QDdd3a85z4wEGs1l7IbnpCZ3q+QFIQv+6++Vfj6eSdnYFIEFpUZTbUZuzUG4y8Gx7ruvN2SxqklG1AsDd6cg1Uv2/lVnYfp8oBw1QewUTJW90hGhd/hECQP9sDR8AkEMHE6sdAGkxRytkBrmUNTVRoExcEIsdpQFtUtjsFcNPtT4xGk0upxqtkXhAhWr8m0Dy/cjGwfoWK9QqbZyP7jhTucr+BT7BghEZtRdpq1UTKdb8NhD5RMtZdCasTdGb/fKgHoxFFhlwwRBrzDmWNCUsfIMZx+tmdrV1PO5fwJha5qAVIGdHZaU7Fg9LHHBaVN0U3Du6ZlXaJ07lKBdXERY0VskAjo6dGt9zKE8miO9D4mFkhMc9NWD+FrEpNmEFnpYkna4mcsBPQVevu18qLqA4B6jnynZvFdZe0Z6z8qnXTH2CHtuHy8a3XqERt88Vaxvl3j9ajAUZBO3yiu2R8LrE2JqCvSZPUYUAngWtdVbgCtMGANltSY4EzAe/i/aTL/AoWAULq01gn8OS96ARvSjU2QAgnIWvQqrK4MEQC8ff7Qt8xEBZOHCnljKjlQKUVBKk0vYP5FPTT8snFcBdcLPt0M5Mv5vyCbnfBiU6t10zm+4vJmRxEuwAGy7BYZq7uv+ZPnFTI0cx7nW3o9hUcROj306wss2u6+FKuSm+OxLotrr6eNNfR1FrjuGZ6VdAhGTit7HqTFXLJJn85E16vskyH0PH/g2p1MCZTiZ+pzJr1cnpK4+5Uv14KlR7Obxmp5GpFeb/mZHWc8n2n/U9qT4+PE8ncn/2ausmIyNMlvMDhTAsbQcFxiYuejghE83Zk0CNi5re57wZnd2dDHyus/t9GAKA1K7Y4qqvPBb7eXr+REKBOPYRPRHaDRc07oVGMBkmFCBmsj4/7WxpWKZUZr21O+b4ujo8X1AwKBg/bk+gpNb3e7fCMGuhvd7uxs0HO1Zxxbxf9dSD88SALntBfH+HRghMqPyRC6BSx7fw4gpf7SZRNFk+o4tbH2g3QUEM4fanJxW6HZmFYmc7G8+mi7+O3Pw6epLOn87CfsjgfmxAmDGW0FrC8iPMyWtAVoXZEWxMJCyO2EkqCSsMmG54fDYfrGQY9QkJYQxYuTleTBWJegJ9czDUoGcdnF4BEOfUt7GAsa4QBUfgkd4Bot2NiCG/hgV2vJOJUawyfeRM+Y8mWR6pefxsRkWy0SDH4mTxobKYiSqxjiaAPthy1A2FRiOx9ky3va7lH4oZ7G6E0AkYFLpnTf5Edyl6aIbqxnoAtJ0P23kAfQt9w09EWtpOhKtNzJkk9EYpgduZKibuwWLQqdimURggfchiJxbwxhXhzyJy4uMpuO/bgWp9vTKFeJcsuBbsuA21udnm57jr7PCSrl7Gr/5xq80807GtLcjRgrpsHbqxbmZ6rX/OhuVXf7u2pQgfFSoqNVHy5CYS049BInGh+Sa/qzkINXyEqc4XPP9j9cp0tt2v5we7ihOr6Lb6Jd3JxHQfFIk825UkyWeDoUFBigOyzPL5kcKmnUHxxIIWiv6qqeFd2Jp3kh4dCILRqJkk2qZGEveoopFP/lMCX9SxBK2QeUEHjztYEf9ECsY7pgo8dgoTGnQ3iagLNoULXCRLeXrQx4k/uTk/stUdtpBk3cKY+i3q9VktV3a6HYrMBm8RLX6BudanqtLUwZFwS6isREC6cjQX1DhJIeJxS59Ql4bpsHc6e2pendH+ZZ9uNKmbvnC/KvPZBCSyiK+VLtyg1/GGz6GmZ6+L5Jx3f/KqHH85GiD/qeXMHed+4qYutOOVwhsJ2CrxDGc05lA8hpvfK7zntSKVkakBauLrAUzn9Ta0FrGTxfFrPS9uI8uaEqbHBVBRuRBAV4V2uszfxGjpFj92o1RlTNt8Fwf5SDnmOI1ysiKTChVlXvo4V/FyykUa8FHzBt0sLXXRi0AO6tp9pqGPA0pm+rmnZks1aRn81V39VK21yfM0VwroGPtod/2V6cdufnFSre3coJJU6msUCAc8OIh8VjmhJc3dVzd3ylP5Tbh4csmqJw2/EaWiaOiJias0SbUTmxHTK5mFWqYaujft8gMAP8W63qiceO4D1ishfavIrg7hYgXbQTg6wpcmlg3K3ozk2e0HEDhLYghI6H16V1+tvc6lNmLOgvwVNtKDXIxPneQFJFsRbFilUA4xdI2xBdNrKNRd3I7sSPaIDM2mTQD1C+AYr8hwHdOMLrIPNkLmZLXUIjpxjQVXmlxnMXBIbX8qZ5nWUoGYiaxBCsDbFoDHUeeSxKu4eQW7AuS+cNuPZAm1emdUyoSa9wLrvZlYIt2JC8Q2foLNfhnQigkEb+sN+QNxYBaC30g30bx+/dh6Pa+HNat6+iDhdtzHSb17Uo606suQ9HIB9j2O1qizj9eBWlUpU4UTaKXXdp9UWPRj9Z9vjloWYxEenIrWscRlw9QVXX0LtmDn0FKwuWNOaq1gtkJZD+gQBlqki1C8ggmpqfFKUzqm0KatvnR7oYN9JgPhnFip6VTYU6z6KzcycRiKomi5ekwiTbAUhoIi77QT3wfASKsSYfziIHd+f8w+hDySRaMtFEKuzVGY+Sk6T0GSltQhk55hFXp5s6msETvew/Ha/x7MHmyUcxgNXnH8lbytz2PdXo3u2o2EeDkErkuJ1nlxeyly7SCXKudLE6wh80yLHFojXVEC5lUAAeIkdrXzcWQ4IrWZ8Gaux2vnPO0yAfq6EwInShGemZ0L3A/JIyJXTescR4GNa+5xTfEMLi+JO9Ar06OX1tVwmSFjjdk1IdqOCN4rClT7LcHWyXYW4qoglfq01raE101Kq2fOtVBlxq2iZ2EChUi0HIrfBlo1LpXisiyDUHemfkXUm7Ixah4FbCSMVfhY9qHMcqXdqzgClkB3xmtTxKDZCR1Q0M83Q8QPUlg8IGs1Axawr4cg0ME+I0c5sAAmWGx9ydEe/RWr2SdrYJ2Axb1T/C3CZ1V2kdebq7GD0EfC5c6P7oKwrzF3HPu4izc6rKdSrJ5c9E/h3al6BK+SgDCZKoGNcppMbQ9ziy8hXR4Sr18UpXVcQIXrTMrpE/oY3+kiXiFOlAgWN50R/+AUdxqoqHa1maMLVBAIZBlZRczMueTPSuekn01VtS4ar4RtaC9aL7nZLcfDbRVQpRDj22VJkNCtcx6VSGeYWsaQCaxaqFRRm7cNEuJErQoaEA2EtjDJUVIjrSofiGXqsJRD+hugRprl8fQkXCju6s2ybIkruCrtyuzk+7sGBUd9pX1CC9CsRA1W0jIXgoNIyIFpSYWIC8QLzjF9T0wJJQvX4DQTXH0RqOiA7qoJPbur97ffFiKoKNTm0qDC52rAYJIQInaYJ77dzK03v8bFGF7yPb1iiYjdY8LCGro5Zj/cBWqqhAbfln4JbIiIOgR4vbuTnj4MuJ/VAdlXOrNXIXXRxMQy8voEguiMabPjkAkJyKOt8XCGbETTDXeFGFxxtVMAF6bKHoGIG9omywYGAheXnauULgjadYnExtBBMvSSwyrmc2ROgYJ48YffC3a5XPQdUWyDJ4IXkftOAmsGAYFIBBNyt1JVRtS2Igo6pP5vqoAJBHefL7Da1u8I8MF9dCQd3nrtGkPRyWb00Cj7eiXtrLLSEsdA2MAtq1WbLPqCCAZXAeNK0C9kyTNrSnmrkSIGkB7A36LabdjHCVtZsKC6gqT5TQkfVrVVyB8KNAN0hHTzT2m7XdazMtipGGkPbogWy9i3EwqCKEWVhS3TLeFK21NYcuqSArbJ9o/OgbitI59wNSllF8EH0yHM9BQQvY4Yl55nj475lHtL0TyOiwi0g1iqIio6ckMAYAXwNUhAhkEVFZ5wT/bGB2ix42ELTAPGs7lgypI5ei7SqB+GDTXOz1Kmwi4Kpat4Oc7tTNFhmQ/eJW8AwXu7eoklTzdKyRZmgKSQ0R3XgpzLtQu6gFrGa2f2sqVZVEezC9UgCfb7r4RacmgLsAbWay4Jow4iF59s2xbht07yB5Q5p9bKiNMvHsSCd+9pyCtMSm2Op+e3WdopaiOqyjiw40LvKCMKQdny8do1ZkFEtWbx1UxyMEbpFpVHQBqWITcmxYdbRuuZIziSrjqLlVmtqtfQTAS9WY23zkQc6lKyKb0FYX6Uj2LJ0ytK38SzBCnKkUosPTWbbGLGe8xoZwQ6ZvgqLoi1s/HWgwyjp5zrf7NqeanQKcIrQzGYMyCzu1C6sD4CCcF2tQ7a3S7pWm3V7Wr7zK+MVuQWZXzAtDjip0ePBQ7dFaIt3IALgQaaERowxaNM4lI00ObaL646iLZ2wAZIUoj0322jXu5qS8dHP228IvTWNUw+NT7O97xjSbZ6U5lpxXCqtA5xCuwOGzKyN73wqQxwUeibZ9k1jhPABpuLI+fTp9o02rRUMwuEDE5AdhpDoMAL764Y2GkmVJg4mHSSoADLbUhilBJHAHDJRbQ/waAKpyzXD8f+mFWpitK9k4R0mnQY//MlG9Clq29nt+H3MJ/cbSftbblM1sS6Wq/fAIGqpsR2EBjUYYkvW2pOh6icrNex31OZe+ZJY0qVlOS+7vDvQYJfTh7JM1MDSTr/dY4ithZpSRavYri6swcyKBSKlDchUH5SJzcQW56qYepAU+mz5Vp00chnZyJP20W5XWee1XuqjS7rzNr2V4WvTpDraDRgcH3+oTgO+c4yIzZPqBAjNM1VRnVSQ9XtVhKPPyqUtUrvXSkw1BYgBYHlQY6Sk3ifX8ryMrzeRmlFzu9sRpwMjhltfi4uqvY9wD235CwxObESxUL8W7RnHVHVRSOr5I4SOKnCeXG95mJDG1QmGptOzjNqgMTkEB7cSHnk9/dq2wsmmGmQJobo6VfJnGm6P67GmW+SPartrlv5MJx6Z5Xf15oC4T2nSW721MUQe4nX5T3mPs+YNHwscmWyB7b62B9QVvO+Wr7Mtx4XHkzJf66+WsoyTNa54Mb4lXpw/uqbnugi1K38yFz/jgs0q9dubRN7i16Nmck8diEvTbn6mr9+qwvRjnujsWvZKdWydUCd+qi65uWy1ohPup+qSn26IcS5l/nLp3DATjg4SgyTTn6pL/kLhAWceykzrINSNfU5sA50BajtaiSVWoIpVpfLJKVVFknrizXqb69uMjp59wy23Sd7LedQ8tSsBvjE9FGeHzt522UMnqKPAETVRRelG3rrOtoXEhqUx8DUdNbkn+HIt4xtpHtPQzFzr4vpOfaBv9CfmVXM+ku75qHUvEUaSQpeKOu1Mz91Az6xItjyXG/g0jSJNqTQD4KWcWUGdZ0SsG76LGNHcSss69ShCfwPJ/75lbFtLHWcM54wKzC6xer4XWdqWnB0qLsb4YLU65E/FJuBtDIsndmoMBVCbL4R7a7D5SpeUV2zttJqhvjf0+s6r0Jm83PJCws6iQmedGjudtyaBkEYGCsNSu4hyhLQ5XeEnmR+HKbCNwVAZLXOmDBgtGwUfUxcKDF7rEHwHNVw103ua79IxPnoLXb7Sxu5O2Qhrd7pO0rcniXhGr7SdDKKeTsPZL9F8F9G1MZ8ZwvLoa6hd6eFpD0rX2dnzZ6+fXcx2g0Gww4P5xRzXn1CJD1yHot/q2lUVgQwYHlTuM78dCq90w6d5Zc4kN4JkmTBqvseGEh6C/RP5Xinxnsua/yODuK9M0A5lFOx7J3CdZorQqel3pyb2QzpRNqqVdtomvfkI0UocwtK6mISG9G216rb0pewUN0w041/Ww2fXRc5+YZRUgRU1W2C0sr+yJfsThQ5gCfMV6P2aFiw1lSl1CWUgJph8V28/iyofJsh73XBfWSC024ngnFF2xF9I3+rC8+jS13HBgAmsnJ0NO62PxSZaDcZiGbGe7yq69pcsZb/a7canqw5HRRDlrrkYwZnmupYVA9HYRU4eV/k7xPgQ7nIWuaUb7FKUbNABsZP4QvraGYr2GTq0Yst1X0Z3EvmBEfuybuVJFGoKpwwXwhX3UBl5VKJlItgCzqCi5TkFcmmoyHpKpGuNK55Lm3fDml5uicpfEOBvWBdxrqzY/C1cqOEaXYABUEYmsbjBC1sdtCo6evdsMacFWfDoFNCso3hmHLEG4+YAVe9i8buEzTPsQAvdmRhVGSuPrWvl0bOOJNu6TRR6aA+8tdgqmWCRL2jJlfkjZGBuZY0cCefDXyXV9H2+ZpFnmn3FX6Fe80JVKB5SOKuEKIMoD7ttA1vwY+jK1kH4Bi1WRjTW5/FryQkTIAq28ivHeOwbaQ47m8QODsRTJ7ohPHlFBlmdyquTqzRxkwyWtATsPTfEOZMDsGDl7XjDrpN0YrlpcZHyL1GWyPeSiziLXCtbsw3Og5pJrvWAdA2ZOsVBHIC3RQ7U8k7aDd4wq6Ttnhgf6p7ftMNUY3dN6Mf1B8pNVyU/QHDWQEUQvOFEZSryLyGrG84W1koaGGXIGAgQzY1NoKgyVRDEbw8lqzg+NuIcxVgH0605MmGAodMl67qUgb9nzE35niXtrh0pfebe8nyUHEg4UCLdbLfjYQi2aXMHmDUHRkcLjyzmMNisT+LTZmGXd3SqJ8mBC4t/YK4leoTT6siGMxNZwGslUnb0R02FDoN2pTwgEthCN9s+pIEOMp7Ofq4cpvmROd4q53nzBA6c0wYBBAo0rCva2DzKKNombgOa0tqns+8cB3rfvTXEWJtUXnKKms74uJYOc1wpHy0YdKRU1mU6nEebPvuwosDnyvZcG6xzsumgRS+OtcqhuZ8az/7efITQCywjckwIa96kLQXhXiiDwA4G8AvZ4Epqw/vPu/ibnc+aMaLqJ/EV/1F3DDVWb2rc8ezvzUeGrqj6NUEi+kLm5acsxuUIZG4IYHRUSXj/dD+5ZfcIaDxoNazMomiZVmUnm/6/31wtbwuabkXytOHfWaOqz0IlvUI4etb0NhO++I3DUHKGCfC5NXPXOjvWcVw5VqA6mhkSpJU6YE05RZwQHgXonE4HMSazDLHIA8TB+Z67utJLMG+jVHf1HCI193qpAjI4XIINEWMNkTvDkkCi99ZJ6dW7lDNr+CwfM3wmjAy/17pZM4A6v+eVs0wEa3T1YFKtCz68YKVaMKffESqNRq6VbakhzCA2tcFZ2XQYA2n6rB5o1bg5z2yQjcchvVoYN6K7E+1WyWNORx0jwx4LVBYM3ReNknSGlr1Ia9Hk1aheZ6GnrjyDtvBIX3rC3Vqhp/CFefqMd7PHm9ozE4Aw654zGXXRVqwDest5dOBIhzY5jzgkUmKTyxFfhlM9O40SPsjLKOOYHJXjtNoQIPHOiZ+iA30WzxGQbWvjXJYqZH9tb3aH6G662RrX2mlvcxco/9q+ca99VbdNNNq4Gr9iaa1E3jrh+cthtoGaikMNnQWqg2fZNVFxcnmuHCNp1b6SLSWYpXQjbbOSqEg/SA9ovFiRKbC6jJBVuSqKyAI6SBRhD6cYajBdzPfiZW0qUqmtsXbI2Eajr8QvP8pOKtx0RlepstK8YvoYFgbMWMWwspOl0SIzQcqxpxHim36YYGdrUMddFAbh98NNcifXn2Z3PFmFT3V+q5FNTNcvjQ5UxeUohpwaj+MWXifpj3yT4Sa+UzfVc+ep+S6KBXp6q0uqZ7n7TSKcrxATwRKh8TTue17o5Dr/rCaueqjFYlK6ySpLnc03gZTP3YFttUmXKUgUZM896UyrUtUNv17tIbkoCjhuRN5G5zQM4zcc2VVO1nJVhoMx/m3uJjze8OMRXV5Tw0k6KLNNiDebeIlQceFo8ibLl4QQRp5YH6zepK6caN/MkP1B6dO7QZH8gXpULQN6MoHQfLXObsOCA8zplsN4W2amMbcHbj//a8L9+y/gpRqFtq0TbGstForO2ruP3qWRR3UoG5hsQwA9foqDkGPToy/woA/scHM42Ecete4RZH34sS7Kj8E/2Sfcy+o7MzuRZ2afUKxpaj1USh2Gq5MPAwzI5aO3gY505wi/Suf8V3l3sy2dYByh6LN1FnOqmX3L37ntiMnuSlR/94vJ2jo/m6EgKMclt3a2TjaRp5M+YDkBFnUnx+5P4MTIASWYN+elqNfDlkpd31YRYO7FA5U8Z4h6JdfJgeDs8LDKEbraxSMHymW6nMn+eaBYClJANfiVBZEDZRG3lSFb9fVQD5Oqytf584QWoEigEGxqXpX2wyp1mJaMWcLXWj4tGieSs/0qR9SIQ6Ag/yzi0Nt5QaOMN4UMC0lQiLQgHBC5VlW1pY+oqmRZFVG5TWkvbgiK0sbDv7sPrde88jNv7v4Gu1bWb1Ns0g5EUEIOwpvnJc1ErlsW41HQd56q7r/ONuo06XyrQm/YAkxUq+39haqzsbmR/zuGw8jeV4jqU4Tz+FG+eZsgksdX2R8ewi56c/FBxyrzkqmJEb/W4x78IZ3cWVgCnL/FDNaUv0r6cQMhSpAMH0jiSvhVF8HDyYPdaJF9WXnFpNGnsm6gnSrzc4LMT+HA2i8DbsEase35yJcKRX3PjngICLBjsCU6bLCYyXgeDPvBifgJrweDE/EDjdBCo4NJb5IieZOsE2L/vKtkuZSpJ8zpo8FkLz6nj+kMJUr2fBMvcJog2/mKsM6PvDCh97fRyHMm8Oc6xROZaBpV6N98yqiXSAKfmKvZ0/nAJ+pnFAR9olA/1PE4grCs0PZ3XT58kadS+nJAxnGIeCIIczpSWf5gHjvVO8cLDZr0rAJixETfJD792yTuR08DT51bJiLFtm+DmqT9VCLITW8EXyyRT31bmyk8qCKg6DPXq39kau+1P9BdVOURp5rTFKvvOMb743VXTznYo1v8kZrD4v3KmTVDFKvRKTsQUgvO8vHlQiaIvuqpDev1yzbUlxbq54NssB0UAwQ/waqLbbXO/2jADlPEEB4TTds6thCQOkUUmoowqsWisR94UPzkiJOUELrSFHkOX+P36zEAqqKfGymj4wkBIggvz2Q37O7r8XGy29GrrgPLD5T3Ox8xBP5cHUyE6QuHNAHt7iXpOjkQdEcNk9MIAFOzHcwruSgLv5Iq+0n03vOFQDVKr85+oxwShX3Ran3CGvbNBiWkmHTtOoFgf3HQx86ulvufNUd2x7Twn7KyY+Mcn045RyVCHVcR1B4y4CbCY3WGwdgz2qhqvPaeLmylURxDJp16Yy9M2dLSRgcKH+I0uWbjqZeEAfmCLc+VudJ6e13drpL1+hvdDdyu5d3neXZrrs+v8iR9y3cV7oQhc54sn9HpZK7PuNb63Yt0WX9wjhg+5tEr1Yi+dMrSnS0IoPnCNppV/VSkBV9srmJlTUV4Nbvlqz9ecrZCXGXZtTId1kciHC75BO0wP1F2JB82lEb/3bjXJJMTFYq25E8snIh+sjwqG/krZhk2/iwU+ENyzJ1YAS/DAAdycm4LJ75EtVlpAxGE0CbCZaULSeDSzN6magtNk3AN95VKbgf9lfHKDngbmXMtDTj5ypi1FpEOdpUA23gpAxGoRpZlwr1K4X/zBo4hux3GlPbhAp60w1gVVRiroE3/Q+0KvE+bkO04bODNiv4HRvExmoiGfSXzBNsRE1E0JiJipVCsna85swb0Y9M1nlS27AjKwdWlnBRk0QpoXIvzpVfUHP3Vsrrr6D++kEFt1dzFGnFGOtt9FdzRIniOsZRfx2sd+BHJc48+52Br0eecWlWFj6LZS6eIv1ChtQRmcepVUnwGDIQoC1NarFGIQLaOvHDmKaqX6E1Fj9Qysm0h17Nj2c6jFoYSOkaryaT6vZ6idkw1E/CtG7Pzq0+x4gSxVREqwd2a8tm6xep9hasfapEr9fLYMpCbPxZ4Wx3MWUQHWo1Rw0lWUZiYdsvDI/JW9mdO7AQndDr9TveJYIlm3gYHjjmspl8Mok4SZNs+0LcOCeIuNa1KMNCtmKNLtc80Ckw1fJeMxQBUwDiXXGVTfiUupFWGCZkZ1pbq+BmmSqUojA7TQIQjLYk+k35FHlQssug4zjSl4YxCnWxVbRW0dIIEWNEBw8FD9U042nfAxOOV7AN9qDs2oUoY5XnCyJ/oUrOwmrh02mF63tkiST+jTaJUv93abaLyVeyDdrJEGPJrh9wjxBgidq0kAh8aq5RqTrHpUb8K+0d/B0/510l1TyjNIdYTEy2w6hywYfQzJ7Wo6aKbiPCwnqktq6a9wWxLM6i6GnVFB9sEzvFpQmxLP8hmJdHscwtrJfMFOMNsnhVjC+NEhHfDC3KWSBPncM+Wou2gxKwfga/h61sp0+ifMjjkZ/BPKYAtO5y5sc5Ke0RcuPEIoVo2UWrMKgtazCgB9lfXVWAfZdjJoZSKqDTW7QhkqJW9t5Hx0jDG74humKtLjn2YNQ7WtDpY6RTb5i2pUaSo0I0+lUx3LahIjXNVrCyt+He/sd2v3hPUbts5haDdeUdj7gQMl1tFiup0yRlyHpo5mzlzOTc63+aHT6QYiXH3O228oGo1OmOaX9/M6qCa/eBJ2a/u6vUVpdxofaH7qLLmU+6npn6TpBwu6LTDpqmNQHJoUu17lVxmHzCn4ACmy0UI360kerAG743z2IQFN1FzmGRFRx0bA5MGGI9nqta5CfCjC6uDQL+b1osiQYLecmoK1HNYr/HpCeavx0kmgJCbHoaEc+54Im3trSdISdHZ8Z6Dyh7rN2Rg/Dpo9p3p99vQIpDaAPhdX/J244NO0wavaY/XllA95kPvoTm+Rqexx/hBzbCuq1PGuYWRyAP4nfiQmVxxi1Op/W740UARExmtzRO+/PZlcPLU8Y/w+FsPTa3uohafKuxiQKgIUPqXFPAPoy1OJGmpYk+qqJg7xKvcIUolkkEQhjqpYih/4ETTyuisfYDrms/G6C+GSlaH/FQ5Ik4X5TPDpH6WI3bfged+VgZhLRVRpvvL3hY38TpQt2WyQC68ik+Py4ocOJS06l8mXjSdFHRdeatV1RRlPZA1rOYeFPEcSqWvLZUob5LTqZ33o6cDZGkx53EfalIJa7p5RE8raRhBgKM+9pOh5m+J+lTqSByeVT+2Ju1EzRTUJ5RS4niDr385V6lK6Ghb0OjdV94TD1kII4SSTcx5nJ3GxpBOWY1qA164IViRY151YY10As5kxHo61sBf2qrDCeXthvseqtyl7tybwBW8K/Zgn+s609jwFuOJNe6J/kUIAQtLlKojz1srVI4F7q/tmTBAHqZoPPDLk+ohC+90t9X0FE0TSPOc1mxIBx/xyjb0t5McEbHI1/CXmCNB8ZjYYEJ9foIky81CYzGiQkUzkvl6Dk8N2AdHhY0nrlzUM0RT3xS1VNhgXTal84wYyQdtJfmCEQiEGwqVhC1iZA9nTePGp/niRBawHdYPv1HnXUgEv5nM0E63mb6wtDMp1CwhJqaOGYj7zrwAmgSjQa9xrCrXHnU5rI2ANRb6hRqAnXu7WjoVA1RzcBXscJ8GqS2njeUNmVaNXdf4iTL47Y2I3k6Z3rZLX6qlH1dGzVP//RdWyHkQhIWb89M8Nse+WCByAxaZe9HrmDajy+UCqZJp0hASpH6KfqIpmAtEvUznok6BZ0rUg9SdukCE7JU0YzrnGbBRlAmbbCidN6UZOYsvFD/DEozA9gGxpdULxGq0deQIIqg6CR2TajRF7nS6SrQlMXJWRcneX3QufmB3IOtCalgFe5GR05pmxHxucdS1n7LbaMCMj5tLYa3Oet0cvwi4aKS+4AhGnNjDRpxV7ggLsS0Rn+XaN11l0hHBOqpb1aUM5dZVymFdwtzrzMP6Ka5Nd0zGPp2LWD/FtcWX+pm6syfdtRvIbisMzoDYN1wLlQHCHTJy0a3350N7tFZON8SmPJhTInygYyKcde1gxadU21z5zxu0KGn+FU0lKomD4D063wtdfQMzcBwMnbNBHU8hvKFMnCuL882ZK5toGqbgBHXuKUegVr/lIEH1RzZPSqlMezWA1Yd9wAFBrIz6LmFdqhGi4U5sVNiRJTjjKyP9FZc14XHMLPGNDRPore5AT3lquGyknqolg3SVaVzemPUEMZzhJqCB8FNEQovtTQSNYuzkbRHujXvEVt/QmYWQ46J60u+LTceR3fWs+mgwEFXCG+6jXjI6Q+qJZHRyRIPM5kRjmnhzfPQbAyjGKuCBPUV8smxOIGuXfzmF9lcSL6wmkL9T15CAENtw44RguAFGg14nSbdyconYA0vgopvjY7wC826EC3mACKj+NupImhYwN1J/ugwqB4NVM9UZpOtDY/cUza7staguf3Kuf54Lvepr7psxgOC0ABXUVMLVKiC/v+hIaMHfTemoCf21Ck7NGS6buTHozBVdnwv1EZy7fEeHt6AFUXcDpXDHM8WT9aJ1Z4qNFeR9LG/ccmA1RokOFF1V0f33gZ6DNeeLsG+o27beBaQgC+pW9V29R0DodlapnmqKI2s10AXNTrnqe/YgrNbLfTN23/zsvnk633OChd5YLAMM+mZqWiZIQbC/SwTE5CdBeOMmoDJYQTwYwwZMCgTH5oOodxmISzqMqkVtz6kFy0taX7WQwg3uZnAP9c8Bf4GNEai+E89xOcUGCUf0YkOEM6q7wWCwe7ZagnLJPnYQXZkn+jcaEUM2r7BsM13WtM45GMwsg7D+gkk+qe2diWYgNNeJrWHa3na2ntap6PDBnLshcQM9YklL5IjmTPYVnSsNJa3eI4niNduelk5OcjqMs9VqmluaOBqFlZZMt1+95ZQm5gYzqfhujKdwK3Eez6rH87C7iCXxjcYuV0iYesyZMO15oq84tRU8+bL1kt6ayRDVpXtKXPtckAbOv5UgDDXodhpJpPRziA33dWnzKia0mB32/GcqQ3sHxHDeLpARTCu+xcgkywCogaVkaoZYJqMYLvcqei5cU9S7VmBdreSL2ridE7HxjGo9opvv3AhX1zpGoQtR+DSYgPNzgxiukjQprjxl2ABKEyaSFnTioXofxQJHlcpoyLPmJAaMtVBTTa1+L+KgyfckNDRrXtRlvo7ixqhY3QmEuDe9aQUNT9hLG4QZDlubUEvLRVV3kir1V3d8ATVhiDSinWKgKa5l3BIAYyZmi1rUa+2/mHOaRvzlLhPx5OfsymODXLJqNG8XTMrKVNx8pOQ0xjt8Ug4GkwAm6Uy39kywDNtTfsV9VdSEzw8AVWoxMyQYg2e2CRFainEQTHo0SRmoidqGSAIVDw0rXi1bXIWV7ynLTvbOVLvz8JTSfDpTRXNYzmKTCg++FtWtmuU5+1Tqac6QWbdiiHlSDCjSUtUy08W8tgiYqqdV/TqO7T1Os2bFSRJzmtAxo5Qlak5hHiD1VEZqmPygmkrUkphplDyN6JeMRhN5mk0kq8EkZL74TnW2duPgJGs6r1/tg5rOW1ORQtGJQlGQNc23gyBWKTIs699DOb+1HJqWrSM1UNJt3692tcFeBTIi8Uyq1KuOTrJYU/+eZ7dpSIU0nSv44fcbfsT9149eq6RFeKyHGQjg25dpZWik6tjz82+2pfOCa1IvdEXVO13dft+YqLbrT21qaqPMa8NT0AjfICu6beFaoeQ4pjDDRE1EC6GNG8eVIIZ9THztbNLjdak2KLEn42CSWp5EC70JAln2q+XADotdw6WmH4YWMTLzOOdYXjWJdDT+0HntjkyyAW6JvQYBufmQBRK1YsoFQDjHfETgkN2GH49GtEpFGT6lCyvg/9topI9a2gBEDNu6clHpEHKmGjj6e0VeQJNc5UoUDoaXoksQUJOkAwwmZav7Z8rgx5RKlXdq2WGdriMXirTjnYqo470j75TS0oHeL1V0xMgzSbI8k/7pmzRigyMqwSEqVeIbFfaeSEk4m+tr4T/Sy0B9HXmlVzWmsldRjXzxgykQVa2pNF6lWJWRjraOtMdfsFf5pEYe4fmj2vhz/vSgultUoWP+RALQ6qND+Xdb/apbAlTsLg5u2M9lymyOfp7iJ2jF+I9qiZxszAyi1CESNSp+X6f/qIVpgLFmpCZCq50brqasMXei2gMxG3pgujA5j4N6tnlG43TBz2pzwpnqk8ryLHFN8HI6/YzlWRkE0zz0GwnKaCB9RPhIVSWXthIdYoirMAmKUYHm/3mzIklDbDoRTHWSeKZvzfBDlQzgoWn3pAx+XbCk1hWwqpyybLprIFtvbqkhtkrN0ZGwTedR1mWjVIUDOwB8Tc0ZO0paGR8EQK3s8NqnIEpmOWJXtwMiqVNk0VLDuqcPk9SIk1JbyRTxlWpjSpWU0kYYbEOOytaq+3xycds/Ida7PUCivEttBGiXbcKPHvH3bICuNedhGKePM6JN8Fflz2GAiXUt04whRb9P4PikHV43Wl/La7tTmG1nAojsdBhpzhyoC8Y7vMGjSn175fic+dLNPjAPtNvokedoSS9dH7X6ptYGJ25iv3VccHx3zzGrvnFrqCs0ZDCVYZc3er1j9UyQm1oc505kqvT/jyPTejjodyBTx3Fzpqr/LLljnZacN5Fqq3//GVI9OoAjcdiYDgAsS2YDHGOdeQ0Bvj+Ck2xF+57ITHK8adsqIav4jTLO7rZgaSA9OLaxcbATg2FqvbDYZSvcaGZP2ng7SEbRfsjxAHO5mo7CwRj4Ss9O+OARaekRCVxerz+jK6HhM1S/+NjD0tWIBj5kHNsQQ0scGJZ0AwC4PuO1OBhuEAxTI8+WUNRg0+qko25YEpSNj9+3lQavpFcKGTplvPwmXd/DOS2++5I3CKZJrtfavUrffauNG+iT7JZepXierfXVtpBfxchcvYJhx6faZtW4W7xYqkDiLj8G8sQCMQeRqZ30zGA2LRqpC2dYN0f0YziKuncs64Mh0wsOb2kQ/joxq6nXL2uh3S41Ix7ocG7EhdywqsAgEnOcMVLY6lR5SXRZKv9EjtTo6AsIrfavoAhBUH0kkKiy3kni7OnzvLKXp7IZl+MQEnk/UneTBHuxiKieXKU1LzrwL+x6a4FNtKfi/4vJc6p+x/z1Wpi4xk4CL5j+IzLL/y8zrm4H49OuqQ/yKLfh3Oxj8T9YB8VvN9YhMYSG9eiAW5jj6pHtdvVTM7GeQi3RBGGJeFoqUaOF60QLJty1omfX9Gf6+Oo6HfaTztXlSOG0wt05kV13Z7bReNC8vxE0Y4FpOGodJAyhsSxIeVaoVolCSGsdl0GYVkOTOjOOPdcSNudXs6LcWQBGFhYRSd+mkvN+/dUeBL/+6gkTULWo0TitR3Z5pRbwJtBZuSLier1MDgUq9o8e1oH8gKNJGQHQJABtUoP2XEN7E8YJdn0N57wNFKxbaLbbuGc8FXpjQ07eE5V4kZ9c1llVov2r3lnCBVnubCQiK+tubGikh7zGVuwGKmXJ2gqSBU2q4oxKmsm0BmUGDqlTfkALT/AawUpaa2IqsJ+WfbxoGqxzBE5l9lF2xUvTQj6sH825B90Y82fUnmP5rPMONR93RwFk+xpNcOUOwZVXcFcKjzksdoXiqhTDVQJIaCdNG33o6sBjrV+2W8feMikkdNtdpDfiaqnOIIytwX33JTBy6E6WScBXI3xN7yBhZFXb+5GCuj9uPIQemxtfweuIo9hJ9u1SNM2BWnWQQZPhuGBKu04uAavyg4FWNutIv0UUs5wg5KQ+8TTrj0Mr+1YeD9npaLoN6RUbg26NLZOvuFmbMQfkY85pio+Pe6nNwANb2dSlzswLQiDPfPcNvEFVsmYEXlXxD89pS6kdICojt4mWV5b2iCnaLlKOuVltYrAj3kqzSVzDUYVz4sEg8NlyNHaGFtVyAFfAqCtm8IJbM9smpEim57K9jcWgyhCqY1+jTLXIrZLzNSjG2v6bt6UEPGEtpxXLu5pYnPVxINaEml1YiVeSRWYE6i1ycJ+DaKQVVFoD9tTLUtoyOrVpwAyHjrcf0SsTep927JnKs625d/2Cf3YmIj/i88M++67eka5UEBO7M3VATPHQTn7T4SFZ5TaMZjQLL5Cd+8Zkr9Mxq3WQ61CKK+edjaDOBaqUYlVSQtpiIASyaBXFEUeZeiHAArtH2n837nvXmudb9ltZQwFqtJzLinwbsi3KMvKvoqXTMDTMsECAYYlKjAgzCOe7UNHaWKv+UhAifCSd0VK0bRGIC6VGbDLfKJ8+DT8UzixETpZNel5lXIucQtP/MLuiEhmZBD1a5SFMyhiVFkDlgcHxbOMXzuQ8rCEDwbYk7eR7Ol+kyqSoZ99mydP3VQQ3jboQpYGKm0xPdHPHUV1V9OpFLeUkMqSadS76S5yMWZQ5mDGYZJPGk41JCI7ckpOYHYbrEd0IvBCVV5WL3fhusFxTVf1IIJDR/VmwT9xUe5tZojPsyUMp+1ZRZnInjE+TaREubN5MjMe36Q+zd+Y+VNXMTaanzERpZzuDtZ7aDNQ2IhAfH2dwE7Vvjo9/UMbBFgJqn9icRCbrUzNlTWUMrUazxErLjjw4UMEtrF2KTiZYPdCN0oSz8g1u1T1E8t3tqMtEGiKVpQYD6ixCyqlh+PhlqKzSsto9Tr05tALIydmRSvYOkmxqi/NMH/6yKxWV+rjdB72jYtPXmMOJ2qyBhc6D0y33q4xyHSxCePdB49Ba2qLRHtk767mtcxXQsgxaIYe7MPq79EL1utFR5QwY2AwtX7TSmNcNhsEEcBRqazDVrjPlUMfuaac8Kf9c1hnHsqeutNX4Sc8b1KEmP1Y9B6k6B2vILO9KWuPmRKqjEH62rN2yqYa16oOqFNulBYkpcqOPYJtXlRXI+zsK+mMO8KxSw/6v9WMwniA1u9NaGYR+d9K1qnPWcDAP2E+OqZA3ZXQ2XGcL5RFyi8TmSDztOFKJ12Agpyc0vyy5/emrL9tGSiJl2Q+00E1jJBtGCrDNAWPLiDfI2fD5N199iyrzQFX9WZ5dn/PnTIIQ8J/cXa+9wIkGa+pSiiiCA63kLT69fx1fglPyPa4rl3me5ZwuBFFYewos8cz3XqZEpNFGp6GER3DwmirmMXUyMnTxkbXAwnujR7lI6WBGZLBS+d6dYb5mF3Mi314w7z29SE8uxbmm94rtm+uk1HqcXXIdX8odIRg6vld0JLFi5+2jGqC38v5SpoGr7XmGWOeySl5dtt26qYN6WzbtAugMONNHMnHeCZ/sIWrsezOanBYNVBp1AQIje6BP5p4oVZQcbdwFhzQCBf0lnR23aB9Vy6b5lwxsUyXXBJWDCbmD2HTXUSevA+OTpOtVBKnmlE67sJzkMxOydh7JFJm+vn/1EsHkiDPkfJV9L/L6HW8U5ZSCCU4JtQAJKrbYqMK9rhkGdvjt963M6aRmO/Nv13GSagvFzgUgAkqJBkAaikpIYGfScR1Si8w+OSKpwpppKDz2goaxJu0BQoPdcQz11Ppa6qULqnEEHIXDfdRRAX/YCIetcJo2AVAiMql3p+f4YbmUqFQSxX1grEa7USQgr+aTjunCHGvBUVIQZW+4bXAGb40FoSvBAU1yXlbhr9Xbhck20dvY0Ng0/fXBub5wrrCqHt1R2SE0xFNpYLBLB0p5wEDCUi2/Tr9qBTIvSuFd5EAvhK3DjqJpd1EVWdlg+K8JmfzX0xFhoN/o6i/DJ4SXntOVP5sez4Nfo9kvx/MnJ+J3xjnDJ1Ni3o4uyvkTf/YLapw/IZR0eS2+1Djp8xevd1+8ePYc3OkXeHZxcnFyIr4p4TbzLf99VUbekxPPuLF6T4gT+qrDLCd2Qxa/hEWrga76vLePFBb4wb4VdU/qXkY1QVlNv2xVHg0LBa/P8XjopJjC19cGbCEM9sQTfmZ84ZTyvHI/ojO38c7Iaiqt+I8l51LKEGob/SwwQduopAa/LavRr81JauOFIvijMulknFHOdMb0TlrNVy0csgdOOdoTnKem22nPzyM4LChbFD/h9N7gZSr7fWIe1/gD51YYJhgPTrcwHBJpzyjPZOJQeJmdiMplUzJ1Pox/i+/OZVlS34rhiug57bFqc72nKm72/y3tWpvbNrLs9/0VFMqlAsImRTv+MAsZYWW99mSmYsdrMRNv0SwXRIEWEpJQQFCPiPzvc8+9/QRBJVv7wRbQbDSA7kb3fZ5jzZnIPYQCUeLJixTQ3DX1H+lR65lQWNtV0GM2BTkkwr+L/buGPcbZpfz1I6LmQD1OR2qZb5p31VW5KEkoR3pBk3Marv+s6eO2XqamERbmI/oMIhLofyTJaZlKFMYlybQ70ozwb7Bpqho7+7A/4HsCcY83eOz1u7vyislZn53JinOpASTmFWlGwobENJF1BQmPKVfoNN88rOeawxkSCNMNAi6e5ivLb2f3g7u7uwF15WpAjyz72tV5D9SWwI/5efJ28LdIQW5EIjJnC35shIBExK0bbFiRkBdICQ4jdY/z4E6rpepZCU39umGQT68CSnSNX/PbXBPJ7M2z093R5tnnS/rz+fJMbkmn+Hsm7dEZ/tKv8G1uaGsmEbEsllf64sgUkhwX6bcwRYCwNY9lyv558dN7eYLbom50viQ/YpSK2ClCZ4/fmVlC+RStRCmuFjFVF+PFUycUkzbjprRMGTNU94C/29tJtT0S19KM6avhDyf8VqBhp29hJfdLmTsGBY6eidbQn2DopcJJna/presGhR90Yeu2XdYtva6anIEma/jr5BBI2ApJ37uiz/lafeVV7dZ91tsbnUzxAFOhvPZud6tW7pSaf/CAQR60sEQbZPwAQCAxX94HwAPqkk5f58slsOWQTbKeF70VqTI18tvuqPFNkzfbDYha2XiVY4XVy2wk1LIkE6hJ9ogwiIeLBvo7U7l/1PPiByrvogpnujkDvPkI9CdtNmqy3xvJkr1JkIRwQJcB79wsi4/+FMA8NNMXs2QPAqSio+o+kDAakTAaLfQpxHDhVb5fLsO36YLNvh7fpDYQ5aOAdRy8uzcf5ZZCSrdpP9yso4jkX5Vj39K80nuFbLq6vCrelSshSj1qVr/m7LiVrpcVpgU3ut0DxCn118nE5AIW04meEQeZJkVyh9inKf5nNSPAOaKZc4nvpSNAh7ZPU3N+ejofckUGiQS+moEEwNPcWxyISaJuh7QIZHFM1/Phbqf3kAQRpVZ2+6FR3vrfj87OIlzLFrpmuCqa64qk00YT3t3aEqlCNe2enMXuhIWX5Lg0FEUmVZU+z7qiXaZa0doPdsZOQQ2Key3bKb+M0ifyRwWNZO9a79PHTlxtGuS2hT/UXO4U/LAdrJpgvuG3QjqttyM6Ckgr55h6+oLMaDlyij6F6wmDmy9JX/8Fy6W6JXWKBsvGqUwsL0f81RjIcWvZlkltGCEtVgSIfp/ljsAoFvF6iMQBN4zyJ0QGpN8QJ6BZik5+1IqJVAU1HneznSW/snc2uGh8pF8YU1MvuiIlCE+idYL8qcjAzhXdifLHER7Sc/Qjln31E4q4vDDRO8obBe+xnGUoC4cLt1r0s3iiO2CRjEmZTaNxlPT1wOmwTF1f7NxwR5HqhouzhX26/6ane/YcyL/dDUZfSN+/a4YwcvX7/cp8pAs5LBdGFmQgCl84nC5IFJ0M2ytnHP1jMTB1BhclGCPVwZVsaibJ8qlG3lfrAkBQ8+vI1UakghtlN/TaJN8a5MY/TbrvpBsYTDgWPGggUV0XfM/SYuSvMyT743G0HDkNf5mNj/7Sh5LAj+0Xj7GN9T82/ei893s2Go6eRzArpa4ZAT+i95etLel4zNL9zATMvGoIP9IFSfwGxsovE3/mg5qoW1oQr60HeaLXd25kCxIQOovUJRPj3jrQD+otztgmCWTLlliUMBDIrRga4WH7BdKXXmNYlJgMnRiSPUfq9aq1dDDR05SeahasStQdkP+BiH7LuUykbrAL9Bg2lnmPSFeGqGCvTGRFv0YO5JwaIKUoV0vP0sq7anNdV3e94nwZD55D3pQoLD6L3lc9K2T6ivzyqLc5a86vSYXjTMUrAIkFWUZX6C7tf7nJYD4koc3vrNGrYvwyhZL/YjR6xRxtr74djXa7b0cv4fjirIbN8Wh9zYBkFBASDws3D7VkRzONmgKMa7K1rmSLQlEzJmthpRR8cQdyZOsTS3ga1Y6ieQOBBZP09JRZmHmNqhOQABn9u0zOL+nFf8Peh2cBqkhS8WOxSOPIxwXF92QrpNhDp9pMS0iPDEg7Sx6rrNQt5kzdVCZ7huXIcQcbiV6dyKufnrpHqeBiq2b7+Ja+E8DsnJQcjeYiKwxHqL9AMIuvrcD6U/Azh7ve+o8rKpVuauYno+0ByPunkQyQ9+f+gOptiXt/TlK4kMOyGOjdN1lO87ZcG3RjPjuvsrmZCiawFEPIbkFPJ51qBtGOchaIT7anpzW8snjEt6ywibrlFSDL3b4Chy5Uyrs9bisztMJ0sLZ2WVWp/S0nFvCUoFFeTrc8CSpgctEiyoceWfiSY5s2Wemh14L6TxISvAZ48bZt8BnNV4aqzseoVs5SxipY8rQGgj/cLnM7izYYAG9Sc+Uct6d9raDBxzqzoUW+yXLgdgvYFLuKcO5WJW013bASFzh6FP9Jc/gkaGmSIYTVpbcgiRyfAr1KU6EP9vt92I5evyOFrk+bPWb7huZ7mahyHLfEAtoSJl1f/Y+05VtJQJBbDuSAbEv7+ZHrseOby/TunwHE+YWsbrQewuwa8SYGAWrMcCqG6yDVi6CUNivzHGkMcDp+T2ZXY3mqzDA9NnqXgixHg6iQ+w5uYmrBdCl/pwVQQFg2YLWKFlpzyDxBcHQuodFQX90HSGoPalqppZrMkvTeh1J7wO62VPnMNQr9Lr5jfV52gGBfLMeyM+phSvnsjTwjNkq6c5WiuUsGKPJuMmOUlbi1xb7WW7jdZgcDI9Gzl7BLnq84VM9o4xPWumESOpK/1rsweTS0XMkKKJr6BS9x3Qq3uUb3QeP4l4P4OQR+KjA9NWHue5k8XoA18Cg8x8qQ79HuugbygGqspUfsOA6VjA1YhVg7S2XWpLTW34jS30y6htep7eniKCl55sBC1REo7LRzK95ZdjEOQmNSpmCJ5gAYT27N7KWcKUWyI9/ZsL0fy2/Xb+y/qJh17cvarY1VDc8E+9waaZ+H5kR/F/MtMPu9cqt8C1lXmnoDf5LNsW+58u7q/AZMnofd5xkweOeOBQgHgW0uxBriDGx5FxqZGSj1QdRBMix+j0eJR9tpqoWZRwGzr2lZNd2OQEZo1CH/QnWsDQrCeIwnPCh1FPSW51Ui+rU1CB3xj3UARrf2pvf6zzId7PVxEIGePJ3aYBMZGk9+BICBiYhvhnqEYs5Q1U8uhAb45SAdR7zUgUvzyWfmpsdB5g09MLe/XYd3aKU4ygAi+pW2hTi6rK4eokNycJfnY5lijXfUBETgozLYlzrL9mZTbK+qjcG0OnyEk1ZF5v7SRKrdP3U1ckLzxyNdhKDrk7Q9wU/BtwncTvfXtS9cslXLMQC9Hn569+MPTXOjlUufhlj43prsccTQDc9fvPiWDl7u1bOm7duim9DseKCpUm+yk5NnpKdFd9Slr+uC+qkp8+UGccDPGvXAF2bUBKrph7VqlRshHdcBMFESmqTl3Q4Nn5SB+c4INgHfeRA3UerHg1bClLdxKYbEks16paiZOKNvnZ3NJU2izeauqq8A9EJXi2DrIEX9wprxQl0BnZ57FY3qxHBULeNwV1nsLsHNvVelYZ9GnwZ6pIqrAdMbzxi8tKM8i8KhRXRuUh8aEiTEIiGpv+OL8mZOxXJuntEjr5dVfsUHLDfxEavefKQVbj5mbZaFsfl1vv4qdONKWxhYfKuN8SHVQhiXdmCSidw0buKR0jVpQYhNuao9EQ0//FczNUVADOmqJm4tYRixOoy2HvIvSUd0l1eTqowfL8t1Xj+krnifPrIDLKy4V5yncui2iBPOAbG9WiEdotW3pker2Ly58vJvdN+P3SjkaWffe4MJ0bn2bA0wTnQbVSogUvG6W+H+MnLGOs5mlDIw04nHXICpQutKZawr+wPPA9+mig1ty3ERqvA/CF8sYrR7EkIyceEHTjrr/pUq2s/rnLSqF/hxj5QX81Vn+f3A/RK4e/Xdzj5fxuMUre5QMZFi9vH+BUmq8GVlT26Ct7+rs6wEF0hOxp5TWBuyPkJ3qcNOFaQYyIauM90ifXgPZ3XiyLFw1VrroUEGyeaJ9Rqs69ErqfsdUHSQRxVcDHdnItFWj9rFn5oKr+Vcbeo5ldHCTjWp5QgfVU+rd2GsbW0CREH5InkGJPLF3jIkaufL0UveAOUUHfKGxe8A5gfkNknHvAaGXOyiT7806o8GkXw/IyApSz6P43F2unuW7D6PJeTUm7dQom7SaK59weLdvzGu4cPg2j8aiU9nlU4yPPrRF8/8HwjPEm1TdE4i3IijAG6i44Q6tEydCP8F16SJ87MFMaD+T8YR/R91wGBo8z57bYr/r9fG3VP7ViL8lURr+GDkLXg0g1AeCzGlH990K8mprRLk/AQFMUTeoETlY5B6Iv16Zl0zP4trpl8naaufuH88D5DpL+O00TU5VrPm79OzG8p0lxiNwG5ojJou7rfuR727fNMjQbiHWYQeU0BW36uwNzJtsiyz10Awfh3gx8GaalNi92rdAULrqOHGF/Frkz2P/ISY3p6bKxXAr/nlw/5uWl2JWYyoMhDLVciuKEH8FwsgfJWVjv/CrEMciy8e3B8mjCjCz5rF8RcE4ZWwfaCAZ1JHxRizDnoC5h5tu/gti15hsn336kz++CeRAjP6l8bTFawvUIfHcBPdavhhcN94Okvjzpz3WEwWWKSR7NT1lmMkNMZ/+T2Ttqv7Mt/AZi++7Tc2Ml6HfnUsdMjkzd4wKx1tFrSUxWX2XoJDSK0cT5vWHcDZmNALltm9YP82quKRrSyn3gXJBm4xvhiuivor1Z1B/nXqWCJLKK892lzAEtNTCxRrjnCCeDAIRgsdPH8lnHOADtLWcyje0NPlbKRwzuHVcWA8SpsO2N5GaF8//HRB26Yavcrd+x0aXoBG2rK9SOCZtsgmLXDkIvgKVT5E7bgeY8u8Km+/s6hzsTcDMSCck4yvEDuX+XRp4MK9Nz9QkNc+FCStKZ6Zn2XnBtwQe6sjt7VbDaPojU5g9aM1MrYYn12afGa4kvZGtcUtRAvmLJef+PA4HpH1kzhaZ82QGHEiYMwhB497kI/SjJ9ji1g6dkHLp5hFdbHMYSkFbmU2188QC/yubpqNpWrrCpbMDajigKRxCcjC8p7R5Bh1HCAHVX/rb3lgpaLZlgOZaG4fgpSEIUBwy6xmOkA2YHu0hBXogelXr2grrM8rgxbQmGzWdYAFjM9KozDD6IjdaYG/cjYAgM1NP3dVcHeugwN9Ptjwnz5YspH39JXpBcbNkE/MfRdJOufuWQiFlGftq1pjKQnPx3BV7GYjeCBdZiw2M0qrQztXDEgB5xpYiJg2+EM9ro8ZV8YGbaCLplGtoYr5NkY/LVM9AgC54N5EXvzX4n/loRR6Li2kA+WXT/ILIuBx0UiqjPYGm0BZknlfzlxY86SPTmLeDhRQQWMQj9xklHlb+99I0hx/V/HJalJA+z0cdIBCd8nPH9goB13AJHrp7cHYS9mCi/xo7MO7nRy36jIChf1YO75rNrF62FLwmAuDzAHJASAZYSM0T8/f1wFZ+6S6sTTtsMbwKLUrgWDN1TIeE+5u+YhK/t/2sdBsUdPSKg+I/pDkDu2qTDQqWYekhXv9+X9KU/EGS652Xf8XejW40Nisd7u62IcAwJZyDs5KO5cjZSnqpFzPfj8jsjG5XFUWVIFUKaDGATLhX+L95AhFYO2QmJ/+Z3sOQPb3vtGkg8maVgP4ehE7eY6VwbxGXNGJ94LpWlXjdVr7n3aikef2WHNUJ9enh/MMmDHeNQIP1zogbV3PhL32hr7b5QdD+HuAFNFYNA0haV4n6oMlhB7ztHcbCzXKzLKQObyB1CTmlnSZJ3iquWS8UaNdlrNW+SJLRMtidNTPjTUk3SjA21S0EaLYu74WXtoFYi46k9va/YZx88CrvaxL7I4kJLOXHhBGskUYVrvUcA5bJ8STE0fX4ckzYrB7u0fLW5BWOLXvSTPELlbtVWsazXnp5GrhHBzLFAzrK0sTV/BiyBofTTpcr+rgzFQwbMxSITxzN09MDkwm5LSajRZ0zwFTLTIRSXZajw0ajvbQedPVRXwq5y1WLVez77QO3NnKhX2103ue+M5l/WJehMN0ccATHHNMmwsLnWyO11Hb9cElrQsWC3sF1TeYDn9CBVE53gbc48hV9hpsSwdoU97to2++ibSfDgWN4ijnbyJ+hWu4Dp54g1W13RRAN6jxxfMZfTKkYsGB5C8/EdLUe5yl3tOp6z2Ts94job/8o+jJrOvRbJr/1ru6XMoBN4pMbzna3shfKHJyhEfUR9SWe6Kee5yeWKd7kvXbk2zh3m/FA7dLf2/ASYYDal7nVVB/bSMviOdgyaRZtG6vJ7pvRgfQqWMzdGsZbwZQljRMHRKxtsmFn5ABOP28+bx9++bt28/3349m/V3r/Bljj93U1f1DdyqvmEkPDGOi8HM6sCSlrCG/e8SW2UaEaacHvkigfh+KAYXR3nQ+fW1yL9otMIwhmwcB8+P+wIgkRkNVQlq/rpZXH+EuCOF5GK+YSn/Jy6bfT/UZM4dwlAQHxGVBfqgxkSCWJPNyjC5s2mr2PV/7Vt8oW/Gp4Jlk96B1p0pLhEZkn4DND2P1HV9/Z9H2+ZL39I51Oe+gGJGr6Fwv9LGDXkMCkIdSCKnzhJrK38eFz2dfCBY+1Vsdh05iULG4CLIfPnFc+15F5io3AQRs/PRU/g7z1ZU5jiPJHAJ9SQd5/IWenf8CuMGv/4Oa6u84fuaof9bV62q9oM+2E+qJqkL6oxmIo783zJ5i2rK/6NN/AUqE3qALHt2vh6YuUDU5/49/A1BLAwQUAAAACADPbD1d5pHAr7sHAACLHgAAFQAAAGpzL2pxdWVyeS50cmVldmlldy5qc7VZbW/bNhD+nl/BFQYkdY5iBwjSOUuHzijQDsXe0k8NAoSRaJupIqkinaxN/bf2B/bHdnwVSUmOk279kEbk8fjwePfcHXPwfA89R+8bQm4puUPT9KhuCNpH13+sSfMZ1cV6SUvEK7SiOUG4zBFbVXfoqsFltiIMVQuEEYfloEZomlf154YuVxzFWYIOJ5Nj9Ms/fzcl+oDJYkEa0mjBP2FDRqtyhkZv8xm6/iT2S7kGkl4zdHR89IPQ8GJ/crw/maLJ8exoMjt88QFdV6Qp0y9GIxopnQd7eycoXqzLjINiFI8SdL+HUFaVjKP5u1dnZ6/P0KkcQ6iqCewdif+isRzJiooRgBKpX/Qo+auGU+OrgsBM+9GZfUM5bgj2hPZXalALF5jx1z0L/PFgUVYVBa6ZBuB8dedbjc5gD4Z535JgYvuyrnzvETtnc6T0nB5ZWRzuvpsT+DGyTiHuDm4JM0bYzF4oCIHUwQFqyF1DOTgpA5e8o/mS8DEM3lS3tFwiXBSIrwjcGG+w9msm1cMIKfN4lC7KsXYOdofrudhohlp3kjv/im/IdIzs74eJXmL8zM68LsgNKTmbAmy+oixd0IKTJr5MR/etqs1lcqLXDwodglAqD0IkqNjZPcV5HgxOrcYuln410z41h1ZNQ/gaIljgU0MbdWkNqQuckUcbytE3aJRHAU3F/SUethUsboaRhbemxRnclZVBX7+CO4qJqMcSqZxx2KZVCU4VCxEHrNFvbboZo+1L3fN3VweHJYJx31fLpYi5Vi9lr0p6gznJ4SIgAK5w9rHdiy5cCReDPB9WE/G9Vg+xyeUOkQDfq9rCQ6RgJFRIcLYasBfS+Uad/dz9SCmLoxlknxyIOkE/oUgkoAhJqshJdBHbbc2h+OeaQF4ysNDp6SmKzMaRvy+yYimu60JtOka4Wa5lxHjKN/b3TXvW7kW8AVz/5zXIcz/xEsRa12KPtVd7k50NW/t4NoF6ogZG/1lXDK5hVBVxRjgHhma+Sb7zJ1NQ00CYww/PRoZ0RcaGCJFxe4oEnej8kKq5zeWJbwhNPNFMZKH9bEWLfFZWPF4XSeQErtEipJJ+FZej+wCrTr8kF+4qXNXDt5H7OAhFDbJJgPMWFHgserkuAIF/UcayPdQJwYFZ/FLi9lhB+vPcpMvW6kzDHCMVz01rz369Eq/6wgnsYq1gADPI7+7wurySE1lBIa5M+nYleuddSiS3EH2+60lXBYDSP+V8CqUCZPkwovWxdEAbQi0hz8fJYDy32ODuYVEEJYi0R+JMtVlFXI3rrewBP+21rKY116Rqf9/32oLSk3PTr+enY+R+tdVXC1njEff6WDBOafkUNE7J6MIpCDc1YFsugYtc5vTWiRQt4hRN2vx6Ii1IueQr3yECvYKPRL1w+SPoVtn+9Fl3i2cHL01E7gCi9SSDxM3fPXyixZLtWVGYRRe8AD+KXOcdqaXGvQXHllxsxXkjQgtWAY2wuqBwyShKhgoO8c/s8T1Q5+heKNyYBgBdehHjxU+nzNF6XMM4FOaTzDbDppIZYsNPHq0ZuuijtLCsM7KGmcGItt6HVqKqPlIius/IcpBIq1bbiafM9ryug0YFBSsHOS4O9/XJIpxN1Tl70prNyJ2T6DVORuoXgKWtmdI0BcJk/u3rlBKUQaFbnU8uZFXk3W3nau1W+ub6KluXNIx2d0znFOMNPh3ZxqyPj3Qz2xJOpzt/QFd/czxEp306ZSOyM+A+pI+DOEj1PRYVZYU77HYNXZ/EtrIcctegiAyl1iX9tCa+r4Ve5ZFQyuhVIZaG49s8YijzPNkttqWyb/KNHu/YAfxDLrIj3F38ZNBTrK+IxubbPGUTMoZk0hxzHOvusonautR7GbFJpiVrK7CC4xTkd9IwyoDcM5IKOtO9XIhqbJncrjcDqVszd07qAttG50DevKkKr/wDmbkaFpWpi64Xo9Vx4tLnkFAqWuK4m2m7Dzd7KiPvOVTNSENxQb+Q2FjByYD6CFYY6nYMnTkkgs5zDoxBuzOFbmfSbmYymbhhSEXnF2rK2luWMDEdIyCK05dS7JxeiDQdE9P66/JUPBcLj5WPAHIbfeBRqhK5rQJSk9jHUmF6XdEyjkQFFEj8VotDKTfYeEbJyS5mUWdjvIJiX5YWQ0A0UuEtSjosVLR91KQp2qKufwb2cpMr8frHc6BYRt4CyWqbbn86sQ9KHUt0QsvpH20c2WdTyrNVW46ltVrmnBYzIp6nhVmiWafgUfE1b8seNlTusMeWOVvvs/OC5OHo7y/nA+9Gg09G7fAD3tUKXkEO+Ri+ASgbFlWG5ftM14rZuhHp1a9TIW2a/nOoD/BeNxuyANu+q+6g4YUNQVS03WbXnvm+ml9ZU+Ppbc4UYsrJjXx71ZIt1zNSkAySS2SKBhhbF2Mky27RqZslur0PqNBAeKg9l3IChO3RxQbe9LcWcwManpSoHyyK/ttSeTfoO5ZEA9Gx3edzssDrgs/6pLqc5WdbmTfHKMjK+t1fslsDrheri5e0GnvkGj4nDXWtKos/EGU6xpQMUHJQEYuHSzUnumAVMMDXvFmTlqrDP8wscMH0tCYZ8Xw1I5/iSRK1B9dNtT5y74NO4i+f7rDccfZg9eGW1YnOuZskVo/98P0vUEsBAhQAFAAAAAgAzmw9XbI6HNmBAAAAqQAAAAsAAAAAAAAAAAAAALaBAAAAAGNzcy9hbGwuY3NzUEsBAhQAFAAAAAgAzmw9Xa1K8t4OAQAAdwIAAA8AAAAAAAAAAAAAALaBqgAAAGNzcy9jb2xsZWN0LmNzc1BLAQIUABQAAAAIAM5sPV0x9dhVDwEAAOQBAAANAAAAAAAAAAAAAAC2geUBAABjc3MvY292ZXIuY3NzUEsBAhQAFAAAAAgAzmw9Xf2s4omFAwAAcQ0AABcAAAAAAAAAAAAAALaBHwMAAGNzcy9qcXVlcnkudHJlZXZpZXcuY3NzUEsBAhQAFAAAAAgAzmw9XQz3kjHIAQAA3wMAABcAAAAAAAAAAAAAALaB2QYAAGNzcy90YWJsZV9pbnNwZWN0b3IuY3NzUEsBAhQAFAAAAAgAzmw9XfDZPXPSAgAATwMAABoAAAAAAAAAAAAAALaB1ggAAGNzcy9pbWFnZXMvYWpheC1sb2FkZXIuZ2lmUEsBAhQAFAAAAAgAzmw9XdnttDAiDAAAHQwAABYAAAAAAAAAAAAAALaB4AsAAGNzcy9pbWFnZXMvY29sbGVjdC5wbmdQSwECFAAUAAAACADObD1dqhBuP+IOAADdDgAAFAAAAAAAAAAAAAAAtoE2GAAAY3NzL2ltYWdlcy9jb3Zlci5wbmdQSwECFAAUAAAACADObD1dGJFxlRINAAANDQAAFQAAAAAAAAAAAAAAtoFKJwAAY3NzL2ltYWdlcy9kZXZpY2UucG5nUEsBAhQAFAAAAAgAzmw9XUeVfk5uAAAAbgAAABMAAAAAAAAAAAAAALaBjzQAAGNzcy9pbWFnZXMvZmlsZS5naWZQSwECFAAUAAAACADObD1dif4Cz2oAAABpAAAAHAAAAAAAAAAAAAAAtoEuNQAAY3NzL2ltYWdlcy9mb2xkZXItY2xvc2VkLmdpZlBLAQIUABQAAAAIAM5sPV2vg1pyawAAAGoAAAAVAAAAAAAAAAAAAAC2gdI1AABjc3MvaW1hZ2VzL2ZvbGRlci5naWZQSwECFAAUAAAACADObD1dn+ZOOk0AAABFAwAAFAAAAAAAAAAAAAAAtoFwNgAAY3NzL2ltYWdlcy9taW51cy5naWZQSwECFAAUAAAACADObD1dXPRNOVIAAABJAwAAEwAAAAAAAAAAAAAAtoHvNgAAY3NzL2ltYWdlcy9wbHVzLmdpZlBLAQIUABQAAAAIAM5sPV0AxTMIkwQAAFUHAAAiAAAAAAAAAAAAAAC2gXI3AABjc3MvaW1hZ2VzL3RyZWV2aWV3LWJsYWNrLWxpbmUuZ2lmUEsBAhQAFAAAAAgAzmw9XZKcMpjaAQAAwAQAAB0AAAAAAAAAAAAAALaBRTwAAGNzcy9pbWFnZXMvdHJlZXZpZXctYmxhY2suZ2lmUEsBAhQAFAAAAAgAzmw9XdU53UoKBQAAyQcAACQAAAAAAAAAAAAAALaBWj4AAGNzcy9pbWFnZXMvdHJlZXZpZXctZGVmYXVsdC1saW5lLmdpZlBLAQIUABQAAAAIAM5sPV2C6Ws35QEAAMYEAAAfAAAAAAAAAAAAAAC2gaZDAABjc3MvaW1hZ2VzL3RyZWV2aWV3LWRlZmF1bHQuZ2lmUEsBAhQAFAAAAAgAzmw9XVvL44AqAAAAJwMAACYAAAAAAAAAAAAAALaByEUAAGNzcy9pbWFnZXMvdHJlZXZpZXctZmFtZmFtZmFtLWxpbmUuZ2lmUEsBAhQAFAAAAAgAzmw9Xd/QdDN8AgAAAAUAACEAAAAAAAAAAAAAALaBNkYAAGNzcy9pbWFnZXMvdHJlZXZpZXctZmFtZmFtZmFtLmdpZlBLAQIUABQAAAAIAM5sPV06aDg0lwQAAFUHAAAhAAAAAAAAAAAAAAC2gfFIAABjc3MvaW1hZ2VzL3RyZWV2aWV3LWdyYXktbGluZS5naWZQSwECFAAUAAAACADObD1dBdMDM+0BAADOBAAAHAAAAAAAAAAAAAAAtoHHTQAAY3NzL2ltYWdlcy90cmVldmlldy1ncmF5LmdpZlBLAQIUABQAAAAIAM5sPV01vNAHmAQAAFUHAAAgAAAAAAAAAAAAAAC2ge5PAABjc3MvaW1hZ2VzL3RyZWV2aWV3LXJlZC1saW5lLmdpZlBLAQIUABQAAAAIAM5sPV0mC+N27QEAAM4EAAAbAAAAAAAAAAAAAAC2gcRUAABjc3MvaW1hZ2VzL3RyZWV2aWV3LXJlZC5naWZQSwECFAAUAAAACADPbD1dIdNc++gOAABBEAAAFAAAAAAAAAAAAAAAtoHqVgAAaGVhZC9pbWFnZS9jb3Zlci5wbmdQSwECFAAUAAAACADPbD1dDO7CAZ4GAAD7BgAAGQAAAAAAAAAAAAAAtoEEZgAAaGVhZC9pbWFnZS9sb2FkaW5nLWxvLmdpZlBLAQIUABQAAAAIAM9sPV3xbjXCugEAAG4DAAAWAAAAAAAAAAAAAAC2gdlsAABoZWFkL2ltYWdlL2xvYWRpbmcuZ2lmUEsBAhQAFAAAAAgAz2w9XQmfvQaCEAAAjhAAABIAAAAAAAAAAAAAALaBx24AAGhlYWQvaW1hZ2UvdG9wLnBuZ1BLAQIUABQAAAAIAM9sPV3ipb0ZxgYAACcaAAAMAAAAAAAAAAAAAAC2gXl/AABqcy9maWx0ZXIuanNQSwECFAAUAAAACADPbD1dDsYyXdF4AACdXQEADAAAAAAAAAAAAAAAtoFphgAAanMvanF1ZXJ5LmpzUEsBAhQAFAAAAAgAz2w9XeaRwK+7BwAAix4AABUAAAAAAAAAAAAAALaBZP8AAGpzL2pxdWVyeS50cmVldmlldy5qc1BLBQYAAAAAHwAfAG4IAABSBwEAAAA=
'@

# 复制样式主题：优先使用与脚本同目录的 report-theme 目录；不存在时解包脚本内嵌的主题资源，
# 保证只复制脚本单个文件也能生成带完整样式与脚本（jquery/filter/treeview）的报告，矩阵过滤等功能依赖这些文件。
$themeDir = Join-Path $scriptRoot 'report-theme'
if (-not (Test-Path (Join-Path $themeDir 'js\jquery.js'))) {
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $tmpZip = Join-Path $env:TEMP "vsphere-report-theme_$PID.zip"
        $tmpTheme = Join-Path $env:TEMP "vsphere-report-theme_$PID"
        [IO.File]::WriteAllBytes($tmpZip, [Convert]::FromBase64String($themeB64))
        if (Test-Path $tmpTheme) { Remove-Item $tmpTheme -Recurse -Force }
        [IO.Compression.ZipFile]::ExtractToDirectory($tmpZip, $tmpTheme)
        Remove-Item $tmpZip -Force
        $themeDir = $tmpTheme
        Write-Host '已解包脚本内嵌的主题资源（未找到 report-theme 目录）。' -ForegroundColor Green
    } catch {
        Write-Host "主题资源解包失败：$($_.Exception.Message)。报告内容照常生成，但无样式且矩阵过滤不可用。" -ForegroundColor Yellow
        $themeDir = $null
    }
}
if ($themeDir -and (Test-Path $themeDir)) {
    # 逐目录校验：report-theme 若只是残缺目录（缺 css/js），Copy-Item 会抛异常中断整个流程
    foreach ($pair in @(
        @{ Src = 'css';          Dst = (Join-Path $reportDir 'data\css') },
        @{ Src = 'js';           Dst = (Join-Path $reportDir 'data\js') },
        @{ Src = 'head\image';   Dst = (Join-Path $reportDir 'data\head\image') }
    )) {
        $srcPath = Join-Path $themeDir $pair.Src
        if (-not (Test-Path $srcPath)) {
            Write-Host "主题资源缺少 $($pair.Src) 目录，报告样式可能不完整：$srcPath" -ForegroundColor Yellow
            continue
        }
        try {
            Copy-Item $srcPath $pair.Dst -Recurse -Force -ErrorAction Stop
        } catch {
            Write-Host "复制主题资源失败（$($pair.Src)）：$($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
}

function Write-HtmlFile {
    param([string]$Path, [string]$Content)
    [IO.File]::WriteAllText($Path, $Content, (New-Object Text.UTF8Encoding($true)))
}

# 汇总统计
$critCount = @($script:Findings | Where-Object 级别 -eq '严重').Count
$warnCount = @($script:Findings | Where-Object 级别 -eq '告警').Count
$conclusion = if ($critCount -gt 0) { '存在严重问题，需立即处理' }
              elseif ($warnCount -gt 0) { '存在告警项，建议尽快处理' }
              else { '整体健康，无严重异常' }

# ---- 设备列表（ESXi 主机 + vCenter）与发现归属 ----
# 连接 vCenter 时始终保留一个 vCenter 设备列：即使没能定位 vCenter 虚拟机，
# 集群 / 报警转发 / 数据存储等 vCenter 级检查结果也有归属设备，不会从设备页丢失。
$vcDevice = if ($vcVM) { $vcVM.Name } elseif ($isVC) { 'vCenter Server' } else { $null }
$devices = @($hosts | ForEach-Object { $_.Name })
if ($vcDevice) { $devices += $vcDevice }
$devFolder = @{}
foreach ($d in $devices) { $devFolder[$d] = ($d -replace '[\\/:*?"<>|\s]', '_') }
$vmHostMap = @{}
foreach ($row in $vmRows) { $vmHostMap[$row.'名称'] = $row.'所在主机' }

$devFindings = @{}
foreach ($d in $devices) { $devFindings[$d] = New-Object System.Collections.ArrayList }
foreach ($f in $script:Findings) {
    $o = [string]$f.'对象'
    if ($devFindings.ContainsKey($o)) { [void]$devFindings[$o].Add($f); continue }
    if ($vmHostMap.ContainsKey($o) -and $devFindings.ContainsKey($vmHostMap[$o])) { [void]$devFindings[$vmHostMap[$o]].Add($f); continue }
    $hName = ($o -split '/')[0]
    if ($devFindings.ContainsKey($hName)) { [void]$devFindings[$hName].Add($f); continue }
    if ($vcDevice) { [void]$devFindings[$vcDevice].Add($f) }   # 数据存储/全局类发现归入 vCenter 设备
}

# ---- 巡检项定义（父项 -> 子项）；Applies: host=仅主机, vc=仅vCenter, all=两者 ----
# 判定依据：Cat=按问题类别匹配，否则按 Add-Finding 传入的稳定标识（Key）匹配。
# 不再依赖提示文案关键字，避免改一句问题描述就把矩阵里的 √/x 静默改掉。
$itemGroups = @(
    @{ Parent = '主机检查'; Items = @(
        @{ Key = 'Power';       Name = '电源状态';     Applies = 'host' },
        @{ Key = 'Connection';  Name = '连接状态';     Applies = 'host' },
        @{ Key = 'HostUsage';   Name = '主机使用率';   Applies = 'host'; Keys = @('Cpu','Mem') },
        @{ Key = 'Cpu';         Name = '主机 CPU 使用率'; Applies = 'all' },
        @{ Key = 'Mem';         Name = '主机内存使用率'; Applies = 'all' },
        @{ Key = 'NetTp';       Name = '网络链路';     Applies = 'host' },
        @{ Key = 'HwHealth';    Name = '硬件健康';     Applies = 'host' },
        @{ Key = 'Ntp';         Name = 'NTP 服务';     Applies = 'host' },
        @{ Key = 'Scratch';     Name = '日志目录配置'; Applies = 'host' },
        @{ Key = 'DiskLatency'; Name = '磁盘延迟';     Applies = 'vc' },
        @{ Key = 'PowerDetail'; Name = '电源详情';     Applies = 'host' },
        @{ Key = 'HostDs';      Name = '本机数据存储'; Applies = 'host'; Cat = '主机存储' }
    )},
    @{ Parent = '存储检查'; Items = @(
        @{ Key = 'Datastore';     Name = '数据存储使用率';   Applies = 'vc'; Cat = '数据存储' },
        @{ Key = 'StorageDevice'; Name = '存储设备状态';     Applies = 'host' }
    )},
    @{ Parent = '虚拟机检查'; Items = @(
        @{ Key = 'Tools';    Name = 'VMware Tools 状态'; Applies = 'host' },
        @{ Key = 'Snapshot'; Name = '快照数量';          Applies = 'host' },
        @{ Key = 'VmPerf';   Name = '虚拟机性能';        Applies = 'host' }
    )},
    @{ Parent = '集群检查'; Items = @(
        @{ Key = 'ClusterHostRes';  Name = '集群内主机资源状态';     Applies = 'vc' },
        @{ Key = 'ClusterHostTime'; Name = '集群内主机时间配置';     Applies = 'vc' },
        @{ Key = 'ClusterHA';       Name = '集群 HA 状态检查';       Applies = 'vc' },
        @{ Key = 'ClusterNet';      Name = '集群网络端口组检查';     Applies = 'vc' },
        @{ Key = 'ClusterLun';      Name = '集群共享存储 LUN 状态';  Applies = 'vc' },
        @{ Key = 'ClusterHba';      Name = '集群存储适配器状态';     Applies = 'vc' },
        @{ Key = 'ClusterVm';       Name = '集群内虚拟机状态';       Applies = 'vc' }
    )},
    @{ Parent = '日志检查'; Items = @(
        @{ Key = 'Log'; Name = '系统日志分析'; Applies = 'host'; Cat = '日志' }
    )},
    @{ Parent = '证书检查'; Items = @(
        @{ Key = 'Cert'; Name = '证书有效期'; Applies = 'all'; Cat = '证书' }
    )},
    @{ Parent = '告警检查'; Items = @(
        @{ Key = 'Alarm';    Name = '监控报警信息'; Applies = 'all'; Cat = '^告警$' },
        @{ Key = 'AlarmFwd'; Name = '已转发的报警'; Applies = 'vc' }
    )}
)

function Get-ItemStatus {
    param($Item, [string]$Dev)
    $isVc = ($Dev -eq $vcDevice)
    if ($Item.Applies -eq 'host' -and $isVc) { return 'nosupport' }
    if ($Item.Applies -eq 'vc' -and -not $isVc) { return 'nosupport' }
    $list = @($devFindings[$Dev])
    if ($Item.Cat) {
        $list = @($list | Where-Object { $_.'类别' -match $Item.Cat })
    } else {
        # 支持一个巡检项汇总多个稳定标识（如"主机使用率"= CPU + 内存）
        # 注意：$Item 是哈希表，$Item.Keys 会返回哈希表自身的所有键，必须用 ContainsKey 判断
        $keys = if ($Item.ContainsKey('Keys')) { @($Item['Keys']) } else { @($Item['Key']) }
        $list = @($list | Where-Object { $_.'项' -in $keys })
    }
    if ($list.Count -eq 0) { return 'success' }
    if (@($list | Where-Object { $_.'级别' -eq '严重' }).Count -gt 0) { return 'fail' }
    return 'warning'
}

$statusMap = @{}
foreach ($g in $itemGroups) {
    foreach ($it in $g.Items) {
        foreach ($d in $devices) { $statusMap["$($it.Key)@$d"] = Get-ItemStatus $it $d }
    }
}
$markMap = @{
    success   = @{ M = '√'; C = '#00cc00' }
    fail      = @{ M = 'x'; C = '#e83917' }
    warning   = @{ M = '!'; C = '#f57c00' }
    nosupport = @{ M = '-'; C = '#808080' }
    nocheck   = @{ M = '○'; C = '#808080' }
}

# ---- 1) index.html（左右框架） ----
Write-HtmlFile (Join-Path $reportDir 'index.html') @'
<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<link href='data/css/all.css' rel='stylesheet' type='text/css'>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<title>巡检报告</title>
</head>
<frameset id="tFrame" cols="20%,80%" frameborder="1" border='1' framespacing="1">
	<frame id="lFrame" name="lFrame" border='1' scrolling="YES" title="lFrame" src="data/leftTree.html">
	<frame id="mFrame" name="mFrame" border='1' scrolling="YES" title="mFrame" src="data/head/cover.html" />
</frameset>
<noframes><body></body></noframes>
</html>
'@

# ---- 2) data/head/cover.html（封面） ----
$coverHtml = @"
<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml">
    <head>
        <meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
        <link href='../css/cover.css' rel='stylesheet' type='text/css'>
        <title>巡检报告</title>
    </head>
    <body>
        <div class="title">
            <div class="txt" align="center">
                <h1 align="left">巡检报告</h1>
            </div>
        </div>
        <div style="padding-top: 5%">
            <table align="center" cellpadding="0" cellspacing="0" border="1" width="60%">
                <tr><td class="blueCell">巡检目标（vCenter/ESXi）</td><td colspan="4">$(Esc $vCenter)</td></tr>
                <tr><td class="blueCell">平台版本</td><td colspan="4">$($summary.'平台版本')</td></tr>
                <tr><td class="blueCell">巡检范围</td><td colspan="4">ESXi 主机 $($hosts.Count) 台 / 虚拟机 $($vms.Count) 台 / 数据存储 $($ds.Count) 个$(if ($clusters.Count -gt 0) { " / 集群 $($clusters.Count) 个" } else { '' })</td></tr>
                <tr><td class="blueCell">巡检结论</td><td colspan="4">$conclusion（严重 $critCount 项 / 告警 $warnCount 项）</td></tr>
                <tr><td class="blueCell">巡检时间</td><td colspan="4" name="insDate">$($startTime.ToString('yyyy-MM-dd HH:mm:ss'))</td></tr>
                <tr><td class="blueCell">工具版本</td><td colspan="4">vSphere Inspection Script (PowerCLI) v$ScriptVersion</td></tr>
            </table>
        </div>
    </body>
</html>
"@
Write-HtmlFile (Join-Path $reportDir 'data\head\cover.html') $coverHtml

# ---- 3) data/head/inspectCollect.html（统计总览） ----
$devStatRows = foreach ($d in $devices) {
    $f = @($devFindings[$d])
    $c = @($f | Where-Object { $_.'级别' -eq '严重' }).Count
    $w = @($f | Where-Object { $_.'级别' -eq '告警' }).Count
    [PSCustomObject]@{
        '设备' = $d
        '类型' = if ($d -eq $vcDevice) { 'vCenter Server' } else { 'ESXi 主机' }
        '严重项' = if ($c -gt 0) { "严重：$c" } else { '0' }
        '告警项' = if ($w -gt 0) { "警告：$w" } else { '0' }
        '整体状态' = if ($c -gt 0) { '严重：需立即处理' } elseif ($w -gt 0) { '警告：建议尽快处理' } else { '正常' }
    }
}
$collectHtml = @"
<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml">
    <head>
        <meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
        <script type="text/javascript" language="javascript" src="../js/jquery.js"></script>
        <link href='../css/collect.css' rel='stylesheet' type='text/css'>
        <title>统计总览</title>
        <style>
            table.tb { border-collapse: collapse; width: 100%; margin: 12px 0; }
            table.tb th, table.tb td { border: 2px solid #9e9fa2; padding: 5px 8px; font-size: 13px; text-align: left; }
            table.tb th { background: #D7D7D7; }
            .crit { color: #e83917; font-weight: bold; }
            .warn { color: #f57c00; font-weight: bold; }
        </style>
    </head>
    <body>
        <div class="title">
            <div class="txt" align="left"><h1>统计总览</h1></div>
        </div>
        <table class="tb">
            <tr><th>巡检目标</th><td>$(Esc $vCenter)</td><th>巡检时间</th><td>$($startTime.ToString('yyyy-MM-dd HH:mm:ss'))</td></tr>
            <tr><th>设备数量</th><td>$($devices.Count)</td><th>巡检结论</th><td>$conclusion（严重 $critCount 项 / 告警 $warnCount 项）</td></tr>
        </table>
        <h2>设备健康一览</h2>
        $(New-Table -Data $devStatRows -Columns @('设备','类型','严重项','告警项','整体状态'))
        <h2>各主机数据存储水位</h2>
        $(New-Table -Data $hostDsRows -Columns @('主机','数据存储','类型','容量(GB)','使用率%','可访问','本地/共享','状态'))
        <h2>巡检项说明</h2>
        <table class="tb">
            <tr><th>标记</th><th>含义</th></tr>
            <tr><td><b style="color:#00cc00">√</b></td><td>通过</td></tr>
            <tr><td><b style="color:#e83917">x</b></td><td>不通过（存在严重问题）</td></tr>
            <tr><td><b style="color:#f57c00">!</b></td><td>建议优化（存在告警项）</td></tr>
            <tr><td><b style="color:#808080">-</b></td><td>不涉及（该项不适用于此设备）</td></tr>
            <tr><td><b style="color:#808080">○</b></td><td>未检查</td></tr>
        </table>
        <p style="color:#666;font-size:12px">通过原则：通过项和不涉及项都算通过。详细巡检矩阵见左侧「巡检结果矩阵」，逐设备明细见「设备明细」。</p>
    </body>
</html>
"@
Write-HtmlFile (Join-Path $reportDir 'data\head\inspectCollect.html') $collectHtml

# ---- 4) data/leftTree.html（左侧导航树） ----
$treeDevLinks = foreach ($d in $devices) {
    "                  <li><span class=`"device`"><a href=`"../devs/$($devFolder[$d])/index.html`" target=`"mFrame`">&nbsp;$(Esc $d)&nbsp;巡检结果</a></span></li>"
}
$treeVmDevLinks = ''
$treeHtml = @"
<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml">
  <head>
    <meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
    <title>Left Tree</title>
    <link rel="stylesheet" href="css/jquery.treeview.css" />
    <script src="js/jquery.js" type="text/javascript"></script>
    <script src="js/jquery.treeview.js" type="text/javascript"></script>
    <script>
      `$(document).ready(function () {
        `$('#deviceTree').treeview({ animated: 'fast', collapsed: false });
      });
    </script>
    <style>
      a { text-decoration: none; }
      body { margin: 0px; padding: 0px; }
      ul, li { list-style-type: none; margin-left: 0px; list-style: none; }
    </style>
  </head>
  <body>
    <ul id="deviceTree" class="deviceTree">
      <li><span class="cover"><a href="head/cover.html" target="mFrame">&nbsp;封面</a></span></li>
      <li><span class="collect"><a href="head/inspectCollect.html" target="mFrame">&nbsp;统计总览</a></span></li>
      <li><span class="collect"><a href="summary/Common.html" target="mFrame">&nbsp;巡检结果矩阵</a></span></li>
      <li><span class="collect"><a href="cluster/index.html" target="mFrame">&nbsp;集群巡检</a></span></li>
      <li><span class="collect"><a target="mFrame">&nbsp;设备明细</a></span>
        <ul>
$($treeDevLinks -join "`n")
        </ul>
      </li>
      <li><span class="collect"><a target="mFrame">&nbsp;虚拟机明细</a></span>
        <ul>
%%VMDEV%%
        </ul>
      </li>
      <li><span class="collect"><a href="perf/index.html" target="mFrame">&nbsp;性能曲线</a></span>
        <ul>
          <li><span class="collect"><a href="perf/vcenter/index.html" target="mFrame">&nbsp;vCenter</a></span>
            <ul>
%%PERFVC%%
            </ul>
          </li>
          <li><span class="collect"><a href="perf/hosts/index.html" target="mFrame">&nbsp;宿主机</a></span>
            <ul>
%%PERFHOST%%
            </ul>
          </li>
          <li><span class="collect"><a href="perf/vms/index.html" target="mFrame">&nbsp;虚拟机</a></span>
            <ul>
%%PERFVM%%
            </ul>
          </li>
        </ul>
      </li>
      <li><span class="collect"><a href="head/appendix.html" target="mFrame">&nbsp;附录</a></span></li>
    </ul>
  </body>
</html>
"@
# 第三级对象链接由下方性能曲线章节生成后统一替换写入
$treePerfVc = ''; $treePerfHost = ''; $treePerfVm = ''

# ---- 4b) data/perf/**（性能曲线三级结构：分类页 → 名称/IP 对象列表 → 每台对象独立曲线页） ----
function Get-PerfSlug {
    param([string]$Name, [string]$Prefix)
    $s = ($Name -replace '[^A-Za-z0-9_.-]', '_')
    if ($s -notmatch '[A-Za-z0-9]') { $s = '' }
    return ($Prefix + $s)
}
function Out-PerfPage {
    param([string]$RelPath, [string]$Title, [string]$BodyHtml)
    $depth = (@($RelPath -split '/')).Count - 1
    $css = ('../' * ($depth + 1)) + 'css/collect.css'
    $html = @"
<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml">
    <head>
        <meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
        <link href='$css' rel='stylesheet' type='text/css'>
        <title>$Title</title>
        <style>
            body { font-size: 13px; background-color: #FFF; margin: 12px; }
            h1 { background: #d4d5d5; padding: 12px; font-size: 24px; }
            h2 { background: #e4e5e6; border-left: 6px solid #9e9fa2; padding: 6px 10px; font-size: 17px; margin-top: 22px; }
            h3 { font-size: 14px; margin: 12px 0 4px; }
            .idx { background:#f4f4f4; border:1px solid #ddd; padding:8px 10px; line-height:2; }
            .empty { color: #888; font-style: italic; }
            .catlink { font-size: 15px; line-height: 2.2; }
        </style>
    </head>
    <body>
        <h1>$Title</h1>
$BodyHtml
    </body>
</html>
"@
    $outPath = Join-Path $reportDir ("data\perf\" + ($RelPath -replace '/', '\'))
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($outPath)) | Out-Null
    Write-HtmlFile $outPath $html
}
# 对象列表项：分类页内链接（相对当前分类目录）与左侧树链接（相对 data/）
function New-PerfListItem([string]$Href, [string]$Label) {
    return "<p class=`"catlink`"><a href=`"$Href`">▶ $Label</a></p>"
}
function New-PerfTreeItem([string]$Href, [string]$Label) {
    return "              <li><span class=`"device`"><a href=`"$Href`" target=`"mFrame`">&nbsp;$Label</a></span></li>"
}
$perfNote = "<p style=`"color:#666;font-size:12px`">统计窗口：最近 $PerfDays 天（可用 -PerfDays 调整）；采样间隔由 vCenter 统计保留策略决定（约 2 小时/点）。曲线为内嵌 SVG，无外部依赖，随报告包分发。</p>"

# --- 分类一：vCenter（对象：名称（IP）） ---
$vcCount = 0
$vcListBody = ''
$vcIp = $null
if ($vcVM) { $vcIp = @($vcVM.Guest.IPAddress | Select-Object -First 1) }
if (-not $vcIp) { $vcIp = $vCenter }
if ($vcDevice -and $vcPerfSeries.Count -gt 0) {
    $blk = Get-StdPerfCharts $vcPerfSeries $vcDevice
    if ($blk) {
        $vcCount = 1
        $vcSlug = Get-PerfSlug $vcDevice 'vc_'
        $vcLabel = "$(Esc $vcDevice)（$(Esc $vcIp)）"
        Out-PerfPage "vcenter/$vcSlug.html" "vCenter 性能曲线：$vcLabel（近 $PerfDays 天）" ($perfNote + "<h2>vCenter：$vcLabel</h2>" + $blk)
        $vcListBody = New-PerfListItem "$vcSlug.html" $vcLabel
        $treePerfVc = New-PerfTreeItem "perf/vcenter/$vcSlug.html" $vcLabel
    }
}
if (-not $vcListBody) { $vcListBody = '<p class="empty">无 vCenter 性能数据（未定位到 vCenter 虚拟机或未采集到计数器）。</p>' }
Out-PerfPage 'vcenter/index.html' "vCenter 性能曲线（近 $PerfDays 天）" ($perfNote + $vcListBody)

# --- 分类二：宿主机（对象：主机名（管理IP）） ---
$hList = [Text.StringBuilder]::new(); $hostCount = 0
foreach ($h in $hosts) {
    if (-not $hostPerfSeries.ContainsKey($h.Name)) { continue }
    $blk = Get-StdPerfCharts $hostPerfSeries[$h.Name] $h.Name
    if (-not $blk) { continue }
    $hostCount++
    $slug = Get-PerfSlug $h.Name ('h{0:d2}_' -f $hostCount)
    $ip = @($hostRows | Where-Object { $_.'主机名' -eq $h.Name } | ForEach-Object { $_.'管理IP' })[0]
    $label = Esc $h.Name; if ($ip -and $ip -ne $h.Name) { $label = "$(Esc $h.Name)（$(Esc $ip)）" }
    Out-PerfPage "hosts/$slug.html" "宿主机性能曲线：$label（近 $PerfDays 天）" ($perfNote + "<h2>ESXi 主机：$label</h2>" + $blk)
    [void]$hList.AppendLine((New-PerfListItem "$slug.html" $label))
    $treePerfHost += (New-PerfTreeItem "perf/hosts/$slug.html" $label) + "`n"
}
if ($hList.Length -eq 0) { $hBody = '<p class="empty">无宿主机性能数据。</p>' }
else { $hBody = $hList.ToString() }
Out-PerfPage 'hosts/index.html' "宿主机性能曲线（近 $PerfDays 天）" ($perfNote + $hBody)

# --- 分类三：虚拟机（按所在主机分组；对象：名称（IP）） ---
$vList = [Text.StringBuilder]::new(); $vmCount = 0
foreach ($h in $hosts) {
    $vmNamesOnHost = if ($vmNamesByHost.ContainsKey([string]$h.Name)) { @($vmNamesByHost[[string]$h.Name]) } else { @() }
    $vmLinks = @()
    foreach ($n in $vmNamesOnHost) {
        if (-not $vmPerfSeries.ContainsKey($n)) { continue }
        $blk = Get-StdPerfCharts $vmPerfSeries[$n] $n
        if (-not $blk) { continue }
        $vmCount++
        $slug = Get-PerfSlug $n ('v{0:d2}_' -f $vmCount)
        $ip = if ($vmRowByName.ContainsKey($n)) { $vmRowByName[$n].'IP' } else { $null }
        $label = Esc $n; if ($ip) { $label = "$(Esc $n)（$(Esc $ip)）" }
        Out-PerfPage "vms/$slug.html" "虚拟机性能曲线：$label（近 $PerfDays 天）" ($perfNote + "<h2>虚拟机：$label</h2>" + $blk)
        $vmLinks += New-PerfListItem "$slug.html" $label
        $treePerfVm += (New-PerfTreeItem "perf/vms/$slug.html" $label) + "`n"
    }
    if ($vmLinks.Count -gt 0) {
        [void]$vList.AppendLine("<h2>所在主机：$(Esc $h.Name)</h2>")
        [void]$vList.AppendLine($vmLinks -join '')
    }
}
if ($vList.Length -eq 0) { $vBody = '<p class="empty">无虚拟机性能数据（虚拟机可能全部关机或未采集到计数器）。</p>' }
else { $vBody = $vList.ToString() }
Out-PerfPage 'vms/index.html' "虚拟机性能曲线（近 $PerfDays 天）" ($perfNote + $vBody)

# --- 性能曲线首页（分类导航） ---
$perfIndexBody = $perfNote + @"
<p class="catlink">
<a href="vcenter/index.html">▶ vCenter 性能曲线</a>（$vcCount）<br/>
<a href="hosts/index.html">▶ 宿主机性能曲线</a>（$hostCount 台，按名称/IP 列出）<br/>
<a href="vms/index.html">▶ 虚拟机性能曲线</a>（$vmCount 台，按所在主机分组，按名称/IP 列出）<br/>
</p>
"@
Out-PerfPage 'index.html' "性能曲线（近 $PerfDays 天）" $perfIndexBody

# ---- 4c-prep) 生成虚拟机明细的树链接 ----
$treeVmDevLinks = ($vmPageInfo | ForEach-Object {
    $label = if ($_.Ip) { "$(Esc $_.Name)（$(Esc $_.Ip)）" } else { Esc $_.Name }
    "              <li><span class=`"device`"><a href=`"vms/$($_.Slug).html`" target=`"mFrame`">&nbsp;$label</a></span></li>"
}) -join "`n"

# ---- 4c) 左侧树写入（填入性能曲线第三级对象链接） ----
$treeHtmlOut = $treeHtml.Replace('%%PERFVC%%', $treePerfVc).Replace('%%PERFHOST%%', $treePerfHost).Replace('%%PERFVM%%', $treePerfVm).Replace('%%VMDEV%%', $treeVmDevLinks)
Write-HtmlFile (Join-Path $reportDir 'data\leftTree.html') $treeHtmlOut

# ---- 5) data/head/appendix.html（附录） ----
$appendixHtml = @"
<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml">
    <head>
        <meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
        <link href='../css/cover.css' rel='stylesheet' type='text/css'>
        <title>附录</title>
    </head>
    <body>
        <div class="title">
            <div class="txt" align="center"><h1 align="left">附录</h1></div>
        </div>
        <div style="padding-top: 5%">
            <table align="center" cellpadding="0" cellspacing="0" border="1" width="60%">
                <tr><td class="blueCell">开始时间</td><td colspan="4">$($startTime.ToString('yyyy-MM-dd HH:mm:ss'))</td></tr>
                <tr><td class="blueCell">结束时间</td><td colspan="4">$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</td></tr>
                <tr><td class="blueCell">巡检阈值</td><td colspan="4">CPU ≥ $CpuWarn% / 内存 ≥ $MemWarn% / 数据存储 ≥ $DsWarn%（告警）、≥ $DsCrit%（严重）/ 证书剩余 ≤ $CertWarnDays 天（告警）</td></tr>
                <tr><td class="blueCell">事件范围</td><td colspan="4">近 $Days 天错误/警告事件（最多 $EventMax 条）</td></tr>
                <tr><td class="blueCell">工具说明</td><td colspan="4">vSphere Inspection Script v$ScriptVersion（基于 VMware PowerCLI），报告由脚本自动生成</td></tr>
            </table>
        </div>
    </body>
</html>
"@
Write-HtmlFile (Join-Path $reportDir 'data\head\appendix.html') $appendixHtml

# ---- 5b) data/cluster/index.html（集群专项巡检） ----
New-Item -ItemType Directory -Force (Join-Path $reportDir 'data\cluster') | Out-Null
$clusterNote = if ($clusters.Count -eq 0) {
    '<p style="color:#888;font-style:italic">未发现集群（当前环境可能为独立 ESXi 主机，或无权限读取集群信息）。</p>'
} else {
    '<p style="color:#666;font-size:12px">说明：下列检查项与巡检矩阵「集群检查」一一对应；未通过项会以红色/橙色标记，逐设备明细见左侧「设备明细 → vCenter」。</p>'
}
$clusterOverviewTbl = New-Table -Data $clusterRows     -Columns @('集群','主机数','CPU 核数','内存(GB)','CPU 使用率%','内存使用率%','vCPU 超分比','共享存储数','虚拟机数','HA','DRS','状态')
$clusterHostTbl     = New-Table -Data $clusterHostRows -Columns @('集群','主机','连接状态','CPU 核数','内存(GB)','CPU 使用率%','内存使用率%','虚拟机数')
$clusterTimeTbl     = New-Table -Data $clusterTimeRows -Columns @('集群','主机','NTP 服务器','NTP 服务','状态')
$clusterHaTbl       = New-Table -Data $clusterHaRows   -Columns @('集群','HA 启用','主机监控','准入控制','故障切换级别','隔离响应','DRS 启用','DRS 自动化级别','状态')
$clusterNetTbl      = New-Table -Data $clusterNetRows  -Columns @('集群','端口组','VLAN','可见主机数','状态')
$clusterLunTbl      = New-Table -Data $clusterLunRows  -Columns @('集群','数据存储','类型','容量(GB)','使用率%','可见主机数','可访问','状态')
$clusterHbaTbl      = New-Table -Data $clusterHbaRows  -Columns @('集群','主机','适配器','类型','状态','结论')
$clusterVmTbl       = New-Table -Data $clusterVmRows   -Columns @('集群','虚拟机数','开机','关机','Tools 异常','有快照','连接异常','状态')
$storageDevTbl      = New-Table -Data $storageDevRows  -Columns @('主机','设备','名称','类型','容量(GB)','运行状态','多路径策略','本地/共享','状态')
$clusterHtml = @"
<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml">
    <head>
        <meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
        <link href='../css/collect.css' rel='stylesheet' type='text/css'>
        <title>集群巡检</title>
        <style>
            body { font-size: 13px; background-color: #FFF; margin: 12px; }
            table { border-collapse: collapse; width: 100%; margin: 8px 0; }
            table th, table td { border: 1px solid #9e9fa2; padding: 4px 8px; font-size: 13px; text-align: left; }
            table th { background: #D7D7D7; }
            h1 { background: #d4d5d5; padding: 12px; font-size: 24px; }
            h2 { background: #e4e5e6; border-left: 6px solid #9e9fa2; padding: 6px 10px; font-size: 17px; margin-top: 22px; }
            .crit { color: #e83917; font-weight: bold; }
            .warn { color: #f57c00; font-weight: bold; }
            .empty { color: #888; font-style: italic; }
        </style>
    </head>
    <body>
        <h1>集群巡检</h1>
        <p style="color:#666;font-size:12px">巡检目标：$(Esc $vCenter)　集群数量：$($clusters.Count)　生成时间：$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</p>
$clusterNote
        <h2>集群概览</h2>
$clusterOverviewTbl
        <h2>集群内主机资源状态</h2>
$clusterHostTbl
        <h2>集群内主机时间配置（NTP）</h2>
$clusterTimeTbl
        <h2>集群 HA 状态检查</h2>
$clusterHaTbl
        <h2>集群网络端口组检查</h2>
$clusterNetTbl
        <h2>集群共享存储 LUN 状态</h2>
$clusterLunTbl
        <h2>集群存储适配器状态</h2>
$clusterHbaTbl
        <h2>集群内虚拟机状态</h2>
$clusterVmTbl
        <h2>主机存储设备状态（SCSI LUN）</h2>
$storageDevTbl
    </body>
</html>
"@
Write-HtmlFile (Join-Path $reportDir 'data\cluster\index.html') $clusterHtml

# ---- 6) data/summary/Common.html（巡检结果矩阵：巡检项 × 设备） ----
$msb = [Text.StringBuilder]::new()
[void]$msb.AppendLine('<!DOCTYPE html>')
[void]$msb.AppendLine('<html xmlns="http://www.w3.org/1999/xhtml">')
[void]$msb.AppendLine('    <head>')
[void]$msb.AppendLine('    <meta http-equiv="Content-Type" content="text/html; charset=utf-8" />')
[void]$msb.AppendLine('    <title>巡检结果统计</title>')
[void]$msb.AppendLine('    <script type="text/javascript" language="javascript" src="../js/jquery.js"></script>')
[void]$msb.AppendLine('    <script type="text/javascript" language="javascript" src="../js/filter.js"></script>')
[void]$msb.AppendLine('    <link href=''../css/collect.css'' rel=''stylesheet'' type=''text/css''>')
[void]$msb.AppendLine('    </head>')
[void]$msb.AppendLine('    <body>')
[void]$msb.AppendLine('        <div class="title"><div class="txt" align="left"><h1>巡检结果统计</h1></div></div>')
[void]$msb.AppendLine('        <div align=left>')
[void]$msb.AppendLine('            <select onchange="filter(this.value);" id="filter">')
[void]$msb.AppendLine('                <option value="">--过滤巡检项--</option>')
[void]$msb.AppendLine('                <option value="fail">查看未通过项</option>')
[void]$msb.AppendLine('                <option value="warning">查看建议优化项</option>')
[void]$msb.AppendLine('                <option value="nosupport">查看不涉及项</option>')
[void]$msb.AppendLine('                <option value="nocheck">查看未检查项</option>')
[void]$msb.AppendLine('                <option value="success">查看通过项</option>')
[void]$msb.AppendLine('                <option value="">显示全部</option>')
[void]$msb.AppendLine('            </select>')
[void]$msb.AppendLine('        </div><br/>')
[void]$msb.AppendLine('        <table width="100%" align="center" cellspacing="0" cellpadding="0" class="border" id="showAll">')
[void]$msb.AppendLine("            <tr class=`"top`"><td class=`"border`"><a href=`"../head/inspectCollect.html`">[统计]</a></td><td colspan=`"$($devices.Count + 2)`" class=`"border`">√:通过  x:不通过  ○:未检查  -:不涉及  !:建议优化  (巡检项通过原则：通过项和不涉及项都算通过)</td></tr>")
$devTh = foreach ($d in $devices) {
    "                        <th nowrap><a href=`"../../devs/$($devFolder[$d])/index.html`">$(Esc $d)</a></th>"
}
[void]$msb.AppendLine('            <tr class="border"><th nowrap>序号</th><th nowrap id="checkparent">父巡检项</th><th nowrap>子巡检项</th>')
[void]$msb.AppendLine(($devTh -join "`n"))
[void]$msb.AppendLine('                    <th nowrap>通过设备数量/总设备数量</th></tr>')
$itemIdx = 0
foreach ($g in $itemGroups) {
    [void]$msb.AppendLine("                <tr name =`"gap`" id=`"gap_$($g.Parent)`" style=`"display:none`"></tr>")
    $cnt = $g.Items.Count
    $i = 0
    foreach ($it in $g.Items) {
        $itemIdx++; $i++
        $parentTd = "<td rowspan=`"$cnt`" class=`"border`" name=`"parent`">&nbsp;$($g.Parent)</td>"
        if ($i -gt 1) { $parentTd = "<td rowspan=`"$cnt`" style=`"display:none`" class=`"border`" name=`"parent`">&nbsp;$($g.Parent)</td>" }
        $cells = foreach ($d in $devices) {
            $st = $statusMap["$($it.Key)@$d"]
            $mk = $markMap[$st]
            "                            <td class=`"border`">&nbsp;<a style=`"text-decoration: none;`" href=`"../../devs/$($devFolder[$d])/index.html#$($it.Key)`"><b style=`"color: $($mk.C);`">$($mk.M)</b></a></td>"
        }
        $passN = 0
        $rowSt = 'success'
        foreach ($d in $devices) {
            $s = $statusMap["$($it.Key)@$d"]
            if ($s -in @('success', 'nosupport')) { $passN++ }
            if ($s -eq 'fail') { $rowSt = 'fail' }
            elseif ($s -eq 'warning' -and $rowSt -ne 'fail') { $rowSt = 'warning' }
        }
        [void]$msb.AppendLine("                    <tr class=`"border `" name=`"$rowSt`"><td class=`"border`">&nbsp;$itemIdx</td>$parentTd<td class=`"border`">&nbsp;$($it.Name)</td>")
        [void]$msb.AppendLine(($cells -join "`n"))
        [void]$msb.AppendLine("                            <td class=`"border`">&nbsp;$passN/$($devices.Count)</td></tr>")
    }
}
[void]$msb.AppendLine('                <tr name ="gap" id="total" style="display:none"></tr>')
[void]$msb.AppendLine("                <tr class=`"border`"><td class=`"border`">&nbsp;$itemIdx</td><td class=`"border`" colspan=2>&nbsp;通过巡检项/总巡检项</td><td class=`"border`" colspan=$($devices.Count + 1)>&nbsp;巡检结论：$conclusion（严重 $critCount 项 / 告警 $warnCount 项）</td></tr>")
[void]$msb.AppendLine("            <tr id=`"end`" style=`"display: none;`"><td colspan=`"$($devices.Count + 2)`" class=`"border`" style=`"text-align: center;font-style: italic;background-color: #d7d7d7;border-top: black;`">无数据</td></tr>")
[void]$msb.AppendLine('        </table>')
[void]$msb.AppendLine('    </body>')
[void]$msb.AppendLine('</html>')
Write-HtmlFile (Join-Path $reportDir 'data\summary\Common.html') $msb.ToString()

# ---- 6b) data/vms/<slug>.html（每台虚拟机一级明细页） ----
New-Item -ItemType Directory -Force (Join-Path $reportDir 'data\vms') | Out-Null
foreach ($info in $vmPageInfo) {
    $vName = $info.Name
    $rows = @($vmDetailRows[$vName])
    # 该虚拟机相关的发现（Tools、快照、性能、告警等）
    $vmFindings = @($script:Findings | Where-Object { $_.'对象' -eq $vName })
    $vfc = @($vmFindings | Where-Object { $_.'级别' -eq '严重' }).Count
    $vfw = @($vmFindings | Where-Object { $_.'级别' -eq '告警' }).Count
    # 该值走 New-Table 单元格（会被转义），所以只给纯文本前缀，颜色由表格样式根据前缀渲染
    $vState = if ($vfc -gt 0) { '严重：存在严重问题' }
              elseif ($vfw -gt 0) { '警告：存在告警项' }
              else { '正常' }

    # 基本信息表
    $infoTbl = New-Table -Data @(
        [PSCustomObject]@{ '项目' = '虚拟机名称'; '内容' = $vName },
        [PSCustomObject]@{ '项目' = '所在主机';   '内容' = $info.Host },
        [PSCustomObject]@{ '项目' = 'IP 地址';    '内容' = $info.Ip },
        [PSCustomObject]@{ '项目' = '电源状态';   '内容' = $info.PowerState },
        [PSCustomObject]@{ '项目' = '严重项/告警项'; '内容' = "$vfc / $vfw" },
        [PSCustomObject]@{ '项目' = '整体状态';   '内容' = $vState }
    ) -Columns @('项目','内容')

    # 明细表（复用之前保存的 $rows）
    $detailTbl = New-Table -Data $rows -Columns @('项目','内容')

    # 性能曲线入口链接（如果该 VM 有性能曲线页）
    $perfLink = ''
    foreach ($h in $hosts) {
        # 性能曲线页文件名在 4b 节生成，命名规则为 v<序号>_<slug>.html，无法在此精确还原序号，
        # 因此只提供分类页跳转，具体曲线页由用户在分类页内点击进入。
    }
    $perfLink = '<p style="color:#666;font-size:12px">性能曲线见左侧导航「性能曲线 → 虚拟机」；下方"性能数据"小节已列出关键指标。</p>'

    # 问题汇总表
    $findTbl = New-Table -Data $vmFindings -Columns @('类别','对象','问题','级别','处理建议')

    $vmPage = @"
<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml">
    <head>
        <meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
        <link href='../css/collect.css' rel='stylesheet' type='text/css'>
        <title>$(Esc $vName) 虚拟机明细</title>
        <style>
            body { font-size: 13px; background-color: #FFF; margin: 12px; }
            table { border-collapse: collapse; width: 100%; margin: 8px 0; }
            table th, table td { border: 1px solid #9e9fa2; padding: 4px 8px; font-size: 13px; text-align: left; }
            table th { background: #D7D7D7; }
            h1 { background: #d4d5d5; padding: 12px; font-size: 24px; }
            h2 { background: #e4e5e6; border-left: 6px solid #9e9fa2; padding: 6px 10px; font-size: 17px; margin-top: 22px; }
            .crit { color: #e83917; font-weight: bold; }
            .warn { color: #f57c00; font-weight: bold; }
            .empty { color: #888; font-style: italic; }
            table.tb th, table.tb td { border: 2px solid #9e9fa2; padding: 6px 10px; }
        </style>
    </head>
    <body>
        <h1>虚拟机明细：$(Esc $vName)</h1>
        <h2>基本信息</h2>
$infoTbl
        <h2>详细配置与运行信息</h2>
$detailTbl
        <h2>性能数据说明</h2>
$perfLink
        <h2>问题汇总（含处理建议）</h2>
$findTbl
    </body>
</html>
"@
    Write-HtmlFile (Join-Path $reportDir ("data\vms\" + $info.Slug + '.html')) $vmPage
}

# ---- 7) devs/<设备>/index.html（逐设备明细页，含矩阵跳转锚点） ----
function Add-DevSection {
    param([System.Text.StringBuilder]$Sb, [string]$Key, [string]$Title, [string]$Content, [string]$Note = '')
    [void]$Sb.AppendLine("<a name=`"$Key`"></a>")
    [void]$Sb.AppendLine("<h2>$Title</h2>")
    if ($Note) { [void]$Sb.AppendLine("<p style=`"color:#666;font-size:12px`">$Note</p>") }
    if ($Content) { [void]$Sb.AppendLine($Content) } else { [void]$Sb.AppendLine('<p>无数据</p>') }
}

foreach ($dev in $devices) {
    $isVc = ($dev -eq $vcDevice)
    $body = [Text.StringBuilder]::new()
    $f = @($devFindings[$dev])
    $fc = @($f | Where-Object { $_.'级别' -eq '严重' }).Count
    $fw = @($f | Where-Object { $_.'级别' -eq '告警' }).Count
    $devState = if ($fc -gt 0) { '<b class="crit">存在严重问题</b>' } elseif ($fw -gt 0) { '<b class="warn">存在告警项</b>' } else { '<b style="color:#00cc00">正常</b>' }
    [void]$body.AppendLine("<h1>$(Esc $dev) 巡检结果</h1>")
    [void]$body.AppendLine('<table class="tb"><tr><th>设备类型</th><td>' + $(if ($isVc) { 'vCenter Server Appliance' } else { 'ESXi 主机' }) + "</td><th>严重项/告警项</th><td>$fc / $fw</td><th>整体状态</th><td>$devState</td></tr></table>")

    if ($isVc) {
        Add-DevSection $body 'Cpu' 'CPU 使用率' (New-Table -Data @($vcRows | Where-Object { $_.'指标' -match 'CPU|虚拟机' }) -Columns @('指标','数值','说明'))
        Add-DevSection $body 'Mem' '内存使用率' (New-Table -Data @($vcRows | Where-Object { $_.'指标' -match '内存' }) -Columns @('指标','数值','说明'))
        Add-DevSection $body 'DiskLatency' '磁盘延迟与磁盘对应表' ((New-Table -Data @($vcRows | Where-Object { $_.'指标' -match '延迟|VMDK' }) -Columns @('指标','数值','说明')) + '<h3>虚拟磁盘与挂载点对应表</h3>' + (New-Table -Data $vcDiskRows -Columns @('虚拟磁盘','挂载点','容量(GB)','使用率%','已用(GB)','可用(GB)','文件系统','VMDK 文件')))
        Add-DevSection $body 'Datastore' '数据存储巡检' (New-Table -Data $dsRows -Columns @('名称','类型','容量(GB)','已用(GB)','可用(GB)','使用率%','状态'))
        Add-DevSection $body 'Cert' '证书有效期' (New-Table -Data @($certRows | Where-Object { $_.'对象' -eq $vCenter }) -Columns @('对象','类型','到期时间','剩余天数','状态'))
        Add-DevSection $body 'Alarm' '监控报警信息（当前触发的告警）' (New-Table -Data $alarmRows -Columns @('触发时间','级别','对象','告警名称'))
        Add-DevSection $body 'Events' '错误/警告事件' (New-Table -Data $eventRows -Columns @('时间','级别','对象','事件'))
        Add-DevSection $body 'AlarmFwd' '已转发的报警（报警动作配置）' (New-Table -Data $alarmFwdRows -Columns @('告警名称','告警状态','转发方式','接收对象'))
        Add-DevSection $body 'ClusterHostRes' '集群内主机资源状态' (New-Table -Data $clusterRows -Columns @('集群','主机数','CPU 核数','内存(GB)','CPU 使用率%','内存使用率%','vCPU 超分比','共享存储数','虚拟机数','状态'))
        Add-DevSection $body 'ClusterHostTime' '集群内主机时间配置' (New-Table -Data $clusterTimeRows -Columns @('集群','主机','NTP 服务器','NTP 服务','状态'))
        Add-DevSection $body 'ClusterHA' '集群 HA 状态检查' (New-Table -Data $clusterHaRows -Columns @('集群','HA 启用','主机监控','准入控制','故障切换级别','隔离响应','DRS 启用','DRS 自动化级别','状态'))
        Add-DevSection $body 'ClusterNet' '集群网络端口组检查' (New-Table -Data $clusterNetRows -Columns @('集群','端口组','VLAN','可见主机数','状态'))
        Add-DevSection $body 'ClusterLun' '集群共享存储 LUN 状态' (New-Table -Data $clusterLunRows -Columns @('集群','数据存储','类型','容量(GB)','使用率%','可见主机数','可访问','状态'))
        Add-DevSection $body 'ClusterHba' '集群存储适配器状态' (New-Table -Data $clusterHbaRows -Columns @('集群','主机','适配器','类型','状态','结论'))
        Add-DevSection $body 'ClusterVm' '集群内虚拟机状态' (New-Table -Data $clusterVmRows -Columns @('集群','虚拟机数','开机','关机','Tools 异常','有快照','连接异常','状态'))
    } else {
        $hostRow = @($hostRows | Where-Object { $_.'主机名' -eq $dev })
        $vmNames = if ($vmNamesByHost.ContainsKey([string]$dev)) { @($vmNamesByHost[[string]$dev]) } else { @() }
        $devVmRows = @($vmNames | ForEach-Object { $vmRowByName[[string]$_] })
        Add-DevSection $body 'Power' '电源状态' (New-Table -Data @($hostRow | Select-Object '主机名','电源状态') -Columns @('主机名','电源状态'))
        Add-DevSection $body 'Connection' '连接状态与版本' (New-Table -Data @($hostRow | Select-Object '主机名','连接状态','版本','制造商/型号') -Columns @('主机名','连接状态','版本','制造商/型号'))
        Add-DevSection $body 'Cpu' 'CPU 使用率' (New-Table -Data @($hostRow | Select-Object '主机名','CPU 使用率%','CPU 峰值%') -Columns @('主机名','CPU 使用率%','CPU 峰值%') )
        Add-DevSection $body 'Mem' '内存使用率' (New-Table -Data @($hostRow | Select-Object '主机名','内存使用率%','内存峰值%') -Columns @('主机名','内存使用率%','内存峰值%'))
        Add-DevSection $body 'HostUsage' '主机使用率（综合）' (New-Table -Data @($hostRow | Select-Object '主机名','CPU 使用率%','CPU 峰值%','内存使用率%','内存峰值%','网络吞吐(KBps)') -Columns @('主机名','CPU 使用率%','CPU 峰值%','内存使用率%','内存峰值%','网络吞吐(KBps)'))
        Add-DevSection $body 'NetTp' '网络吞吐与网络配置' ((New-Table -Data @($hostRow | Select-Object '主机名','网络吞吐(KBps)') -Columns @('主机名','网络吞吐(KBps)')) + '<h3>VMkernel 端口</h3>' + (New-Table -Data @($vmkRows | Where-Object { $_.'主机' -eq $dev }) -Columns @('主机','端口组','IP','服务')) + '<h3>物理网卡</h3>' + (New-Table -Data @($pnicRows | Where-Object { $_.'主机' -eq $dev }) -Columns @('主机','物理网卡','链路','MAC')))
        Add-DevSection $body 'HwHealth' '硬件健康（传感器）' (New-Table -Data @($hostRow | Select-Object '主机名','硬件健康') -Columns @('主机名','硬件健康'))
        Add-DevSection $body 'PowerDetail' '电源详情' (New-Table -Data @($hostRow | Select-Object '主机名','电源状态','电源策略','电源冗余状态','电源部件健康') -Columns @('主机名','电源状态','电源策略','电源冗余状态','电源部件健康'))
        Add-DevSection $body 'HostDs' '本机可见数据存储' (New-Table -Data @($hostDsRows | Where-Object { $_.'主机' -eq $dev }) -Columns @('主机','数据存储','类型','容量(GB)','已用(GB)','可用(GB)','使用率%','可访问','本地/共享','状态'))
        Add-DevSection $body 'StorageDevice' '存储设备状态（SCSI LUN）' (New-Table -Data @($storageDevRows | Where-Object { $_.'主机' -eq $dev }) -Columns @('设备','名称','类型','容量(GB)','运行状态','多路径策略','本地/共享','状态'))
        Add-DevSection $body 'Ntp' 'NTP 服务' (New-Table -Data @($hostRow | Select-Object '主机名','NTP') -Columns @('主机名','NTP'))
        $scratchFind = @($f | Where-Object { $_.'问题' -match 'Scratch' })
        Add-DevSection $body 'Scratch' '日志目录（Scratch）配置' $(if ($scratchFind) { New-Table -Data $scratchFind -Columns @('问题','级别','处理建议') } else { '<p>正常：未触发 Scratch 告警（日志目录位于持久存储）。</p>' })
        Add-DevSection $body 'Datastore' '数据存储巡检（全局）' (New-Table -Data $dsRows -Columns @('名称','类型','容量(GB)','已用(GB)','可用(GB)','使用率%','状态'))
        Add-DevSection $body 'Tools' '虚拟机 VMware Tools 状态' (New-Table -Data $devVmRows -Columns @('名称','电源状态','操作系统','VMware Tools','快照数'))
        Add-DevSection $body 'Snapshot' '虚拟机快照' (New-Table -Data @($devVmRows | Where-Object { $_.'快照数' -gt 0 } | Select-Object '名称','快照数') -Columns @('名称','快照数'))
        $devVmPerf = @($vmNames | Where-Object { $vmPerfRowByName.ContainsKey([string]$_) } | ForEach-Object { $vmPerfRowByName[[string]$_] })
        # 单机明细已提升为一级导航，这里只保留性能汇总 + 跳转提示
        $vmJump = ($vmNames | Where-Object { $vmSlugMap.ContainsKey($_) } | ForEach-Object {
            "<li><a href=`"../vms/$($vmSlugMap[$_]).html`">$(Esc $_)</a></li>"
        }) -join ''
        $vmPerfBlock = (New-Table -Data $devVmPerf -Columns @('名称','CPU平均%','CPU峰值%','CPU就绪(ms)','内存平均%','气球内存(Balloon，KB)','磁盘最大延迟(ms)','网络(KBps)','性能结论'))
        if ($vmJump) {
            $vmPerfBlock += "<h3>本机虚拟机单机明细（一级页面）</h3><ul>$vmJump</ul>"
        }
        Add-DevSection $body 'VmPerf' '虚拟机性能汇总' $vmPerfBlock '统计窗口：最近 7 天（可用 -PerfDays 参数调整）。每台虚拟机的详细配置、磁盘、网卡、快照、性能曲线入口，见左侧导航「虚拟机明细」。气球内存（Balloon，mem.vmmemctl）：宿主机物理内存不足时气球驱动在客户机内占用的内存，平均 ≥ 1MB 视为告警。'
        Add-DevSection $body 'Log' '系统日志分析' (New-Table -Data @($logRows | Where-Object { $_.'主机' -eq $dev }) -Columns @('日志','分析行数','错误数','警告数','关键发现','处理建议'))
        Add-DevSection $body 'Cert' '证书有效期' (New-Table -Data @($certRows | Where-Object { $_.'对象' -eq $dev }) -Columns @('对象','类型','到期时间','剩余天数','状态'))
        Add-DevSection $body 'Alarm' '当前触发的告警' (New-Table -Data @($alarmRows | Where-Object { $_.'对象' -eq $dev -or $_.'对象' -in $vmNames }) -Columns @('触发时间','级别','对象','告警名称'))
        Add-DevSection $body 'Events' '错误/警告事件（本机虚拟机相关）' (New-Table -Data @($eventRows | Where-Object { $_.'对象' -in $vmNames }) -Columns @('时间','级别','对象','事件'))
    }

    # 问题汇总（该设备）
    $findTable = New-Table -Data $f -Columns @('类别','对象','问题','级别','处理建议')
    Add-DevSection $body 'Findings' '问题汇总（含处理建议）' $findTable

    $devPage = @"
<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml">
    <head>
        <meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
        <link href='../../data/css/collect.css' rel='stylesheet' type='text/css'>
        <title>$(Esc $dev) 巡检结果</title>
        <style>
            body { font-size: 13px; background-color: #FFF; margin: 12px; }
            table { border-collapse: collapse; width: 100%; margin: 8px 0; }
            table th, table td { border: 1px solid #9e9fa2; padding: 4px 8px; font-size: 13px; text-align: left; }
            table th { background: #D7D7D7; }
            h1 { background: #d4d5d5; padding: 12px; font-size: 24px; }
            h2 { background: #e4e5e6; border-left: 6px solid #9e9fa2; padding: 6px 10px; font-size: 17px; margin-top: 22px; }
            h3 { font-size: 14px; margin: 12px 0 4px; }
            .crit { color: #e83917; font-weight: bold; }
            .warn { color: #f57c00; font-weight: bold; }
            .ok { color: #00cc00; }
            .empty { color: #888; font-style: italic; }
            table.tb th, table.tb td { border: 2px solid #9e9fa2; padding: 6px 10px; }
        </style>
    </head>
    <body>
$($body.ToString())
    </body>
</html>
"@
    $devDir = Join-Path $reportDir (Join-Path 'devs' $devFolder[$dev])
    New-Item -ItemType Directory -Force $devDir | Out-Null
    Write-HtmlFile (Join-Path $devDir 'index.html') $devPage
}

# ---- 8) 原子落盘 + 打 zip 包 ----
# 全部页面生成成功后才用临时目录替换正式目录，避免中途失败留下半成品
if (Test-Path $finalDir) { Remove-Item $finalDir -Recurse -Force }
Move-Item -Path $reportDir -Destination $finalDir
$zipPath = "$finalDir.zip"
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
Compress-Archive -Path $finalDir -DestinationPath $zipPath -CompressionLevel Optimal

Disconnect-VIServer -Server $vCenter -Confirm:$false -ErrorAction SilentlyContinue

Write-Host ""
Write-Host "巡检完成！" -ForegroundColor Green
Write-Host "  严重项: $critCount  告警项: $warnCount  结论: $conclusion"
Write-Host "  报告目录: $finalDir"
Write-Host "  报告压缩包: $zipPath"
Write-Host "  打开方式: 解压后双击 index.html（或直接在生成的文件夹中打开 index.html）"
