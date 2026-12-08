<#
.SYNOPSIS
    极域（Mythware / TopDomain）硬件审计与资产上报模块 ---- 只读扫描工具。

.DESCRIPTION
    仅在本机执行只读查询，用于判断是否安装了极域智能运维管理系统 /
    资产审计类组件（独立服务、底层过滤驱动、Web 管理端点、注册表痕迹），
    并以 JSON + Markdown 双格式输出结果。

    本脚本不执行任何写操作：
      * 不停止、不启动、不删除任何服务或驱动
      * 不修改注册表、不写系统目录
      * 不结束任何进程
      * 不向本机以外的任何主机发起网络请求（仅 127.0.0.1 回环探测）
      * 不提供任何"处置"、"绕过"、"卸载"建议

.PARAMETER OutputPath
    JSON 结果输出路径。默认 .\result.json（相对于当前目录）。

.PARAMETER MarkdownPath
    Markdown 摘要输出路径。默认与 JSON 同目录同名，扩展名改为 .md。

.PARAMETER SkipWebProbe
    跳过对本机 127.0.0.1 的 /hostmanage 端点探测。

.PARAMETER ProbeTimeoutSec
    单次回环 HTTP 探测超时秒数，默认 2。

.PARAMETER MaxFilesPerDir
    单目录最多枚举的文件数上限（防止超大目录拖慢扫描），默认 2000。

.EXAMPLE
    .\Scan-MythwareAudit.ps1 -OutputPath .\result.json

.EXAMPLE
    .\Scan-MythwareAudit.ps1 -OutputPath .\result.json -SkipWebProbe

.NOTES
    作者: mythware-audit-scan
    需要: Windows PowerShell 5.1+ / PowerShell 7+，管理员权限
    版本: 1.0.0

    使用边界：仅用于个人设备或已获授权的设备上的本地只读诊断。
    结果仅供参考，命中项需结合人工确认，脚本不做自动判定处置。
#>

#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string] $OutputPath = (Join-Path (Get-Location).Path 'result.json'),

    [Parameter(Mandatory = $false)]
    [string] $MarkdownPath,

    [Parameter(Mandatory = $false)]
    [switch] $SkipWebProbe,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 30)]
    [int] $ProbeTimeoutSec = 2,

    [Parameter(Mandatory = $false)]
    [ValidateRange(50, 20000)]
    [int] $MaxFilesPerDir = 2000
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

# ---------------------------------------------------------------------------
# 常量与关键词表
# ---------------------------------------------------------------------------

$Script:ToolVersion = '1.0.0'

# 服务/进程 名称匹配关键词（不区分大小写，子串匹配）
$Script:ServiceKeywords = @(
    'Mythware', 'TopDomain', 'JiYu', 'HostManage', 'SysCore', 'TDNet', 'TDFile'
)
$Script:ProcessKeywords = @(
    'StudentMain', 'Mythware', 'HostManage', 'SysCore', 'JiYu'
)
# 已知高权限服务名（精确匹配，用于 high 风险判定）
$Script:KnownHighPrivServices = @(
    'JiYuService', 'SysCoreDrv'
)
# 已知过滤驱动名（精确/子串）
$Script:KnownFilterDrivers = @(
    'TDFileFilter', 'TDNetFilter'
)
# 目录内"审计/资产/上报"语义文件名（medium 风险判定）
$Script:AuditFilePatterns = @(
    'audit', 'asset', 'hardware', 'report', 'inventory', 'sysinfo', 'inspect'
)
# Web 端点特征词
$Script:WebEndpointHints = @(
    '极域', 'hostmanage', '运维', 'Mythware', 'TopDomain', '智能运维'
)
# 常见管理端口（仅查询本机监听状态，不做连接）
$Script:CommonMgmtPorts = @(80, 8080, 443, 8443)

# 目标目录（绝对路径，只读枚举）
$Script:CandidateDirectories = @(
    'C:\Program Files\Mythware',
    'C:\Program Files (x86)\Mythware',
    'C:\ProgramData\Microsoft\Protect',
    (Join-Path $env:LOCALAPPDATA 'Mythware'),
    (Join-Path $env:APPDATA 'Mythware'),
    'C:\ProgramData\Mythware',
    'C:\ProgramData\TopDomain'
) | Select-Object -Unique

# ---------------------------------------------------------------------------
# 结果容器
# ---------------------------------------------------------------------------

$findings = [ordered]@{
    services            = @()
    drivers             = @()
    processes           = @()
    registry_keys       = @()
    web_endpoints       = @()
    mythware_directories = @()
    startup_entries     = @()
    listening_ports     = @()
}

$riskReasons = New-Object System.Collections.Generic.List[string]
$notes       = New-Object System.Collections.Generic.List[string]

# ---------------------------------------------------------------------------
# 辅助函数
# ---------------------------------------------------------------------------

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p  = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Get-SafeString {
    param([object] $Value, [string] $Fallback = '')
    if ($null -eq $Value) { return $Fallback }
    $s = [string]$Value
    if ([string]::IsNullOrWhiteSpace($s)) { return $Fallback }
    return $s.Trim()
}

function Test-NameContainsAny {
    param([string] $Name, [string[]] $Keywords)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    foreach ($k in $Keywords) {
        if ($Name -like ('*' + $k + '*')) { return $true }
    }
    return $false
}

function Get-NormalizedStartMode {
    param([string] $Mode)
    if ([string]::IsNullOrWhiteSpace($Mode)) { return '未知' }
    switch ($Mode.Trim().ToLowerInvariant()) {
        'auto'       { return 'Automatic' }
        'automatic'  { return 'Automatic' }
        'manual'     { return 'Manual' }
        'disabled'   { return 'Disabled' }
        'boot'       { return 'Boot' }
        'system'     { return 'System' }
        default      { return $Mode.Trim() }
    }
}

function Get-FileSignatureStatus {
    param([string] $Path)
    <# 只读读取 PE 签名状态；不验证证书链（避免联网取 CRL/OCSP）。 #>
    if ([string]::IsNullOrWhiteSpace($Path)) { return '未知' }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '文件不存在' }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        switch ($sig.Status) {
            'Valid'        { return '有效' }
            'NotSigned'    { return '未签名' }
            'UnknownError' { return '签名状态未知' }
            default        { return ('签名状态未知(' + $sig.Status + ')') }
        }
    } catch {
        return '签名状态未知'
    }
}

function Get-RegistryKeyInfo {
    param([string] $KeyPath)
    $item = [ordered]@{
        path    = $KeyPath
        exists  = $false
        subkeys = @()
        error   = $null
    }
    try {
        if (Test-Path -LiteralPath $KeyPath) {
            $item.exists = $true
            $k = Get-Item -LiteralPath $KeyPath -ErrorAction Stop
            $subs = @()
            foreach ($name in $k.GetSubKeyNames()) { $subs += $name }
            $item.subkeys = @($subs | Sort-Object)
        }
    } catch {
        $item.error = $_.Exception.Message
    }
    return [pscustomobject]$item
}

function ConvertTo-JsonStringLiteral {
    param([string] $Value)
    if ($null -eq $Value) { return '""' }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    foreach ($ch in $Value.ToCharArray()) {
        $code = [int]$ch
        if ($ch -eq '"')          { [void]$sb.Append('\"') }
        elseif ($ch -eq '\')      { [void]$sb.Append('\\') }
        elseif ($code -eq 8)      { [void]$sb.Append('\b') }
        elseif ($code -eq 12)     { [void]$sb.Append('\f') }
        elseif ($code -eq 10)     { [void]$sb.Append('\n') }
        elseif ($code -eq 13)     { [void]$sb.Append('\r') }
        elseif ($code -eq 9)      { [void]$sb.Append('\t') }
        elseif ($code -lt 32)     { [void]$sb.Append('\u' + $code.ToString('x4')) }
        else                      { [void]$sb.Append($ch) }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Write-JsonValue {
    <#
      自实现的 JSON 美化输出器。
      PowerShell 5.1 的 ConvertTo-Json 会把空数组和属性对齐输出成难以阅读的多行块，
      且缺少深度控制的一致性，因此这里显式生成标准 2 空格缩进 JSON。
    #>
    param(
        [object] $Value,
        [int]    $Indent,
        [System.Text.StringBuilder] $Sb
    )
    $pad     = ' ' * $Indent
    $padIn   = ' ' * ($Indent + 2)
    $newline = "`n"

    if ($null -eq $Value) {
        [void]$Sb.Append('null'); return
    }
    if ($Value -is [bool]) {
        if ($Value) { [void]$Sb.Append('true') } else { [void]$Sb.Append('false') }
        return
    }
    if ($Value -is [string]) {
        [void]$Sb.Append((ConvertTo-JsonStringLiteral -Value $Value)); return
    }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [int16] -or $Value -is [byte]) {
        [void]$Sb.Append($Value.ToString([System.Globalization.CultureInfo]::InvariantCulture)); return
    }
    if ($Value -is [double] -or $Value -is [single] -or $Value -is [decimal]) {
        [void]$Sb.Append($Value.ToString('R', [System.Globalization.CultureInfo]::InvariantCulture)); return
    }

    # 字典（含 ordered / hashtable）
    if ($Value -is [System.Collections.IDictionary]) {
        $keys = @($Value.Keys)
        if ($keys.Count -eq 0) { [void]$Sb.Append('{}'); return }
        [void]$Sb.Append('{' + $newline)
        for ($i = 0; $i -lt $keys.Count; $i++) {
            $k = $keys[$i]
            [void]$Sb.Append($padIn)
            [void]$Sb.Append((ConvertTo-JsonStringLiteral -Value ([string]$k)))
            [void]$Sb.Append(': ')
            Write-JsonValue -Value $Value[$k] -Indent ($Indent + 2) -Sb $Sb
            if ($i -lt $keys.Count - 1) { [void]$Sb.Append(',') }
            [void]$Sb.Append($newline)
        }
        [void]$Sb.Append($pad + '}')
        return
    }

    # 数组 / 集合（字符串已在上面处理）
    if (($Value -is [System.Collections.IEnumerable]) -and -not ($Value -is [string])) {
        $items = @($Value)
        if ($items.Count -eq 0) { [void]$Sb.Append('[]'); return }
        [void]$Sb.Append('[' + $newline)
        for ($i = 0; $i -lt $items.Count; $i++) {
            [void]$Sb.Append($padIn)
            Write-JsonValue -Value $items[$i] -Indent ($Indent + 2) -Sb $Sb
            if ($i -lt $items.Count - 1) { [void]$Sb.Append(',') }
            [void]$Sb.Append($newline)
        }
        [void]$Sb.Append($pad + ']')
        return
    }

    # PSCustomObject
    $props = @($Value.PSObject.Properties | Where-Object { $_.MemberType -eq 'NoteProperty' -or $_.MemberType -eq 'Property' })
    if ($props.Count -eq 0) { [void]$Sb.Append('{}'); return }
    [void]$Sb.Append('{' + $newline)
    for ($i = 0; $i -lt $props.Count; $i++) {
        $p = $props[$i]
        [void]$Sb.Append($padIn)
        [void]$Sb.Append((ConvertTo-JsonStringLiteral -Value $p.Name))
        [void]$Sb.Append(': ')
        Write-JsonValue -Value $p.Value -Indent ($Indent + 2) -Sb $Sb
        if ($i -lt $props.Count - 1) { [void]$Sb.Append(',') }
        [void]$Sb.Append($newline)
    }
    [void]$Sb.Append($pad + '}')
}

function ConvertTo-PrettyJson {
    param([object] $InputObject)
    $sb = New-Object System.Text.StringBuilder
    Write-JsonValue -Value $InputObject -Indent 0 -Sb $sb
    return $sb.ToString()
}

function Get-DirectorySnapshot {
    param(
        [string] $DirectoryPath,
        [int]    $MaxFiles
    )
    $rec = [ordered]@{
        path           = $DirectoryPath
        exists         = $false
        exe_count      = 0
        files          = @()
        error          = $null
        suspicious_files = @()
    }
    try {
        if (-not (Test-Path -LiteralPath $DirectoryPath -PathType Container)) {
            return [pscustomobject]$rec
        }
        $rec.exists = $true

        $all = @(Get-ChildItem -LiteralPath $DirectoryPath -File -Recurse -Force -ErrorAction SilentlyContinue |
                 Select-Object -First $MaxFiles)

        $exeLike = @($all | Where-Object {
            $_.Extension -in @('.exe', '.dll', '.sys', '.ocx', '.cpl')
        })

        $rec.exe_count = $exeLike.Count
        $rec.files = @($exeLike | ForEach-Object { $_.FullName } | Sort-Object)

        $hits = @()
        foreach ($f in $exeLike) {
            $base = $f.Name.ToLowerInvariant()
            foreach ($p in $Script:AuditFilePatterns) {
                if ($base.Contains($p)) {
                    $hits += [ordered]@{
                        path      = $f.FullName
                        name      = $f.Name
                        matched   = $p
                        signature = (Get-FileSignatureStatus -Path $f.FullName)
                    }
                    break
                }
            }
        }
        $rec.suspicious_files = @($hits)
    } catch {
        $rec.error = $_.Exception.Message
    }
    return [pscustomobject]$rec
}

# ---------------------------------------------------------------------------
# 1. 文件与目录痕迹
# ---------------------------------------------------------------------------

Write-Host '[1/5] 枚举目录与文件痕迹 ...' -ForegroundColor Cyan

foreach ($dir in $Script:CandidateDirectories) {
    if ([string]::IsNullOrWhiteSpace($dir)) { continue }
    $snap = Get-DirectorySnapshot -DirectoryPath $dir -MaxFiles $MaxFilesPerDir
    $entry = [ordered]@{
        path       = $snap.path
        exists     = $snap.exists
        exe_count  = $snap.exe_count
        exe_files  = @($snap.files)
        suspicious = @($snap.suspicious_files)
    }
    if ($snap.error) { $entry['error'] = $snap.error }
    $findings.mythware_directories += [pscustomobject]$entry
}

# ProgramData\Microsoft\Protect 下的 syscore* 特查（极域 V6.0 SYSTEM 服务曾用的路径）
$protectDir = 'C:\ProgramData\Microsoft\Protect'
$syscoreHits = @()
try {
    if (Test-Path -LiteralPath $protectDir -PathType Container) {
        $syscoreHits = @(Get-ChildItem -LiteralPath $protectDir -Recurse -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like 'syscore*' } |
            Select-Object -First 100 |
            ForEach-Object {
                [ordered]@{
                    path      = $_.FullName
                    name      = $_.Name
                    signature = (Get-FileSignatureStatus -Path $_.FullName)
                }
            })
    }
} catch {
    $notes.Add('枚举 ProgramData\Microsoft\Protect 失败: ' + $_.Exception.Message)
}
if ($syscoreHits.Count -gt 0) {
    $riskReasons.Add("在 $protectDir 下发现 syscore* 文件 ($($syscoreHits.Count) 个)，符合极域 V6.0 SYSTEM 权限服务的历史落点特征。")
}

# ---------------------------------------------------------------------------
# 2. 服务与驱动
# ---------------------------------------------------------------------------

Write-Host '[2/5] 枚举服务与内核驱动 ...' -ForegroundColor Cyan

$allServices = @()
try {
    $allServices = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)
} catch {
    $notes.Add('通过 CIM 枚举服务失败，回退到 Get-Service: ' + $_.Exception.Message)
}

if ($allServices.Count -gt 0) {
    foreach ($svc in $allServices) {
        $name = Get-SafeString $svc.Name
        $dname = Get-SafeString $svc.DisplayName
        $blob = "$name $dname"
        if (-not (Test-NameContainsAny -Name $blob -Keywords $Script:ServiceKeywords)) { continue }

        $pathName = Get-SafeString $svc.PathName
        # 从命令行中抽取实际可执行文件路径（去掉引号与参数）
        $exePath = $pathName
        if ($pathName -match '^\s*"([^"]+)"') {
            $exePath = $Matches[1]
        } elseif ($pathName -match '^\s*(\S+\.(exe|sys|dll))') {
            $exePath = $Matches[1]
        }

        $entry = [ordered]@{
            name       = $name
            display_name = $dname
            path       = $pathName
            exe        = $exePath
            start_type = (Get-NormalizedStartMode -Mode $svc.StartMode)
            state      = (Get-SafeString $svc.State '未知')
            account    = (Get-SafeString $svc.StartName '未知')
            signature  = (Get-FileSignatureStatus -Path $exePath)
        }
        $findings.services += [pscustomobject]$entry
    }
} else {
    # 回退：Get-Service + 注册表取路径
    try {
        foreach ($svc in @(Get-Service -ErrorAction SilentlyContinue)) {
            $blob = "$($svc.Name) $($svc.DisplayName)"
            if (-not (Test-NameContainsAny -Name $blob -Keywords $Script:ServiceKeywords)) { continue }
            $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$($svc.Name)"
            $exePath = ''
            $account = ''
            $startType = ''
            try {
                $rp = Get-ItemProperty -LiteralPath $regPath -ErrorAction Stop
                $exePath = Get-SafeString $rp.ImagePath
                if ($rp.ObjectName) { $account = [string]$rp.ObjectName }
                switch ([int]$rp.Start) {
                    0 { $startType = 'Boot' }
                    1 { $startType = 'System' }
                    2 { $startType = 'Automatic' }
                    3 { $startType = 'Manual' }
                    4 { $startType = 'Disabled' }
                    default { $startType = '未知' }
                }
            } catch { }
            $findings.services += [pscustomobject]([ordered]@{
                name         = $svc.Name
                display_name = [string]$svc.DisplayName
                path         = $exePath
                exe          = $exePath
                start_type   = $startType
                state        = [string]$svc.Status
                account      = $account
                signature    = (Get-FileSignatureStatus -Path $exePath)
            })
        }
    } catch {
        $notes.Add('回退枚举服务同样失败: ' + $_.Exception.Message)
    }
}

# 内核驱动：Get-CimInstance Win32_SystemDriver（只读）
try {
    $drivers = @(Get-CimInstance -ClassName Win32_SystemDriver -ErrorAction Stop)
    foreach ($drv in $drivers) {
        $n = Get-SafeString $drv.Name
        $dn = Get-SafeString $drv.DisplayName
        $isFilter = $false
        foreach ($fd in $Script:KnownFilterDrivers) {
            if ($n -like ('*' + $fd + '*') -or $dn -like ('*' + $fd + '*')) { $isFilter = $true; break }
        }
        if (-not $isFilter) {
            if (-not (Test-NameContainsAny -Name "$n $dn" -Keywords @('TDNet', 'TDFile', 'Mythware', 'SysCore'))) { continue }
        }
        $findings.drivers += [pscustomobject]([ordered]@{
            name         = $n
            display_name = $dn
            state        = (Get-SafeString $drv.State '未知')
            start_type   = (Get-NormalizedStartMode -Mode $drv.StartMode)
            path         = (Get-SafeString $drv.PathName)
            is_known_filter = $isFilter
        })
    }
} catch {
    $notes.Add('枚举内核驱动失败: ' + $_.Exception.Message)
}

# 注册表服务子键兜底核对（即使 WMI 不可用也能发现残留）
foreach ($svcName in $Script:KnownHighPrivServices) {
    $regSvc = "HKLM:\SYSTEM\CurrentControlSet\Services\$svcName"
    $info = Get-RegistryKeyInfo -KeyPath $regSvc
    if ($info.exists) {
        $already = @($findings.services | Where-Object { $_.name -eq $svcName })
        if ($already.Count -eq 0) {
            $imgPath = ''
            $acct = ''
            try {
                $rp = Get-ItemProperty -LiteralPath $regSvc -ErrorAction Stop
                $imgPath = Get-SafeString $rp.ImagePath
                if ($rp.ObjectName) { $acct = [string]$rp.ObjectName }
            } catch { }
            $findings.services += [pscustomobject]([ordered]@{
                name         = $svcName
                display_name = '(注册表残留，服务未在 SCM 注册)'
                path         = $imgPath
                exe          = $imgPath
                start_type   = '未知'
                state        = '未运行'
                account      = $acct
                signature    = (Get-FileSignatureStatus -Path $imgPath)
            })
        }
    }
}

# ---------------------------------------------------------------------------
# 3. 进程
# ---------------------------------------------------------------------------

Write-Host '[3/5] 枚举相关进程 ...' -ForegroundColor Cyan

try {
    $procList = @(Get-Process -ErrorAction SilentlyContinue)
    foreach ($p in $procList) {
        $blob = [string]$p.ProcessName
        if (-not (Test-NameContainsAny -Name $blob -Keywords $Script:ProcessKeywords)) { continue }
        $path = ''
        try { $path = [string]$p.Path } catch { $path = '' }
        $cmd = ''
        try {
            $cim = Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId = $($p.Id)") -ErrorAction Stop
            if ($cim) { $cmd = [string]$cim.CommandLine }
        } catch { }
        $startTime = ''
        try {
            if ($null -ne $p.StartTime) { $startTime = $p.StartTime.ToString('o') }
        } catch {
            $startTime = ''
        }
        $findings.processes += [pscustomobject]([ordered]@{
            name        = [string]$p.ProcessName
            pid         = [int]$p.Id
            path        = $path
            command_line = $cmd
            start_time  = $startTime
            signature   = (Get-FileSignatureStatus -Path $path)
        })
    }
} catch {
    $notes.Add('枚举进程失败: ' + $_.Exception.Message)
}

# ---------------------------------------------------------------------------
# 4. 网络端点（仅 127.0.0.1）
# ---------------------------------------------------------------------------

Write-Host '[4/5] 回环端点与监听端口检查 ...' -ForegroundColor Cyan

# 4a. 本机监听端口（只查表，不连接）
try {
    $listeners = @(Get-NetTCPConnection -State Listen -ErrorAction Stop)
    foreach ($l in $listeners) {
        $port = [int]$l.LocalPort
        if ($Script:CommonMgmtPorts -contains $port) {
            $procName = ''
            try {
                $op = Get-Process -Id $l.OwningProcess -ErrorAction Stop
                $procName = [string]$op.ProcessName
            } catch { }
            $findings.listening_ports += [pscustomobject]([ordered]@{
                port          = $port
                local_address = [string]$l.LocalAddress
                pid           = [int]$l.OwningProcess
                process       = $procName
            })
        }
    }
} catch {
    # 回退到 netstat 解析
    try {
        $netstat = & netstat.exe -ano -p tcp 2>$null
        foreach ($line in $netstat) {
            if ($line -notmatch 'LISTENING') { continue }
            $cols = ($line -replace '\s+', ' ').Trim().Split(' ')
            if ($cols.Count -lt 5) { continue }
            $localEp = $cols[1]
            $lastColon = $localEp.LastIndexOf(':')
            if ($lastColon -lt 0) { continue }
            $portStr = $localEp.Substring($lastColon + 1)
            $portNum = 0
            if (-not [int]::TryParse($portStr, [ref]$portNum)) { continue }
            if ($Script:CommonMgmtPorts -notcontains $portNum) { continue }
            $procId = 0
            [void][int]::TryParse($cols[-1], [ref]$procId)
            $procName = ''
            try { $procName = (Get-Process -Id $procId -ErrorAction Stop).ProcessName } catch { }
            $findings.listening_ports += [pscustomobject]([ordered]@{
                port          = $portNum
                local_address = $localEp.Substring(0, $lastColon)
                pid           = $procId
                process       = $procName
            })
        }
    } catch {
        $notes.Add('枚举监听端口失败: ' + $_.Exception.Message)
    }
}

# 4b. /hostmanage 回环探测
$probeTargets = @()
foreach ($port in @(80, 8080, 443, 8443)) {
    if ($port -eq 443 -or $port -eq 8443) {
        $probeTargets += "https://127.0.0.1:$port/hostmanage"
        $probeTargets += "http://127.0.0.1:$port/hostmanage"
    } else {
        $probeTargets += "http://127.0.0.1:$port/hostmanage"
    }
}

if ($SkipWebProbe) {
    $notes.Add('已通过 -SkipWebProbe 跳过 /hostmanage 回环探测。')
    foreach ($u in $probeTargets) {
        $findings.web_endpoints += [pscustomobject]([ordered]@{
            url        = $u
            reachable  = $false
            skipped    = $true
            status_code = $null
            matched_hint = @()
            error      = 'skipped'
        })
    }
} else {
    # 只信任本机回环：显式禁用代理，避免流量经外部代理外发
    $oldProxy = [System.Net.WebRequest]::DefaultWebProxy
    try {
        [System.Net.WebRequest]::DefaultWebProxy = $null
        foreach ($u in $probeTargets) {
            $rec = [ordered]@{
                url          = $u
                reachable    = $false
                skipped      = $false
                status_code  = $null
                matched_hint = @()
                error        = $null
            }
            try {
                $req = [System.Net.HttpWebRequest]::Create($u)
                $req.Method = 'GET'
                $req.Timeout = $ProbeTimeoutSec * 1000
                $req.ReadWriteTimeout = $ProbeTimeoutSec * 1000
                $req.AllowAutoRedirect = $false
                $req.Proxy = $null
                $req.UserAgent = 'mythware-audit-scan/' + $Script:ToolVersion
                $resp = $req.GetResponse()
                try {
                    $rec.status_code = [int]$resp.StatusCode
                    $listener = New-Object System.IO.StreamReader($resp.GetResponseStream())
                    try {
                        $body = $listener.ReadToEnd()
                    } finally {
                        $listener.Dispose()
                    }
                    if ($body.Length -gt 65536) { $body = $body.Substring(0, 65536) }
                    $matched = @()
                    foreach ($h in $Script:WebEndpointHints) {
                        if ($body -like ('*' + $h + '*') -or [string]$resp.Headers -like ('*' + $h + '*')) {
                            $matched += $h
                        }
                    }
                    $rec.matched_hint = $matched
                    $rec.reachable = ($rec.status_code -eq 200 -or $matched.Count -gt 0)
                } finally {
                    $resp.Close()
                }
            } catch [System.Net.WebException] {
                $we = $_.Exception
                if ($we.Response -ne $null) {
                    # 有响应但非 2xx（例如 401/403 登录页）——仍算端点存在
                    try {
                        $rec.status_code = [int]$we.Response.StatusCode
                        $rec.reachable = $true
                    } catch { }
                }
                $rec.error = $we.Message
            } catch {
                $rec.error = $_.Exception.Message
            }
            $findings.web_endpoints += [pscustomobject]$rec
        }
    } finally {
        [System.Net.WebRequest]::DefaultWebProxy = $oldProxy
    }
}

# ---------------------------------------------------------------------------
# 5. 注册表痕迹
# ---------------------------------------------------------------------------

Write-Host '[5/5] 检查注册表与启动项 ...' -ForegroundColor Cyan

$regTargets = @(
    'HKLM:\SOFTWARE\TopDomain',
    'HKLM:\SOFTWARE\Mythware',
    'HKLM:\SOFTWARE\WOW6432Node\TopDomain',
    'HKLM:\SOFTWARE\WOW6432Node\Mythware',
    'HKCU:\SOFTWARE\TopDomain',
    'HKCU:\SOFTWARE\Mythware'
)
foreach ($rt in $regTargets) {
    $info = Get-RegistryKeyInfo -KeyPath $rt
    $findings.registry_keys += [pscustomobject]$info
}

# 服务注册表子键核对
foreach ($svcName in @('JiYuService', 'SysCoreDrv', 'TDFileFilter', 'TDNetFilter', 'HostManage')) {
    $p = "HKLM:\SYSTEM\CurrentControlSet\Services\$svcName"
    $info = Get-RegistryKeyInfo -KeyPath $p
    $findings.registry_keys += [pscustomobject]$info
}

# 启动项
$runKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
)
foreach ($rk in $runKeys) {
    try {
        if (-not (Test-Path -LiteralPath $rk)) { continue }
        $props = Get-ItemProperty -LiteralPath $rk -ErrorAction Stop
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -like 'PS*') { continue }
            $val = [string]$p.Value
            if ((Test-NameContainsAny -Name $val -Keywords @('Mythware', 'TopDomain', 'HostManage', 'JiYu', 'SysCore')) -or
                (Test-NameContainsAny -Name $p.Name -Keywords @('Mythware', 'TopDomain', 'HostManage', 'JiYu', 'SysCore'))) {
                $findings.startup_entries += [pscustomobject]([ordered]@{
                    key   = $rk
                    name  = $p.Name
                    value = $val
                })
            }
        }
    } catch {
        $notes.Add("读取启动项 $rk 失败: " + $_.Exception.Message)
    }
}

# ---------------------------------------------------------------------------
# 风险分级
# ---------------------------------------------------------------------------

$riskLevel = 'low'

$hostManageServices = @($findings.services | Where-Object {
    $_.name -like '*HostManage*' -or $_.display_name -like '*HostManage*'
})
$openEndpoints = @($findings.web_endpoints | Where-Object { $_.reachable -eq $true })
$highPrivSvc = @($findings.services | Where-Object {
    ($Script:KnownHighPrivServices -contains $_.name) -and ($_.account -match 'SYSTEM|LocalSystem')
})
$filterDrivers = @($findings.drivers | Where-Object { $_.is_known_filter -eq $true })
$suspiciousBins = @()
foreach ($d in $findings.mythware_directories) {
    foreach ($s in $d.suspicious) { $suspiciousBins += $s }
}

if ($hostManageServices.Count -gt 0) {
    $riskLevel = 'high'
    $riskReasons.Add("发现 HostManage 相关服务: " + (($hostManageServices | ForEach-Object { $_.name }) -join ', '))
}
if ($openEndpoints.Count -gt 0) {
    $riskLevel = 'high'
    $riskReasons.Add("本机 /hostmanage 端点可访问: " + (($openEndpoints | ForEach-Object { $_.url }) -join ', '))
}
if ($highPrivSvc.Count -gt 0) {
    $riskLevel = 'high'
    $riskReasons.Add("高权限服务以 SYSTEM 账户运行: " + (($highPrivSvc | ForEach-Object { "$($_.name)($($_.account))" }) -join ', '))
}
if ($findings.startup_entries.Count -gt 0) {
    if ($riskLevel -eq 'low') { $riskLevel = 'medium' }
    $riskReasons.Add("启动项中存在极域相关条目 " + $findings.startup_entries.Count + " 条。")
}
if ($syscoreHits.Count -gt 0) {
    if ($riskLevel -eq 'low') { $riskLevel = 'medium' }
}

if ($riskLevel -ne 'high') {
    if ($filterDrivers.Count -gt 0) {
        $riskLevel = 'medium'
        $riskReasons.Add("发现极域过滤驱动: " + (($filterDrivers | ForEach-Object { $_.name }) -join ', '))
    }
    if ($suspiciousBins.Count -gt 0) {
        $riskLevel = 'medium'
        $riskReasons.Add("Mythware 目录内存在审计/资产/上报语义的可执行文件: " +
            (($suspiciousBins | ForEach-Object { $_.path }) -join ', '))
    }
}

$summaryParts = New-Object System.Collections.Generic.List[string]
switch ($riskLevel) {
    'high' {
        $summaryParts.Add('检测到极域运维/审计模块特征。')
        if ($hostManageServices.Count -gt 0) {
            $summaryParts.Add("存在 HostManage 运维服务（$($hostManageServices.Count) 个）。")
        }
        if ($openEndpoints.Count -gt 0) {
            $summaryParts.Add("本机 /hostmanage 管理端点可访问（$($openEndpoints.Count) 个）。")
        }
        if ($highPrivSvc.Count -gt 0) {
            $summaryParts.Add("高权限服务以 SYSTEM 账户运行（$(($highPrivSvc | ForEach-Object { $_.name }) -join '、')）。")
        }
        $summaryParts.Add('存在硬件变更审计或资产上报的可能，需人工复核。')
    }
    'medium' {
        $summaryParts.Add('发现部分可疑痕迹，但未确认完整的运维/审计链路，建议人工复核。')
        if ($filterDrivers.Count -gt 0) {
            $summaryParts.Add("命中过滤驱动 $(($filterDrivers | ForEach-Object { $_.name }) -join '、')。")
        }
        if ($suspiciousBins.Count -gt 0) {
            $summaryParts.Add("Mythware 目录内存在审计/资产/上报语义的可执行文件 $($suspiciousBins.Count) 个。")
        }
        if ($syscoreHits.Count -gt 0) {
            $summaryParts.Add('ProgramData\Microsoft\Protect 下发现 syscore* 落点。')
        }
        if ($findings.startup_entries.Count -gt 0) {
            $summaryParts.Add("启动项中存在极域相关条目 $($findings.startup_entries.Count) 条。")
        }
    }
    default {
        $summaryParts.Add('未发现极域运维/审计模块特征；如存在标准电子教室组件，仅为基础教学管控用途。')
    }
}
$summaryText = ($summaryParts -join ' ')

# ---------------------------------------------------------------------------
# 组装输出
# ---------------------------------------------------------------------------

$result = [ordered]@{
    scan_time   = (Get-Date).ToString('o')
    tool_version = $Script:ToolVersion
    hostname    = $env:COMPUTERNAME
    username    = $env:USERNAME
    is_admin    = (Test-IsAdmin)
    os_version  = [string](Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption
    risk_level  = $riskLevel
    risk_reasons = @($riskReasons)
    findings    = $findings
    notes       = @($notes)
    summary     = $summaryText
}

# 序列化：使用自实现的输出器，保证 PS 5.1 / 7.x 下格式一致且空数组写作 []
$jsonText = ConvertTo-PrettyJson -InputObject $result

$outFull = [System.IO.Path]::GetFullPath($OutputPath)
$outDir  = [System.IO.Path]::GetDirectoryName($outFull)
if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($outFull, $jsonText, $utf8NoBom)
Write-Host "JSON 结果已写入: $outFull" -ForegroundColor Green

# Markdown 摘要
if ([string]::IsNullOrWhiteSpace($MarkdownPath)) {
    $mdFull = [System.IO.Path]::ChangeExtension($outFull, '.md')
} else {
    $mdFull = [System.IO.Path]::GetFullPath($MarkdownPath)
}

$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine('# 极域硬件审计/资产上报模块 只读扫描报告')
[void]$md.AppendLine('')
[void]$md.AppendLine("- **扫描时间**: $($result.scan_time)")
[void]$md.AppendLine("- **主机名**: $($result.hostname)")
[void]$md.AppendLine("- **执行账户**: $($result.username)（管理员: $($result.is_admin)）")
[void]$md.AppendLine("- **工具版本**: $($result.tool_version)")
[void]$md.AppendLine("- **风险等级**: ``$riskLevel``")
[void]$md.AppendLine('')
[void]$md.AppendLine('## 结论')
[void]$md.AppendLine('')
[void]$md.AppendLine($summaryText)
[void]$md.AppendLine('')
if ($riskReasons.Count -gt 0) {
    [void]$md.AppendLine('### 判定依据')
    [void]$md.AppendLine('')
    foreach ($r in $riskReasons) { [void]$md.AppendLine("- $r") }
    [void]$md.AppendLine('')
}

[void]$md.AppendLine('## 服务')
[void]$md.AppendLine('')
if ($findings.services.Count -eq 0) {
    [void]$md.AppendLine('_未发现匹配服务。_')
} else {
    [void]$md.AppendLine('| 服务名 | 显示名 | 启动类型 | 状态 | 运行账户 | 签名 | 可执行路径 |')
    [void]$md.AppendLine('| --- | --- | --- | --- | --- | --- | --- |')
    foreach ($s in $findings.services) {
        [void]$md.AppendLine("| $($s.name) | $($s.display_name) | $($s.start_type) | $($s.state) | $($s.account) | $($s.signature) | ``$($s.path)`` |")
    }
}
[void]$md.AppendLine('')

[void]$md.AppendLine('## 内核驱动')
[void]$md.AppendLine('')
if ($findings.drivers.Count -eq 0) {
    [void]$md.AppendLine('_未发现匹配驱动。_')
} else {
    [void]$md.AppendLine('| 驱动名 | 显示名 | 状态 | 启动类型 | 已知过滤驱动 | 路径 |')
    [void]$md.AppendLine('| --- | --- | --- | --- | --- | --- |')
    foreach ($d in $findings.drivers) {
        [void]$md.AppendLine("| $($d.name) | $($d.display_name) | $($d.state) | $($d.start_type) | $($d.is_known_filter) | ``$($d.path)`` |")
    }
}
[void]$md.AppendLine('')

[void]$md.AppendLine('## 进程')
[void]$md.AppendLine('')
if ($findings.processes.Count -eq 0) {
    [void]$md.AppendLine('_未发现匹配进程。_')
} else {
    [void]$md.AppendLine('| 进程 | PID | 签名 | 路径 |')
    [void]$md.AppendLine('| --- | --- | --- | --- |')
    foreach ($p in $findings.processes) {
        [void]$md.AppendLine("| $($p.name) | $($p.pid) | $($p.signature) | ``$($p.path)`` |")
    }
}
[void]$md.AppendLine('')

[void]$md.AppendLine('## Web 端点（仅 127.0.0.1）')
[void]$md.AppendLine('')
if ($findings.web_endpoints.Count -eq 0) {
    [void]$md.AppendLine('_未执行端点探测。_')
} else {
    [void]$md.AppendLine('| URL | 可访问 | 状态码 | 命中特征 | 错误 |')
    [void]$md.AppendLine('| --- | --- | --- | --- | --- |')
    foreach ($w in $findings.web_endpoints) {
        [void]$md.AppendLine("| ``$($w.url)`` | $($w.reachable) | $($w.status_code) | $(($w.matched_hint) -join ', ') | $($w.error) |")
    }
}
[void]$md.AppendLine('')

[void]$md.AppendLine('## 本机监听端口（常见管理端口）')
[void]$md.AppendLine('')
if ($findings.listening_ports.Count -eq 0) {
    [void]$md.AppendLine('_80/443/8080/8443 均未监听。_')
} else {
    [void]$md.AppendLine('| 端口 | 地址 | PID | 进程 |')
    [void]$md.AppendLine('| --- | --- | --- | --- |')
    foreach ($lp in $findings.listening_ports) {
        [void]$md.AppendLine("| $($lp.port) | $($lp.local_address) | $($lp.pid) | $($lp.process) |")
    }
}
[void]$md.AppendLine('')

[void]$md.AppendLine('## 目录痕迹')
[void]$md.AppendLine('')
[void]$md.AppendLine('| 路径 | 存在 | 可执行文件数 |')
[void]$md.AppendLine('| --- | --- | --- |')
foreach ($d in $findings.mythware_directories) {
    [void]$md.AppendLine("| ``$($d.path)`` | $($d.exists) | $($d.exe_count) |")
}
[void]$md.AppendLine('')
if ($suspiciousBins.Count -gt 0) {
    [void]$md.AppendLine('### 审计语义可疑文件')
    [void]$md.AppendLine('')
    foreach ($b in $suspiciousBins) {
        [void]$md.AppendLine("- ``$($b.path)``（命中关键词: $($b.matched)，签名: $($b.signature)）")
    }
    [void]$md.AppendLine('')
}
if ($syscoreHits.Count -gt 0) {
    [void]$md.AppendLine('### ProgramData\Microsoft\Protect 下的 syscore*')
    [void]$md.AppendLine('')
    foreach ($h in $syscoreHits) {
        [void]$md.AppendLine("- ``$($h.path)``（签名: $($h.signature)）")
    }
    [void]$md.AppendLine('')
}

[void]$md.AppendLine('## 注册表痕迹')
[void]$md.AppendLine('')
[void]$md.AppendLine('| 键路径 | 存在 | 子键数 |')
[void]$md.AppendLine('| --- | --- | --- |')
foreach ($k in $findings.registry_keys) {
    [void]$md.AppendLine("| ``$($k.path)`` | $($k.exists) | $(@($k.subkeys).Count) |")
}
[void]$md.AppendLine('')

if ($findings.startup_entries.Count -gt 0) {
    [void]$md.AppendLine('## 启动项')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| 位置 | 条目 | 值 |')
    [void]$md.AppendLine('| --- | --- | --- |')
    foreach ($e in $findings.startup_entries) {
        [void]$md.AppendLine("| ``$($e.key)`` | $($e.name) | ``$($e.value)`` |")
    }
    [void]$md.AppendLine('')
}

if ($notes.Count -gt 0) {
    [void]$md.AppendLine('## 扫描备注')
    [void]$md.AppendLine('')
    foreach ($n in $notes) { [void]$md.AppendLine("- $n") }
    [void]$md.AppendLine('')
}

[void]$md.AppendLine('---')
[void]$md.AppendLine('')
[void]$md.AppendLine('> 本报告由只读扫描生成，未对系统做任何修改。命中项仅供参考，需人工确认。')

[System.IO.File]::WriteAllText($mdFull, $md.ToString(), $utf8NoBom)
Write-Host "Markdown 摘要已写入: $mdFull" -ForegroundColor Green
Write-Host "风险等级: $riskLevel" -ForegroundColor Yellow
