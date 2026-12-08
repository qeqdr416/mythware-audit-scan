# mythware-audit-scan

极域（Mythware / TopDomain）**硬件审计 / 资产上报模块**的只读扫描工具。

用于回答一个具体问题：这台机器上除了标准电子教室客户端之外，是否存在独立的**运维管理服务**、**底层过滤驱动**、**Web 管理端点**或**注册表审计痕迹**——这些才是硬件变更审计与资产上报的实际载体。

> **一句话结论的产出方式**：脚本输出 JSON + Markdown，给出 `low / medium / high` 风险等级和支撑该等级的逐条依据。它不替你下判断，也不会自动处置任何东西。

---

## 用途声明

本工具仅用于**个人设备或已获授权的设备**上的本地只读诊断。

- 不得用于绕过任何管理策略；
- 不得用于对他人设备进行未授权扫描；
- 结果中的命中项仅表示"存在该特征"，不构成对软件性质的最终判定。

脚本在实现上把所有探测限制在本机：文件枚举限于固定白名单目录，网络请求只向 `127.0.0.1` 发起，且显式禁用系统代理，避免流量经外部代理外发。

---

## 为什么重点不是 StudentMain.exe

标准极域电子教室的核心进程是 `StudentMain.exe`，其 WMI 查询（如 `Win32_PhysicalMemory`）服务于系统资源监控与教学管控，单独存在**不构成**硬件变更告警。

真正的风险面来自另外四类痕迹：

| 类型 | 典型标识 | 含义 |
| --- | --- | --- |
| 独立运维服务 | `HostManage`、`JiYuService`、`SysCoreDrv` | 极域智能运维管理系统 / 资产审计代理，常以 SYSTEM 运行 |
| 底层过滤驱动 | `TDFileFilter`、`TDNetFilter` | 文件与网络过滤，具备内核态可见性 |
| Web 管理端点 | `http://127.0.0.1/hostmanage` | 本机运维控制台，登录页含"极域""运维"字样 |
| 历史落点 | `C:\ProgramData\Microsoft\Protect\syscore64.exe` | 极域 V6.0 SYSTEM 权限服务曾使用的路径 |

因此扫描的判定逻辑是：**只有当运维/驱动/端点特征出现时，风险等级才提升**；仅有 `StudentMain.exe` 与基础目录时保持 `low`。

---

## 仓库结构

```
mythware-audit-scan/
├── README.md
├── LICENSE                       # MIT
├── .gitignore                    # 排除扫描产物
├── Scan-MythwareAudit.ps1        # 主扫描脚本（只读）
├── Run-MythwareAudit.bat         # Windows 双击启动器（自提权 + 调 PowerShell）
├── schemas/
│   └── output.schema.json        # JSON 输出契约（draft-07）
└── .github/
    └── workflows/
        └── manual-scan.yml       # 仅 workflow_dispatch 手动触发
```

---

## 使用方法

### 方式一：直接跑 PowerShell（推荐）

以**管理员身份**打开 PowerShell，进入仓库目录：

```powershell
.\Scan-MythwareAudit.ps1 -OutputPath .\result.json
```

产出：

- `result.json` —— 结构化结果，符合 `schemas/output.schema.json`
- `result.md` —— 人类可读摘要（同目录、同名、`.md` 扩展名）

不想探测 `/hostmanage`：

```powershell
.\Scan-MythwareAudit.ps1 -OutputPath .\result.json -SkipWebProbe
```

### 方式二：双击 bat

把 `Run-MythwareAudit.bat` 与 `Scan-MythwareAudit.ps1` 放在**同一目录**，双击 bat。bat 会检测管理员权限，缺失时弹 UAC 自提权，然后调用本地 ps1。

输出落在 **bat 所在的目录**：`result.json` + `result.md`。

### 方式三：GitHub Actions 手动触发

仓库 → Actions → `manual-scan` → Run workflow。可选勾选 `skip_web_probe`。

工作流**没有** `schedule` 或 `push` 触发器，只有 `workflow_dispatch`，因此不会在你不知情时运行。Runner 是 `windows-latest`，跑完上传 artifact 保留 7 天。

---

## 参数

| 参数 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `-OutputPath` | string | `.\result.json` | JSON 输出路径，目录不存在会自动创建 |
| `-MarkdownPath` | string | 同 JSON 改 `.md` | Markdown 摘要路径 |
| `-SkipWebProbe` | switch | 关 | 跳过 `127.0.0.1/hostmanage` 回环探测 |
| `-ProbeTimeoutSec` | int 1–30 | `2` | 单次回环 HTTP 超时秒数 |
| `-MaxFilesPerDir` | int 50–20000 | `2000` | 单目录枚举文件数上限（防超大目录拖慢） |

## 依赖

- Windows PowerShell **5.1+** 或 PowerShell 7+（脚本已用 `#Requires -Version 5.1`）
- 管理员权限（`#Requires -RunAsAdministrator`）——读取服务 `StartName`、驱动状态、`ProgramData\Microsoft\Protect` 需要
- 无第三方模块。`Get-NetTCPConnection` 不可用时自动回退 `netstat -ano`

---

## 检测项与判定规则

### 检查范围

1. **文件与目录** — `C:\Program Files\Mythware`、`Program Files (x86)\Mythware`、`C:\ProgramData\Mythware`、`C:\ProgramData\TopDomain`、`%LOCALAPPDATA%\Mythware`、`%APPDATA%\Mythware`，列 `.exe/.dll/.sys/.ocx/.cpl`；单独递归查 `C:\ProgramData\Microsoft\Protect` 下 `syscore*`。
2. **服务** — 名称/显示名含 `Mythware`、`TopDomain`、`JiYu`、`HostManage`、`SysCore`、`TDNet`、`TDFile`。输出服务名、显示名、路径、启动类型、运行账户、签名状态。`Get-CimInstance Win32_Service` 失败时回退 `Get-Service` + 注册表 `ImagePath/Start/ObjectName`。
3. **驱动** — `Win32_SystemDriver` 中匹配 `TDFileFilter` / `TDNetFilter`（标记 `is_known_filter`），以及含 `TDNet`/`TDFile`/`Mythware`/`SysCore` 的驱动。
4. **进程** — 名称含 `StudentMain`、`Mythware`、`HostManage`、`SysCore`、`JiYu`，输出 PID、路径、命令行、签名。
5. **网络** — 只查本机监听表里的 `80/443/8080/8443`（不连接、不扫描）；对 `127.0.0.1` 的 `/hostmanage` 发 GET，读响应体找 `极域`/`hostmanage`/`运维`/`Mythware`/`TopDomain`/`智能运维`。
6. **注册表** — `HKLM\SOFTWARE\{TopDomain,Mythware}`、WOW6432Node 同名键、`HKCU` 同名键、`HKLM\SYSTEM\CurrentControlSet\Services\{JiYuService,SysCoreDrv,TDFileFilter,TDNetFilter,HostManage}`，列子键；以及 HKLM/HKCU 的 `Run` 启动项。

### 风险分级

| 等级 | 触发条件 |
| --- | --- |
| **high** | ① 存在 `HostManage` 相关服务；② `127.0.0.1/hostmanage` 可访问（200 或命中特征词，401/403 登录页也算端点存在）；③ `JiYuService` 或 `SysCoreDrv` 以 `SYSTEM`/`LocalSystem` 运行 |
| **medium** | ① 存在 `TDFileFilter`/`TDNetFilter`；② Mythware 目录内文件名含 `audit`/`asset`/`hardware`/`report`/`inventory`/`sysinfo`/`inspect`；③ 启动项含极域条目；④ `ProgramData\Microsoft\Protect` 下发现 `syscore*` |
| **low** | 只有标准 `StudentMain.exe` 与基础 Mythware 目录，以上特征均未命中 |

### 误报控制

- `StudentMain.exe` **本身不计为审计指标**——它几乎在所有机房机器上都有。
- 无签名 ≠ 恶意。签名状态只在输出里标注，`Get-AuthenticodeSignature` 的 `NotSigned` 会记为「未签名」，读取失败记为「签名状态未知」，不参与风险分级。
- Web 端点探测只请求回环地址，且强制 `Proxy = $null`；不向局域网内任何其他 IP 发起请求。
- `Get-NetTCPConnection` / `Win32_Service` / `Win32_SystemDriver` 任一枚举失败只写进 `notes`，不中断扫描，也不误判。

---

## `Run-MythwareAudit.bat` 说明

bat 只是启动器，不能把 `.ps1` 改后缀当 `.bat` —— `cmd` 不认 PowerShell 语法。

**本地模式（默认）**：真脚本必须在 bat 同目录。这条路径最稳，没有「下载并执行」的敏感行为，也不受 GitHub 连通性影响。

**远程模式（`USE_REMOTE=1`）**：从 `raw.githubusercontent.com/qeqdr416/mythware-audit-scan/08a7cecb317ffad3b4cc665bf7fc33c1dc64ba8f/Scan-MythwareAudit.ps1` 下载到 `%TEMP%` 再执行。仓库与 commit SHA 已在 bat 里填好并固定，默认关闭；只有把 `USE_REMOTE` 改成 `1` 才会走下载路径。

远程模式的注意事项：

1. **固定 commit SHA**，不要用 `main` —— 否则仓库一更新，下次双击跑的就是另一份代码（供应链风险）。
2. **只适用公开仓库**。raw 对私有仓库需要 token，不要把 token 写进 bat。
3. **SmartScreen / MOTW**：从浏览器下载的 bat 会被标「来自 Internet」，右键属性 → 勾选「解除锁定」，或运行时点「仍要运行」。
4. **EDR 会关注**「bat 下载并执行 PowerShell」这一组合，可能被拦截；机房环境还可能阻断 raw 域名。被拦时退回本地模式。
5. **仍需管理员**：自提权会弹 UAC，因为读服务账户、驱动状态、`ProgramData\Microsoft\Protect` 需要提升。
6. 精简系统若无 `Program Files (x86)`，该路径会记为 `exists: false`，属正常。
7. **改了脚本就换 SHA**：`COMMIT_SHA` 指向的是历史提交，脚本更新后远程模式仍跑旧版。想用新版就同步改 bat 里的 SHA（和本节 URL），或直接用本地模式。

---

## 输出示例

```json
{
  "scan_time": "2026-12-08T22:58:11.4210000+08:00",
  "tool_version": "1.0.0",
  "hostname": "PC-01",
  "username": "student",
  "is_admin": true,
  "os_version": "Microsoft Windows 11 专业版",
  "risk_level": "low",
  "risk_reasons": [],
  "findings": {
    "services": [],
    "drivers": [],
    "processes": [
      { "name": "StudentMain", "pid": 4321, "path": "C:\\Program Files (x86)\\Mythware\\...\\StudentMain.exe", "signature": "有效" }
    ],
    "registry_keys": [{ "path": "HKLM:\\SOFTWARE\\TopDomain", "exists": true, "subkeys": ["V6"] }],
    "web_endpoints": [{ "url": "http://127.0.0.1:80/hostmanage", "reachable": false, "status_code": null }],
    "mythware_directories": [{ "path": "C:\\Program Files (x86)\\Mythware", "exists": true, "exe_count": 12 }]
  },
  "summary": "未发现极域运维/审计模块特征；如存在标准电子教室组件，仅为基础教学管控用途。"
}
```

JSON 契约见 [`schemas/output.schema.json`](schemas/output.schema.json)，`additionalProperties: true` 允许后续版本新增字段而不破坏旧解析。

---

## 只读边界声明

**脚本不含以下操作**（并已写入脚本头部注释）：

- 停止 / 启动 / 删除服务或驱动
- 卸载驱动、修改注册表、写系统目录
- 结束任何进程
- 向局域网内其他主机发送请求、端口扫描、漏洞探测
- 绕过极域管控功能的任何动作

所有检测都是只读查询：`Test-Path`、`Get-ChildItem`、`Get-CimInstance`、`Get-ItemProperty`、`Get-Process`、`Get-NetTCPConnection`、`Get-AuthenticodeSignature`、对 `127.0.0.1` 的一次 GET。

发现高风险项时，脚本**只输出信息**，不提供任何「处置」或「绕过」建议——怎么处理由设备所有者决定。

---

## 已知局限

- 只覆盖上述白名单目录与关键词。改名后的审计代理、白标化的第三方资产软件不会被命中。
- `Get-AuthenticodeSignature` 不验证证书链（避免联网取 CRL/OCSP），只报 Status。
- `/hostmanage` 探测只到 HTTP 层，不做登录、不提交凭据。
- 目录枚举受 `-MaxFilesPerDir` 限制，超大安装目录可能截断（`exe_count` 反映的是枚举到的数量）。
- 风险分级是启发式规则，`low` 不等于"绝对没有"，`high` 也不等于"确认为恶意"。

## License

MIT
