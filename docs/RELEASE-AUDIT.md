# 0.10.17 release candidate

UI: corrected GDI arc direction in the wake power glyph. The native text, button sizes and task behavior are unchanged. Native Win7 light/high contrast controls retain their system appearance. GDI raster verified at 96/120/144/192 DPI on Windows 11; Win7 actual display not retested.

Regression: x64 and x86 each passed 60 core cases and 3 native UI smoke cases; 2000 exact loopback packets. The owner approved unsigned distribution at this stage; EXEs remain unsigned. This audit predates public distribution.

Commit: a1d377bdcde1f2d3b5bf70cb9ff6e0f693a7359c

## Previous 0.10.16 audit (historical baseline)

# 0.10.16 发布前第三方审计交叉核实
基准 0.10.15/a0b54cb，回退分支 backup/pre-audit-0.10.15。
1. 签名：未签名事实成立；属于分发策略，非运行漏洞。仍为未签名候选，未购买证书、未发布。Microsoft 说明签名并不保证立即免除 SmartScreen 提示。
2. 发布：out/release 为本地运行目录，不删除、读取或覆盖真实数据。使用独立 staging-0.10.16，程序 ZIP 按十项明确白名单归档，源代码 ZIP 只用 Git 提交归档。
3. 定时结果：认领成功但最终写入失败后，无结束记录是事实。保留 lastSlot；仅最终结果提交有一次有限重试（失败后等待 100ms），再次失败尽力写入 result_not_saved 日志。页面仅有未结束记录时检查原有互锁，无活跃任务时显示“结果未确认（不补发）”。不增加结果文件，不修改计划格式、不重发、不补发。
4. 登记状态：新增时间、触发类型、星期/间隔、重复与随机延迟、WakeToRun、执行时限、迟到、多实例和普通权限/登录类型的检查；同目录当前程序或已知 CandyWake 文件名，拒绝目录和重解析点。文件名不是签名验证；不自动修改外部任务，保留用户明确修复和原防重发路径。
5. 日志导出：受保护打开句柄，校验类型、链接数、大小，禁止并发写或替换；原始日志完整导出，不跟随异常文件路径。F盘 exFAT 不支持硬链接，因此实际硬链接分支待 NTFS 复核。

双架构各60核心测试（120）及各3原生UI smoke（6）通过；2000本地UDP回环包无丢失/重复，万台JSON回归通过。新增真实替换故障注入：两包发送后锁住计划文件，结果保存失败但认领、未确认提示和诊断日志保留，再次调用没有发包；两架构均通过。新增结果视图与安全完整日志读取测试。初轮同源候选的两架构 Windows 计划任务14:08真实触发并准确本机回环，WakeToRun/触发类型/日期不一致识别、停用删除通过；8项跨架构单实例通过。最终新增异常重试短等待与故障测试，不改变正常路径。未确认最新Win7实机、每日/每周实际到点、真实局域网、DPI/触屏及签名信任。其他独立诊断中的高DPI、极端超长任务、上万台搜索、多网卡建议另行验证，未重构。无新增依赖、权限、常驻或轮询。

官方资料：
https://learn.microsoft.com/en-us/windows/win32/api/taskschd/nf-taskschd-itrigger-get_startboundary
https://learn.microsoft.com/en-us/windows/win32/api/taskschd/nn-taskschd-iweeklytrigger
https://learn.microsoft.com/windows/win32/api/taskschd/nf-taskschd-itasksettings-get_waketorun
https://learn.microsoft.com/en-us/windows/win32/fileio/reparse-points-and-file-operations
https://learn.microsoft.com/en-us/windows/desktop/api/fileapi/nf-fileapi-getfileinformationbyhandle
https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/distribution-feature-status

提交：6295f43a2e81a6fc2567c90a423a2e49e120ebc6
