# 糖心唤醒 · CandyWake Windows

**轻量小巧 · 批量唤醒 · 用完即停**

[简体中文](README.md) | [English](README_EN.md)

![Windows 7 SP1 – 11](https://img.shields.io/badge/Windows-7_SP1--11-0078D4)
![C++17](https://img.shields.io/badge/C%2B%2B-17-blue)
![Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue)
![Portable](https://img.shields.io/badge/Portable-x86%20%2F%20x64-green)

CandyWake Windows 是一款原生 Win32 C++ 局域网唤醒工具，面向家庭、机房和多设备管理。无需注册账号、云端中转、驱动或常驻保活服务；按需运行，任务完成后释放资源。

[下载 Windows 0.10.17](https://github.com/forMoneyUp/CandyWake-Windows/releases/tag/v0.10.17) · [官方网站](https://aibit.ltd/projects/candywake/windows/) · [Android 版](https://github.com/forMoneyUp/CandyWake) · [问题反馈](https://github.com/forMoneyUp/CandyWake-Windows/issues)

## 软件截图

![设备管理](docs/images/candywake-windows-devices.png)
![批量唤醒设置](docs/images/candywake-windows-batch.png)

截图使用示例设备，不包含真实用户设备资料。

## 核心功能

| 模块 | 功能 |
| --- | --- |
| 网络唤醒 | IPv4 UDP 广播与单播、自定义端口、单台与批量唤醒、三档性能及自适应限速 |
| 批量管理 | 分组、标签、备注、搜索、排序、列宽和列顺序、选中状态、批量编辑和自动编号 |
| 网段扫描 | 本地 IPv4 ARP 主动探测与缓存、IPv6 邻居缓存辅助发现；逐步展示、取消、排序和导入 |
| 在线探测 | 按需探测保存的设备 IPv4 地址，区分有回应、无回应和未知 |
| 定时唤醒 | Windows 任务计划程序，一次、每天、每周；无需工具长期运行；可选系统通知 |
| 分批控制 | 每 N 台间隔暂停，减少大量设备同时上电的冲击 |
| 诊断 | 可配置大小的本地任务日志、UDP 魔术包监听及自定义监听端口 |
| 数据保护 | 本地 JSON、导入导出校验、原子保存、有效备份、同目录双架构互锁 |
| 界面 | 简体中文、繁体中文、英文；浅色、深色、系统主题；触屏与 DPI 适配 |

## 下载与快速开始

1. 从 Releases 下载 ZIP 并解压至可写目录。
2. 64 位 Windows 推荐 `CandyWake-x64.exe`，32 位 Windows 使用 `CandyWake-x86.exe`。两个程序同目录共享配置，不需要另装 C++ 运行时。
3. 目标设备须在 BIOS/UEFI、网卡及系统中启用 WOL，并处于支持唤醒的电源状态。
4. 添加设备或在授权的本地网段扫描后添加，勾选并点击唤醒。
5. 先验证单台，再设置分批及定时任务。

**当前 0.10.17 EXE 未进行 Authenticode 数字签名。** Windows 可能提示未知发布者。请从本仓库或官网获取并使用 SHA-256 校验文件核对完整性，也可自行编译。不要关闭系统安全防护。

发送成功仅表示 UDP 请求已提交，不等于设备已开机。IPv6 邻居发现仅为辅助，并非 IPv6 主动全网扫描或 IPv6 WOL。UDP 监听结果亦不能证明数据包经过物理网关；跨设备抓包验证更可靠。SSH 唤醒暂不支持执行。任务计划执行依赖 Windows 运行状态和网络可用性，不保证关机电脑自身发包。请仅管理经授权的设备及网络。

## 构建与测试

使用 Visual Studio C++ 工具集 v143 14.44、Windows SDK 10.0.26100.0、CMake 和 Ninja。构建脚本默认指向开发机 VS 安装路径，可将 `build.cmd` 中的 VS 路径改为本机实际位置。运行 `build.cmd` 构建 x86 和 x64，也可指定 `build.cmd x64` 或 `build.cmd x86`。构建执行核心及原生 UI 检查，候选程序输出到 `out/staging`。

0.10.17 发布候选在 Windows 11 上验证：双架构各 60 项核心及 3 项 UI smoke 测试，合计 126 项；2000 个准确 UDP 本机回环包。回环不代表实际网络无丢包；本版本 Win7 SP1 实机及全部视觉/触屏组合尚未完整复验。兼容目标 Win7 SP1 至 Win11。详细见[发布审计](docs/RELEASE-AUDIT.md)和[使用说明](docs/manual-zh.md)。

## 隐私与开源

配置、计划和日志保存在本机；软件不主动上传设备数据、不使用广告或遥测。扫描/发送/监听按需进行。详情见 [隐私说明](PRIVACY.md) 与 [数据交换格式](docs/interchange-v1.md)。

Copyright 2026 AiBit. 本项目采用 [Apache License 2.0](LICENSE)。第三方组件 nlohmann/json 使用 MIT 许可，详见 [第三方声明](THIRD-PARTY-NOTICES.txt) 与 [NOTICE](NOTICE)。
