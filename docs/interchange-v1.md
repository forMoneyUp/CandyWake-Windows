# CandyWake 跨端设备交换格式 v1（提案，Windows 首版实现）

UTF-8 JSON，根对象：`{"format":"ltd.aibit.candywake.devices","version":1,"devices":[]}`。数组保留顺序。每台设备使用 Android WakeConfig 的标准 UUID（大小写规范化为小写）。最多 20,000 项，文件最大 32 MiB。禁止重复 JSON key、重复 UUID、无效 MAC、超长文本、未知版本；解码完整校验成功后才保存。格式为跨端约定提案，目前 Android 尚未实现相应的导入导出，不修改其源码。

设备字段：
- id（UUID）、name（备注）、macAddress（规范冒号分隔）、wolMode（1 传统 UDP，3 SSH）。
- broadcastAddress、unicastAddress、useUnicast、udpPort（1..65535）、enabled。广播与单播参数独立保存，useUnicast 仅决定 UDP 唤醒的生效目标。扫描得到的设备 IPv4 可存入 unicastAddress，即使当前为广播模式也保留；广播地址和 SSH routerHost 不是设备自身的 IP。Windows 0.10.3 增加可选 deviceIp（独立设备 IPv4）；空字符串表示明确未知，缺省时仅兼容旧 UDP 的有效 unicastAddress，不从备注或 SSH 中转地址推断。该字段供显示、搜索和探测，不改变唤醒目标；旧程序读取时忽略，旧程序保存可能丢失该新字段。Android 尚未接入。
- groupName（分组名称，空字符串代表默认分组）、tags（字符串数组）。
- routerHost、sshPort、sshUsername、sshAuthMethod（认证方式偏好 bitmask，不表示具备凭据）、sshWakeMethod（1..5）、alternateHosts（最多五项）。
- ethInterface、ethExtraArgs、merlinInterface、merlinExtraArgs、vyosInterface、vyosExtraArgs、wolTargetBroadcast、wolUdpPort、wolExtraArgs、ubuntuTargetBroadcast、ubuntuUdpPort、ubuntuExtraArgs。
- 不导出 Android Room 主键、修订号、内部位置/选中时间、运行结果、计划、文件 URI、密码、私钥、主机信任。省略 SSH 字段时读取端使用各自安全默认值。
- 未识别的字段会忽略，不保留或执行内容。未来不兼容升级应提高 version 并实现显式迁移。
- 导入默认不选中、不自动唤醒。UUID 相同且数据一样则跳过；相同 UUID 但字段冲突也跳过并报告，永不覆盖。MAC 相同但 UUID 不同属于允许的多配置设备；扫描添加按规范 MAC 去重复。
- Windows 首版只发送 IPv4 UDP。SSH 配置保留，不执行 SSH、不将 SSH 自动转成 UDP；非 IPv4 单播目标也不发送。没有凭据移植和定时计划迁移。
- 后续二维码只进行一次性配对/身份验证，实际 JSON 通过短期认证加密连接传输。凭据迁移需单独版本和显式加密导出，不塞进这个明文设备文件。

例：

```json
{"format":"ltd.aibit.candywake.devices","version":1,"devices":[{"id":"12345678-1234-4234-8234-123456789abc","name":"电脑","macAddress":"02:00:00:00:00:01","wolMode":1,"broadcastAddress":"192.168.1.255","unicastAddress":"192.168.1.10","useUnicast":false,"udpPort":9,"enabled":true,"groupName":"机房","tags":["测试"],"alternateHosts":[]}]}
```

## 0.2 向后兼容扩展

可选根字段 groups、tagNames 是字符串数组，包含空分组与未关联的标签；设备可选 pinned 布尔值。旧 v1 文件缺省时，从设备元数据推导目录；保持原字段及 version=1。Windows 本地配置额外持久化 selectedIds（UUID 数组），仅本地读取有效；导出不会包含它，导入不改变现有选中状态。旧 0.1 读取时能看到设备，但若再保存旧程序会丢失新目录元数据，回滚前应备份。分组/标签名称1–128字符，设备备注最多256字符，目录上限4096项，已有文件异常只读。

Windows 0.7.0: local configuration may contain a localWakePreferences object (split, batchSize, pauseSeconds, suppressPowerWarning). It is never included in exported device files or accepted during import. Missing values use defaults (split off, 20 devices, 30 seconds, warning on); no device fields or interchange version changed.

Windows 0.8.0 additionally stores adapterId and sourceIp only inside localWakePreferences. They are not transferred; receiving devices use their own routing selection.

Windows 0.8.1 localWakePreferences additionally has logLimitMiB (1, 2, 4, 8, or 16; default 8). It is local only.
