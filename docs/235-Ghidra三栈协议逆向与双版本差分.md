# Ghidra 三栈协议逆向与双版本差分

## 1. 结论与证据索引

- 热点分支先清连接记录，再按角色通知设备管理器。双版本的 CarPlay 清理条件都是来报角色匹配 `8`、设备已确认角色 `2`。`007_022_010` 增加了角色 `0` 来报时补报 AAP 角色 `3` 的条件分支。见 §2 的 `devicemanager` 入口及对应指令锚点。
- 控制请求发送失败后，`carplay` 清空当前选择的两个 QString 存储槽，并以 `0xc8`（200 ms）挂单次定时器。`libNmeCarPlay.so` 另有服务对象重新解析路径。控制服务 TXT `id` 的匹配规则、定时器到下一次发送的实际调度及旧口 RST 后的 DNS 缓存变化，需要补导或动态取证。见 §3。
- 会话结束后，`carplay` 的 `SessionFinalized` 动作写内部原因 `3`，经 Idle 守卫和两级映射可投递设备管理器结果 `3`。内部原因 `1` 可映射为设备管理器结果 `5`。屏幕资源借还与会话结束各有入口，230 应以同一会话的传输、会话和 HMI 事件先后定位。见 §4 和 §6。

证据使用 [本轮 summary.json](../out/ghidra/summary.json) 及其指向的双版本逐 ELF JSON。导出批次为 `20261201T174640Z-3368e8c7`，Ghidra 版本为 `12.2`。24/24 条记录均为 `ok`、`issues: []`。逐文件校验 24 份 JSON 的 `export_sha256` 与 ELF SHA-256 字段，并核对反编译状态。两版各 94 个导出函数，共 188 个 `decompile_status: ok`。两版 `devicemanager` 均记录 `analysis_timed_out: true`，同时都完整导出了本轮选中的 12 个函数。因而其已导出函数体可用于逐段复核，全 ELF 调用图及未命中的交叉引用仍受分析覆盖限制。本地复跑 `test_ghidra_tools.py` 共 6 项通过，0 跳过，包含 24 个 ELF 的输入指纹检查。

下文双版本地址均按 **006_012_003 → 007_022_010** 排列。正文只写一个地址时，以 **007_022_010** 为准。表内 VA 为 JSON 的 ELF VA，`FUN_...` 和 `LAB_...` 沿用 Ghidra 原名。两版记录的 ELF 基址均为 `0x0`，Ghidra 基址均为 `0x100000`。例如 `FUN_004cbb24` 的入口 VA 为 `0x3cbb24`，`0xf18c28` 则是函数体内的调用指令。文中“交叉引用”给出引用指令 VA 和字符串 VA。带 `FUN_...` 的入口按 JSON 中的名称检索，功能名取自同函数的日志、导入符号或伪 C 行为。

§2 至 §4 的函数表列出 `body_sha256_equal` 和 `decompiled_c_equal`，附录列出对应函数体的完整指纹。优先按 `summary.json` 的锚点配对。其余引用函数以符号或同一字符串交叉引用及分支行为配对，再直接比较两份导出的字段。73 个锚点归并为 67 对函数，`true/true` 30 对，`false/false` 34 对，`true/false` 1 对，`false/true` 2 对。哈希差异能证明函数体字节有差异。控制流、常量、调用目标或业务行为的差异需另外查看伪 C 和导出指令。

### 输入 ELF SHA-256

| ELF | 006_012_003 输入 SHA-256 | 007_022_010 输入 SHA-256 | 逐 ELF 导出 |
| --- | --- | --- | --- |
| `mdnsd` | `3fed6395661bfaa52f6d45387500098ebcb72d491177c128c14ec3603967cf94` | `a6477302e65a3bbbb32610454a9a9e691bbfbcd7aac9da1687d3175da17fada5` | [006](../out/ghidra/006_012_003/mdnsd.json) · [007](../out/ghidra/007_022_010/mdnsd.json) |
| `libdns_sd.so.1` | `11bbab4b06a9309378562cb69745ebcdbf989070a9e38f1a1ac51b2043d18058` | `22a80c74358be57b82c607a079d5cb1cac7b2baa9cd63aa39cb8503966e649e8` | [006](../out/ghidra/006_012_003/libdns_sd.so.1.json) · [007](../out/ghidra/007_022_010/libdns_sd.so.1.json) |
| `sdip-connman` | `01563df25e7d93032e89719568c00daea7bfd4286311378348b3ae05e025ce01` | `706bea50606722d66800027b92de21b44278d47f1bd119de9e2d357361ab047d` | [006](../out/ghidra/006_012_003/sdip-connman.json) · [007](../out/ghidra/007_022_010/sdip-connman.json) |
| `libNmeCarPlay.so` | `05fd54148f8d2d9e70d9821ba38ae88934b176a56c05be4d9ec0743aee26b95d` | `040efbd11f8223c1d78ab093018ab52e29c6a9277dd4788ebd4429c48e0918c2` | [006](../out/ghidra/006_012_003/libNmeCarPlay.so.json) · [007](../out/ghidra/007_022_010/libNmeCarPlay.so.json) |
| `carplay` | `1653e6f3efc64f27176fcb4a3baf23c0817edc49a54fe8dd936b2ba8dffe3d28` | `40e6fa6e09222add968aa4f6743033c14adb12afaf1501ec20a7a339ad1fec1a` | [006](../out/ghidra/006_012_003/carplay.json) · [007](../out/ghidra/007_022_010/carplay.json) |
| `devicemanager` | `87e85c25461ee17750ad27f58671e82fe3ab617c32ebb224181453834d36ab00` | `d4e44c9af3c99eaae0fb18d4cc470a7cde50bac64e284cc71782d65bcf04f060` | [006](../out/ghidra/006_012_003/devicemanager.json) · [007](../out/ghidra/007_022_010/devicemanager.json) |
| `connmand` | `70125799e4aa908a5129bc8864e98ad1ca739ba80484515b8b62a724a9ebfdf6` | `738ba91cfd0427d6c4cac3ae669f6014bcdc9ae52d2f4af60c1fd00d8ab13c66` | [006](../out/ghidra/006_012_003/connmand.json) · [007](../out/ghidra/007_022_010/connmand.json) |
| `wpa_supplicant` | `ebcbf94ce213005bbd10a2f834d60e9833c28294db85690d2992ead1216d0875` | `658f8f3c62b5965aa3bcae078ba8c43e44c26a6bfe8c323d46c5cc81652bb6fe` | [006](../out/ghidra/006_012_003/wpa_supplicant.json) · [007](../out/ghidra/007_022_010/wpa_supplicant.json) |
| `libconnman.proxy.dbus.so.3.2.3-2` | `c4bb3cec114eb64698776307d184565ccab4cc047e29aaba93282c1394d46a8b` | `c4bb3cec114eb64698776307d184565ccab4cc047e29aaba93282c1394d46a8b` | [006](../out/ghidra/006_012_003/libconnman.proxy.dbus.so.3.2.3-2.json) · [007](../out/ghidra/007_022_010/libconnman.proxy.dbus.so.3.2.3-2.json) |
| `libconnman.stub.dbus.so.3.2.3-2` | `7aea0f793120902fb0b3ca1fc6eb20e60ad619c4e770c95a9f31642715236aa6` | `7aea0f793120902fb0b3ca1fc6eb20e60ad619c4e770c95a9f31642715236aa6` | [006](../out/ghidra/006_012_003/libconnman.stub.dbus.so.3.2.3-2.json) · [007](../out/ghidra/007_022_010/libconnman.stub.dbus.so.3.2.3-2.json) |
| `GeniviBTService` | `51ea2dbe61ae7c1dc2da586e90d6477ea11c27d9bfc199f95cb74130c11b3667` | `e47c53708492a4866d94159e9d74837382dbbe11aa995198cd59514e386dae3c` | [006](../out/ghidra/006_012_003/GeniviBTService.json) · [007](../out/ghidra/007_022_010/GeniviBTService.json) |
| `libbssservice.so` | `7689e17e52c1adcd1263cbd2f83e4df653f0701d5532e7833df3334f8cf38e36` | `0dbcf1c739384606f30e2a8433bab802dda9348995204a3a91306f7d34401768` | [006](../out/ghidra/006_012_003/libbssservice.so.json) · [007](../out/ghidra/007_022_010/libbssservice.so.json) |

## 2. 路径一　Wi-Fi、热点与断连上报

### 无线接口、热点与 D-Bus

1. `wpa_supplicant` 的 nl80211 链路状态处理入口 `FUN_002887e0 @ 0x1887e0` 看到接口 down 时，会检查接口实况、主接口身份及是否由模式切换生成。通过检查才标记接口状态并在 `0x188c8c` 向 `0x167230` 投递事件 `0x1a`。接口 up 分支也有核验，符合条件时投递 `0x19`。交叉引用 `0x188ae0 → 0x20aae8` 为 `nl80211: Interface down`，`0x188b10 → 0x20ab50` 为模式切换过滤日志。nl80211 断开分支 `FUN_00290270 @ 0x190270` 有 userspace SME 和重关联过滤，普通分支把事件 `0xb` 送到同一分发入口 `0x167230`。该入口在 `0x16973c` 调用 `FUN_00261ecc @ 0x161ecc`，后者通过状态、地址和计数检查后记录 BSSID 与 reason（`0x161f88 → 0x1feb28`）。另一路本地主动清理 `FUN_001c41c4 @ 0xc41c4` 在已有对象时清相关状态并记录 `reason=3 locally_generated=1`（格式串引用 `0xc4268 → 0x1d4f38`）。这几组入口都报相同的双版本函数体指纹和伪 C 文本。
2. `connmand` 的 `FUN_001303a0 @ 0x303a0` 关闭 tethering 时逐个清标志，把仍挂接的接口从**传入的**网桥移除，随后在 `0x30560` 直调 `connman_technology_tethering_notify(..., 0)`。通知函数先比对当前状态，实际变更时调用禁用路径 `FUN_001994ec @ 0x994ec`，写回 technology 对象 `+0x29` 再调用 `0x8c090`。禁用路径对计数减一，最后一个使用者离开时清客户端和 `tether` 相关对象。另一个导出入口 `connman_technology_tethering_trigger_event @ 0x8cc00` 可完成挂起应答、撤定时源，再从该状态字节生成布尔型 `net.connman.Technology.Tethering` 的属性变化（`0x8cc94 → 0xcc8c8`，发送调用 `0x8cca0`）。`notify → 0x8c090 → trigger_event` 的中段需补导 `0x8c090` 才能证实。
3. `connmand` 的站点级路径单独处理。日志标识为 `g_supplicant_interface_station_disconnect` 的 `FUN_001456c0 @ 0x456c0` 在 `0x45710` 传入接口 `fi.w1.wpa_supplicant1.Interface` 和方法 `Deauthenticate`。方法名引用为 `0x45708 → 0xc0718`。这是向 supplicant 发起的请求。网络状态入口 `connman_network_set_connected @ 0x544c0` 在 `connected=0` 时依连接阶段分到 `0x522e0` 或 `connman_network_set_error(..., 4)`，状态未变有单独返回。补导点包括 `connmand` 的 supplicant 事件接收、AP 站点信号发射及 `0x544c0` 的上游调用者。当前调用表给出 `0x33028`、`0x48be0`、`0x50344`。两版这些导出函数的实现相同。
4. `libconnman.stub.dbus.so.3.2.3-2` 的 `FUN_0012b120 @ 0x2b120` 取 D-Bus 对象路径、接口和属性部署描述，交给 `0x2ade0` 发送 `PropertyChanged`（`0x2b200 → 0x4e080`）。`FUN_00129360 @ 0x29360` 发送 `TechnologyAdded`，签名 `oa{sv}`（`0x29438 → 0x4e050`）。`libconnman.proxy.dbus.so.3.2.3-2` 的 `FUN_0012e500 @ 0x2e500` 构造相应事件对象，还覆盖 `TechnologyRemoved`、`PeersChanged`、`StaAuthorized`、`StaDeauthorized`、`GroupStarted`。例如 `PropertyChanged` 为 `0x2e570 → 0x673d0`，`StaDeauthorized` 为 `0x2e934 → 0x67440`。两个库各自在双版本输入 SHA-256 完全相同。要闭合到 DM 的订阅链，还需要核对现场消息的对象路径、接口、属性与发送者，并定位 proxy 信号的订阅者。

### br67、角色 0/8 与能力 6

`devicemanager` 的 `P2PProperties::P2PProperties @ 0xe0c210 → 0xe35628` 构造属性表。新版本的 `br67` 和 `BridgeName` 分别由 `0xe3580c → 0x1668c88` 与 `0xe35814 → 0x1668c90` 定位，旧版本 `br67` 为 `0xe0c3f4 → 0x162f3e8`。双版本都可见默认网关 `172.16.222.97`、子网掩码 `255.255.240.0`、地址池 `172.16.222.105` 至 `172.16.222.126`。这些是构造时写入的值。部署时 `br67` 是否创建、绑定哪个接口，以及每轮实际网段和 DHCP 租约，需由台架或实车记录核实。上一节的 `connmand` 网桥参数、`tether` 字符串与这里的 `br67` 分属不同观测点。

- **上报指令 `0xef0560 → 0xf18c28`。** `WifiStationHandler::updateRecord` 的字符串重载入口为 `0xeee920 → 0xf16e30`。其 callers 包含 `extractProperties @ 0xeee1d8 → 0xf166e8` 及 IPv4 字典重载 `0xef1ed0 → 0xf1a508`。后者的直接调用点为 `0xef20dc → 0xf1a714`。函数接到 `State` 属性先保存旧值并写新值。断开路径的 legacy 热点分支在后端可用时按 Wi-Fi MAC 调 `unblockHotspot`（`0xef038c → 0xf1889c`），把能力 `10` 置为断开、移除该能力并更新设备记录。旧状态匹配 `Connected` 或 `Disconnecting` 时才走到这个热点通知调用点。两版都是 `blr x3`，伪 C 为虚表 `+0x258` 的调用，传入记录和角色对象。旁证为 `Notify wifi hotspot device disconnected for:`（旧 `0xef04fc → 0x1641f20`，新 `0xf18a0c → 0x167c418`）。非 legacy 分支另以 `0x28` 通知并移除能力 `9`。热点／非热点状态到达 DM 的上游入口需要沿 `extractProperties` 补导，`+0x258` 的运行时目标需用虚表绑定核实。
- **角色 `0` 与 `8` 的分工。** 同一 `updateRecord` 的热点连上分支可见向角色对象加入 `8`，并建立能力 `10`。在 `007` 的热点通知前，代码对来报对象做角色 `0` 匹配。如果设备已确认角色 `3`，或 `AndroidAutoHandler::getActiveTechnology` 的结果通过后续检查，就把角色 `3` 加入来报对象，再执行上述虚调用（`0xf18bb0 → 0x167c448` 为 `is confirmed. Sending disconnect event`）。`006` 的路径在 legacy 断开分支中、热点虚调用块之后检查角色 `3` 是否确认，符合时单独调用 `AndroidAutoHandler::connStatusAAP`（调用点 `0xef0610`）。角色默认值和完整组合语义仍需补导角色构造及匹配助手。
- **角色 `8` 的 CarPlay 清理。** `MainGlobalCommandInterface::updateDataWifiDisconnected @ 0x1375b78 → 0x13ab36c` 先按收到的角色 `setConnected(..., false)`、更新设备列表。随后检查来报角色 `8` 且 `isConfirmed(record, 2)`。命中才进入 `CarPlay Active` 路径（旧 `0x1375d54 → 0x16a8820`，新 `0x13ab548 → 0x16e4f78`），按全局 ID 和 Technology `2` 检查 iAP 是否打开，已打开时 `closeIAPDevice(..., true)`，再调 `CarPlayHandler::disconnectCarPlay(..., true)`。两版这两个调用点分别为 `0x1375ec8 → 0x13ab6bc` 和 `0x1375f3c → 0x13ab730`。仅角色 `0` 来报且未匹配 `8` 时，仍走更新记录及后续通用通知，绕过该 CarPlay 清理块。`007` 还对匹配 `3` 的来报调用 `addLinkLostFunction(3)`、将 AAP active technology 置 `0` 并提交前端动作 `0x1d`，由 `adding lost for AAP` 和 `Sending TERMINATE_ANDROID_AUTO_CONNECTION` 的同入口引用佐证。当前导出里 `GlobalCommandInterface::updateDataWifiDisconnected @ 0x10e53a8 → 0x1110c10` 的基类实现只记 `Unimplemented base function call`。要把站点虚调用直接连到上述派生实现，仍需核对虚表和实例。
- **手动断开对照中的能力 `6`。** `MainGlobalCommandInterface::updateDataBtDisconnected @ 0x1374474 → 0x13a9be8` 在有 BT 记录且该能力存在、当前已连接的条件下，按入参能力做 `setConnected(false)` 和 `clearURLs()`。锚点 `0x13749a8 → 0x13aa11c` 两版都是从栈取能力入参 `ldr w1,[sp, #0x3c]`。两组实际调用点为 `0x13749b8 / 0x13749c8 → 0x13aa12c / 0x13aa13c`，日志 `Set capability as disconnected and clear URLs` 的引用是 `0x1374988 → 0x16a85a0` 和 `0x13aa0fc → 0x16e4c98`。手动用例传入 `6` 时这段清的是能力 `6`。这里是通用能力清理，`LossReason` 属于另一参数，等于 `3` 时会按 `getUserFunction(cap)` 登记 link lost。后续角色遍历另调用 `isUserDisconnecting`（旧 `0x13751e0`，新 `0x13aa9c0`），其结果写进 `setUserDisconnected`。手动动作的上游调用者及实车实参需单独取证。
- **投屏结束状态检查。** `0x10c5930 → 0x10f0ca4` 位于 `CarPlayHandler::connStatusCarPlay` 的 `Idle` 检查，属于结果接收侧。具体守卫、结果 `3/5` 与角色清理见 §4。Wi-Fi station 通知和投屏结果接收有独立入口。

### SDIP 状态发布

`sdip-connman` 的 `SdiConnectionManagerCommunicator::onActiveConnectionsChanged @ 0x302c0` 比较连接快照，按连接端点与能力归类新增和移除，首条／末条连接才进入相应确认逻辑。首条分支直接调 `addedConnection @ 0x5b768`（调用点 `0x30eac`）。末条分支的 `last connection ... Confirming to DeviceManager` 引用为 `0x310b0 → 0x77548`，在 `0x3119c` 调 `removedConnection @ 0x5b7e8`。另一已知调用者 `FUN_0015b960` 在 `0x5bc50` 调 `DeviceManagerCommunicator::confirmSdipDisconnection @ 0x431e4`。后者归一环回地址别名、查设备，置结果字节 `5` 后在 `0x4331c` 调 `sendConnectionStatus @ 0x42b28`。发送侧先检查 proxy 可用及主连接类型，再组装回调 `FUN_00141eec` 并在 `0x42c0c` 经虚表发布。回调日志能区分 CommonAPI 调用失败、返回错误及成功，成功日志 `Successfully sent connection status for` 的引用为 `0x41f70`。`removedConnection` 到 `0x5b960` 的调度仍需补导。

接收方向的 `DeviceManagerCommunicator::onDeviceDisconnected @ 0x44a2c` 由角色推连接类型、提取地址并构造设备属性，加锁调用 `removeOrUpdate`，返回 `6` 时 `deviceRemoved`，返回 `0` 且还有主连接类型时 `deviceUpdated`。日志 `Disconnecting properties` 的引用为 `0x44b44 → 0x790f0`。这条入口处理 DM 发来的设备变化。

端口管理也有单独入口。caller `updateActiveServices @ 0x2cf08` 在 `0x2d160` 调 `updateServicePortState @ 0x2cb40`。它按状态 `0/1/2` 走不同代理虚调用，传入端口及回调 `FUN_0012bbe0`。回调成功日志把 `0/1/2` 对应到 `CLOSED / NOT_LISTENING / LISTENING`，字符串引用分别在 `0x2bd30 / 0x2bda8 / 0x2bd6c`。这组端口状态是 SDIP 服务端口的记录。与 §3 手机发布的 `_carplay-ctrl._tcp` SRV 端口须通过同轮监听或报文对应。上述七个 `sdip-connman` 入口均为 `true/true`。

### 路径一函数差分

| ELF · 函数 | 006 入口 VA | 007 入口 VA | `body_sha256_equal` | `decompiled_c_equal` |
| --- | --- | --- | --- | --- |
| `wpa_supplicant` · nl80211 接口 up/down | `0x1887e0`<br>`FUN_002887e0` | `0x1887e0`<br>`FUN_002887e0` | `true` | `true` |
| `wpa_supplicant` · nl80211 事件入口 | `0x190270`<br>`FUN_00290270` | `0x190270`<br>`FUN_00290270` | `true` | `true` |
| `wpa_supplicant` · `CTRL-EVENT-DISCONNECTED` | `0x161ecc`<br>`FUN_00261ecc` | `0x161ecc`<br>`FUN_00261ecc` | `true` | `true` |
| `wpa_supplicant` · 主动清理及断开日志 | `0xc41c4`<br>`FUN_001c41c4` | `0xc41c4`<br>`FUN_001c41c4` | `true` | `true` |
| `connmand` · `tech_set_tethering` | `0x303a0`<br>`FUN_001303a0` | `0x303a0`<br>`FUN_001303a0` | `true` | `true` |
| `connmand` · `connman_technology_tethering_notify` | `0x8cd30` | `0x8cd30` | `true` | `true` |
| `connmand` · `__connman_tethering_set_disabled` | `0x994ec`<br>`FUN_001994ec` | `0x994ec`<br>`FUN_001994ec` | `true` | `true` |
| `connmand` · `connman_technology_tethering_trigger_event` | `0x8cc00` | `0x8cc00` | `true` | `true` |
| `connmand` · `g_supplicant_interface_station_disconnect` | `0x456c0`<br>`FUN_001456c0` | `0x456c0`<br>`FUN_001456c0` | `true` | `true` |
| `connmand` · `connman_network_set_connected` | `0x544c0` | `0x544c0` | `true` | `true` |
| `libconnman.proxy.dbus.so.3.2.3-2` · 构造 D-Bus 事件对象 | `0x2e500`<br>`FUN_0012e500` | `0x2e500`<br>`FUN_0012e500` | `true` | `true` |
| `libconnman.stub.dbus.so.3.2.3-2` · PropertyChanged 发送 | `0x2b120`<br>`FUN_0012b120` | `0x2b120`<br>`FUN_0012b120` | `true` | `true` |
| `libconnman.stub.dbus.so.3.2.3-2` · TechnologyAdded 发送 | `0x29360`<br>`FUN_00129360` | `0x29360`<br>`FUN_00129360` | `true` | `true` |
| `devicemanager` · `P2PProperties::P2PProperties` | `0xe0c210` | `0xe35628` | `false` | `false` |
| `devicemanager` · `WifiStationHandler::updateRecord（字符串重载）` | `0xeee920` | `0xf16e30` | `false` | `false` |
| `devicemanager` · WifiStationHandler::updateRecord（IPv4 字典重载） | `0xef1ed0` | `0xf1a508` | `false` | `false` |
| `devicemanager` · `MainGlobalCommandInterface::updateDataWifiDisconnected` | `0x1375b78` | `0x13ab36c` | `false` | `false` |
| `devicemanager` · `GlobalCommandInterface::updateDataWifiDisconnected` | `0x10e53a8` | `0x1110c10` | `false` | `false` |
| `devicemanager` · `MainGlobalCommandInterface::updateDataBtDisconnected` | `0x1374474` | `0x13a9be8` | `false` | `false` |
| `sdip-connman` · `SdiConnectionManagerCommunicator::onActiveConnectionsChanged` | `0x302c0` | `0x302c0` | `true` | `true` |
| `sdip-connman` · `DeviceManagerCommunicator::onDeviceDisconnected` | `0x44a2c` | `0x44a2c` | `true` | `true` |
| `sdip-connman` · `DeviceManagerCommunicator::confirmSdipDisconnection` | `0x431e4` | `0x431e4` | `true` | `true` |
| `sdip-connman` · `DeviceManagerCommunicator::sendConnectionStatus` | `0x42b28` | `0x42b28` | `true` | `true` |
| `sdip-connman` · sendConnectionStatus 的结果回调 | `0x41eec`<br>`FUN_00141eec` | `0x41eec`<br>`FUN_00141eec` | `true` | `true` |
| `sdip-connman` · `SdiConnectionManagerCommunicator::updateServicePortState` | `0x2cb40` | `0x2cb40` | `true` | `true` |
| `sdip-connman` · updateServicePortState 的结果回调 | `0x2bbe0`<br>`FUN_0012bbe0` | `0x2bbe0`<br>`FUN_0012bbe0` | `true` | `true` |

## 3. 路径二　mDNS 缓存、端点选择与旧端口重试

### PTR 发现，SRV/TXT 解析

1. `libNmeCarPlay.so` 的 `_CarPlayControlClientEnsureStarted`（`FUN_001d7660 @ 0xd7660 → FUN_001d7780 @ 0xd7780`）在启动标志未置位时初始化浏览对象、绑定回调 `LAB_001d7940`（新 VA `0xd7940`），把 `_carplay-ctrl._tcp`、`local.` 传给浏览助手。服务类型引用为 `0xd76d0 → 0x1153e0` 和 `0xd77f0 → 0x115500`。`_BonjourBrowser_EnsureStarted`（`0xe8bc0 → 0xe8ce0`）使用共享 DNS-SD 连接，指定接口时用 `if_nametoindex`，未指定时传 index `0`。它在 `0xe8cf8 → 0xe8e18` 调 `DNSServiceBrowse`，传入类型、域及回调（主 browse 回调 VA `0xe8808 → 0xe8928`），还可按标志启停 detail browse。服务类型从创建入口传到浏览器的字段，需经浏览助手 `0xe94ec → 0xe960c` 核对实际写入，当前证据是两个导出端点和明确的导入 API。
2. `libdns_sd.so.1` 的 `DNSServiceBrowse @ 0x4688` 序列化操作 `6`、flags、ifindex、regtype、domain。`DNSServiceResolve @ 0x41e0` 用操作 `7`，带实例名、类型、域。`DNSServiceQueryRecord @ 0x439c` 用操作 `8`，额外写 RR type/class，供单记录查询。`DNSServiceProcessResult @ 0x3960` 检查消息版本（`0x3b40 → 0x6bde`），读 flags、接口索引、错误等头字段，再调用注册的结果处理器。该库这些入口双版本均为 `true/true`。
3. `mdnsd` 的 `handle_browse_request`（`FUN_0013da20 @ 0x3da20`）读取浏览参数并处理非法／等待可用的接口索引（`0x3db44 → 0x59465`）。PTR 回调 `FUN_0013ca60 @ 0x3ca60` 要求 RR type `0x0c`，校验服务指针，将接口、服务实例及增删标志放入 browse 结果（`0x3cadc → 0x58fd9`、`0x3cc08 → 0x59080`）。另一处同名日志由 `FUN_00147994 @ 0x47994` 引用，代码亦按 PTR 解析实例／类型／域。应按各自入口和调用上下文识别日志。
4. `mdnsd` 的 `handle_resolve_request`（`FUN_0013ddc0 @ 0x3ddc0`，`0x3df04 → 0x5964f`）以同一完整服务名建立 RR type `0x21`（SRV）和 `0x10`（TXT）两路查询，并为二者挂 `FUN_0013a7b4 @ 0x3a7b4`。回调把 SRV 放到请求对象 `+0x8f0`，TXT 放 `+0x8e8`。两者齐备后返回完整名、SRV target、两字节端口、TXT 长度和原始 TXT 数据，移除事件按记录指针清相应槽。结果日志 `DNSServiceResolve(%s) RESULT` 引用为 `0x3aa8c → 0x58930`。相应记录由 `GetLargeResourceRecord`（`FUN_00135a54 @ 0x35a54`）读取 RR type/class、TTL、RDLENGTH，检查边界后交 `0x33434` 解码 RDATA（失败日志 `0x35ce0 → 0x57079`）。PTR 定位实例，SRV 给端点，TXT 给附加属性，三路证据可独立核验。
5. TXT 工具入口 `TXTRecordGetItemAtIndex @ 0x223c` 按长度字节迭代，用 `0x3d`（`=`）拆 key/value。`TXTRecordGetValuePtr @ 0x216c` 经 `0x1bbc` 查键后返回指针和长度，键比较的细则需补导助手。`libNmeCarPlay.so` 中已导出的 `TXTRecordGetValuePtr` 调用点 `0xe7294 → 0xe73b4` 所在入口 `0xe7140 → 0xe7260` 明确先比较 `_raop._tcp.`，再读两个键并做 feature 位或 `AppleTV` 检查（新 `0xe7328 → 0x11dad0` 和 `0xe741c → 0x11daf0`）。在控制服务这边，本批能证实 TXT 已从 DNS-SD resolve 返回。控制服务的 `id` 字面键、值转换和 `AvailableDevices` 写入还需追加主浏览回调 `0xe8808 → 0xe8928`、控制浏览回调 `0xd7820 → 0xd7940`、resolve 回调 `0xd6280 → 0xd63a0` 及其后续调用。台架先把 `id` 作为待证的匹配变量。

### 设备匹配、发送、失败回到等待

1. `carplay` 的 `StartConnectionProcess<EstablishConnectionRequest> @ 0x3d4a40 → 0x3d5960` 先把选择对象的 `+0x10/+0x18` 设为 shared-null，然后保存请求中的 `uint16_t uniqueId` 和 BT MAC，目的槽为另一环境对象的 `+6/+8`。例如新 `uniqueId:` 引用 `0x3d5a64 → 0x5b73a0`。`AvailableDevices::findByBtMac @ 0x3c5ba0 → 0x3c6ac0` 由 `0x3c5bfc → 0x5b3560` 和 `0x3c6b1c → 0x5b4dc0` 的签名字串定位。它用 `QString` BT MAC 调 bucket 助手 `0x3c63c0 → 0x3c72e0`。助手计算带 seed 的 `qHash`、定位桶、核对保存的 hash 及 QString 相等。命中时 `findByBtMac` 从节点 `+0x10/+0x18` 复制两个 QString 输出，否则返回 false。新 caller 为 `0x3b1ce0 @ 0x3b1d90`。从 browse 事件写入此表，以及两份 QString 各自的业务字段名，需要继续追写入点和调用者。
2. `libNmeCarPlay.so` 的 `SendConnect` 包装入口 `0xafdcc → 0xafeac` 在锁内按 `0x20` 字节步长遍历条目，对传入字符串做等值查找，匹配后把条目的 `+0x18` 传给控制客户端（新调用 `0xaffe4`）。`SendConnect sending: %s` 引用为 `0xaffc0 → 0x10fec8`。实参为空返回 `0xb`，空条目集合或命中但客户端为空走 `0xd`，遍历无匹配走 `0x76`。这组返回值属于包装层。
3. `_CarPlayControlClientSendCommand @ 0xd6fcc → 0xd70ec` 在队列助手上选服务。它把 `_CarPlayControllerCopyBestService @ 0xd65a8 → 0xd66c8` 作为函数参数传入，从 ActiveServices 候选选取服务，未得到候选时再查 InactiveServices，另有集合读取失败出口。该选择的日志引用新 `0xd690c → 0x115248`，集合内打分细则还需核对辅助键。端点读取 `0xd5b40 → 0xd5c60` 检查 host 槽，取服务端点 `+0x20 / +0x28 / +0x2c` 的 host、16 位 port、interface index。请求入口用 `%s%%%u` 构造带接口索引的地址并将端口交给 HTTP 客户端。请求为 `/ctrl-int/1/connect` 和 `HTTP/1.1`，可见 `Host`、`User-Agent`、`AirPlay-Receiver-Device-ID`。新引用 `0xd726c → 0x1153d8` 是路径格式，`0xd7614 → 0x1153a0` 记录实际选择的 host/port。两版均保留 HTTP 事务返回值和状态处理，事务成功时接受非零的 2xx，非 2xx 的非零状态映射到 `status + 200000`，状态为零走 `-0x1a38`。
4. **库内重新解析。** `_CarPlayControlClientSendCommand` 写回命令错误后，按服务选择返回的 active 字节分流。在 active 分支保留原服务对象并向队列要求调用 `_CarPlayBonjourServiceResolveAddress @ 0xd6840 → 0xd6960`，同支调用浏览助手 `0xe9700 → 0xe9820`。resolve 函数以接口、实例名、类型、域发起 `DNSServiceResolve`（`0xd6924 → 0xd6a44`），成功时释放旧 host、写回同一服务对象的 host、port、ifindex。新 `0xd6cc0 → 0x1152d8` 记录解析回填。非 active 错误分支调用另一组处理函数 `0xd64a0 / 0xd6420 → 0xd65c0 / 0xd6540`。浏览助手的内部操作和解析回调需补导，当前可证实库会**重新请求解析**及成功后换端点。
5. **应用层清选择和定时。** `ConnectivityFsm::onSendConnectResult @ 0x3cac04 → 0x3cbb24` 由 `0x3acca0 → 0x3adbc0` 的调用进入（调用点 `0x3acd7c → 0x3adc9c`）。成功条件是布尔参数非零，调用成功分支助手并返回。失败时记录 `SendConnect() failed, will wait for device to re-appear`（`0x3cada4 → 0x5b4158`、`0x3cbcc4 → 0x5b59b8`），取得选中对象，把 `+0x10`、`+0x18` 两个 Qt 数组指针换成 `shared_null`，释放旧引用。随后创建保存 FSM 指针的定时回调对象，经 `QTimer::singleShotImpl(200, …)` 调度一次。两版失败分支、取第一个选择槽的指令、定时立即数和尾调用逐项如下。

| 体内锚点 | 006 VA 与反汇编 | 007 VA 与反汇编 |
| --- | --- | --- |
| 发送结果判定 | `0x3cad08`，`cbz w21,0x004cad5c` | `0x3cbc28`，`cbz w21,0x004cbc7c` |
| 读第一选择槽 | `0x3cade0`，`ldr x1,[x0, #0x10]` | `0x3cbd00`，`ldr x1,[x0, #0x10]` |
| 定时值 | `0x3cae9c`，`mov w0,#0xc8` | `0x3cbdbc`，`mov w0,#0xc8` |
| 调用 Qt 定时器 | `0x3caeb4`，`b 0x0017e5c0` | `0x3cbdd4`，`b 0x0017eaf0` |

两版可见定时回调 `LAB_004caf20 → LAB_004cbe40` 的引用，入口体尚未导出。单独导出的 `FUN_004e9200 @ 0x3e9200 → FUN_004ea120 @ 0x3ea120` 有 `RetryConnectionRequest` 的类型名引用（`0x3e92b4 → 0x3ea1d4`），构造事件、写入事件参数并交给 FSM 分发助手。`RetryConnectionRequest` 还有未归属函数的程序引用，如 `0x3cee58 → 0x3cfd78` 及 `0x3e8a14 → 0x3e9934`。要闭合“定时器到期 → 重试事件 → 重新选择可用设备 → 再次发送”，需补齐定时回调、事件守卫及发送结果桥接的函数体。现有指令直接钉住的是**失败后单次调度的 200 ms**。包间实际重试间隔还包括队列、发现、解析和连接耗时。库内另有 `_BonjourBrowser_RetryTimerFired` 的目标字符串交叉引用（旧 `0xe9208 → 0x11e098`，新 `0xe9328 → 0x11e1b8`），两版均未归属已识别函数。其定时参数和与应用层调度的关系待补导。

### DNS 缓存和旧口 RST 的证据界限

- `mdnsd` 的接收入口 `FUN_00117cb8 @ 0x17cb8` 在 `0x186ac` 等调用点使用 RR 解码器。代码含同接口及记录条件检查、匹配记录时更新 TTL／时间，亦有冲突记录的 cache-flush 分支（`0x190b8 → 0x4e05f`，`0x193a4 → 0x4e0de`）。`FUN_00116f14 @ 0x16f14` 在缓存记录过期后更新答案计数，符合条件时对最后答案触发 antecedent reconfirm（`0x171c4 → 0x4d7bd`）。`FUN_0010bdec @ 0xbdec` 按记录标志或 RR 类型决定在 `0xbefc` 调 purge 助手 `0xbd60`，或在 `0xbea8` 调 reconfirm 助手 `0x9e3c`（两条日志引用为 `0xbed8 → 0x4ac8f`、`0xbe74 → 0x4acd5`）。这些入口之间的局部调用按各自证据记录。TCP 错误到 daemon purge/reconfirm 的触发关系仍待动态核实。
- 旧口测试需要分别记下 TCP RST、HTTP 客户端返回、库内 resolve 重启、应用层选择清空、DNS 缓存变更及新端口首次 SYN。active 分支可能重新解析同一服务，解析结果仍可能取到当时缓存的旧 SRV。端点已经更新的判据是同一实例、接口和网络代次上的新 SRV/resolve 回填以及随后打向新端口的 SYN。需要用无 mDNS 更新的 RST 对照，判断 RST 自身是否使旧 SRV 失效。具体校准见 §6。

### 路径二函数与字节差分

`mdnsd`、`libdns_sd.so.1` 的整 ELF 指纹不同，表中 browse、resolve、缓存和 TXT 相关函数均为 `true/true`。`carplay` 的 `findByBtMac`、bucket 查找和 `onSendConnectResult` 在新版本入口均移 `+0xf20`，各自大小保持 `344/288/720` 字节，三对都是 `false/false`。匹配、清选择顺序和重试立即数在两份伪 C／指令中一致。`libNmeCarPlay.so` 的端点读取体为 60 字节，`true/false`，两份伪 C 的差异是入口名里的 Ghidra 地址。`SendCommand` 两版均为 1676 字节，`false/false`，端点取读、HTTP 检查及两条错误分支保持同一结构。当前 JSON 给出函数体指纹以及少数锚点指令。逐字节定位需要完整函数体或反汇编导出。

| ELF · 函数 | 006 入口 VA | 007 入口 VA | `body_sha256_equal` | `decompiled_c_equal` |
| --- | --- | --- | --- | --- |
| `libNmeCarPlay.so` · `_CarPlayControlClientEnsureStarted` | `0xd7660`<br>`FUN_001d7660` | `0xd7780`<br>`FUN_001d7780` | `false` | `false` |
| `libNmeCarPlay.so` · `_BonjourBrowser_EnsureStarted` | `0xe8bc0`<br>`FUN_001e8bc0` | `0xe8ce0`<br>`FUN_001e8ce0` | `false` | `false` |
| `libdns_sd.so.1` · `DNSServiceBrowse` | `0x4688` | `0x4688` | `true` | `true` |
| `libdns_sd.so.1` · `DNSServiceResolve` | `0x41e0` | `0x41e0` | `true` | `true` |
| `libdns_sd.so.1` · `DNSServiceQueryRecord` | `0x439c` | `0x439c` | `true` | `true` |
| `libdns_sd.so.1` · `DNSServiceProcessResult` | `0x3960` | `0x3960` | `true` | `true` |
| `libdns_sd.so.1` · `TXTRecordGetItemAtIndex` | `0x223c` | `0x223c` | `true` | `true` |
| `libdns_sd.so.1` · `TXTRecordGetValuePtr` | `0x216c` | `0x216c` | `true` | `true` |
| `mdnsd` · `handle_browse_request` | `0x3da20`<br>`FUN_0013da20` | `0x3da20`<br>`FUN_0013da20` | `true` | `true` |
| `mdnsd` · FoundInstance（IPC browse） | `0x3ca60`<br>`FUN_0013ca60` | `0x3ca60`<br>`FUN_0013ca60` | `true` | `true` |
| `mdnsd` · `FoundInstance（日志的另一处引用）` | `0x47994`<br>`FUN_00147994` | `0x47994`<br>`FUN_00147994` | `true` | `true` |
| `mdnsd` · `handle_resolve_request` | `0x3ddc0`<br>`FUN_0013ddc0` | `0x3ddc0`<br>`FUN_0013ddc0` | `true` | `true` |
| `mdnsd` · DNSServiceResolve 结果组装 | `0x3a7b4`<br>`FUN_0013a7b4` | `0x3a7b4`<br>`FUN_0013a7b4` | `true` | `true` |
| `mdnsd` · `GetLargeResourceRecord` | `0x35a54`<br>`FUN_00135a54` | `0x35a54`<br>`FUN_00135a54` | `true` | `true` |
| `mdnsd` · mDNSCoreReceive 含 response/cache-flush 处理 | `0x17cb8`<br>`FUN_00117cb8` | `0x17cb8`<br>`FUN_00117cb8` | `true` | `true` |
| `mdnsd` · 缓存过期、CacheRecordRmv | `0x16f14`<br>`FUN_00116f14` | `0x16f14`<br>`FUN_00116f14` | `true` | `true` |
| `mdnsd` · `PurgeorReconfirmCacheRecord` | `0xbdec`<br>`FUN_0010bdec` | `0xbdec`<br>`FUN_0010bdec` | `true` | `true` |
| `libNmeCarPlay.so` · `_CarPlayBonjourServiceResolveAddress` | `0xd6840`<br>`FUN_001d6840` | `0xd6960`<br>`FUN_001d6960` | `false` | `false` |
| `libNmeCarPlay.so` · _raop._tcp. TXT 分支 | `0xe7140`<br>`FUN_001e7140` | `0xe7260`<br>`FUN_001e7260` | `false` | `false` |
| `libNmeCarPlay.so` · `SendConnect` | `0xafdcc`<br>`FUN_001afdcc` | `0xafeac`<br>`FUN_001afeac` | `false` | `false` |
| `libNmeCarPlay.so` · `_CarPlayControllerCopyBestService` | `0xd65a8`<br>`FUN_001d65a8` | `0xd66c8`<br>`FUN_001d66c8` | `false` | `false` |
| `libNmeCarPlay.so` · 读取 host/port/ifindex | `0xd5b40`<br>`FUN_001d5b40` | `0xd5c60`<br>`FUN_001d5c60` | `true` | `false` |
| `libNmeCarPlay.so` · `_CarPlayControlClientSendCommand` | `0xd6fcc`<br>`FUN_001d6fcc` | `0xd70ec`<br>`FUN_001d70ec` | `false` | `false` |
| `carplay` · `StartConnectionProcess<EstablishConnectionRequest>` | `0x3d4a40`<br>`FUN_004d4a40` | `0x3d5960`<br>`FUN_004d5960` | `false` | `false` |
| `carplay` · `AvailableDevices::findByBtMac` | `0x3c5ba0`<br>`FUN_004c5ba0` | `0x3c6ac0`<br>`FUN_004c6ac0` | `false` | `false` |
| `carplay` · qHash 桶查找 | `0x3c63c0`<br>`FUN_004c63c0` | `0x3c72e0`<br>`FUN_004c72e0` | `false` | `false` |
| `carplay` · `ConnectivityFsm::onSendConnectResult` | `0x3cac04`<br>`FUN_004cac04` | `0x3cbb24`<br>`FUN_004cbb24` | `false` | `false` |
| `carplay` · RetryConnectionRequest 构造与分发 | `0x3e9200`<br>`FUN_004e9200` | `0x3ea120`<br>`FUN_004ea120` | `false` | `false` |

## 4. 路径三　异常结束回调、结果投递与资源借还

### 传输错误与 AirPlay 回调

- **读失败和 EOF。** `libNmeCarPlay.so` 的两个读助手 `0xc1e04 → 0xc1f04` 与 `0xc1f08 → 0xc2008` 调 `read()`，读到零均返回 `-0x1a61`，`errno == 4` 时重读，其他非零 errno 向上返回。AArch64 锚点分别为 `0xc1e64 → 0xc1f64`、`0xc1f50 → 0xc2050`。屏幕处理 `AirPlayReceiverSessionScreen_ProcessFrames @ 0x98b20 → 0x98c00` 的 `recv` 调用点为 `0x98f68 → 0x99048`，`recv() < 1` 读 errno 后跳结束处理。屏幕帧读取的间接调用也检查 `-0x1a61`，其中一处将该值变为 `0` 后结束，另一处按错误返回。由 `_AirPlayReceiverSessionScreen_ProcessFrame` 等日志引用定位（新 `0x99264 → 0x10c840`）。判读 230 时需要将读发生在哪条连接、远端首个 FIN/RST 和实际屏幕状态分开取证。
- **HTTP 客户端清理。** `_HTTPClientRunStateMachine @ 0xbacac → 0xbadac` 的连接／收尾错误分支调用 `_HTTPClientErrorHandler @ 0xbaa4c → 0xbab4c`，新调用点包括 `0xbb298` 和 `0xbb3dc`。错误处理把状态设为 `9`，清相关连接与事件对象，将错误写入排队请求并调用其回调。错误日志交叉引用为 `0xbabb4 → 0x111a58` 和 `0xbacb4 → 0x111b78`（均为 `_HTTPClientErrorHandler`）。**`HTTPConnectionDetach` 需下一轮追加入口。** `libNmeCarPlay.so` 的 `targets[session_transport_end].strings` 在两版各命中一次。旧版为 `0xec398 → 0x11e270`，新版为 `0xec4b8 → 0x11e390`，都是 `PARAM` 引用且 `function_entry_va: null`。当前可定位这两个引用指令，所属函数、伪 C 和调用边有待补导，两个函数级差分字段均无可比数据。下一轮从这两个指令向上识别入口，再核对服务端连接关闭／析构、会话 detach、finalize 与回调注册。
- **失败回调两层。** `AirPlayServerSessionFailed` 日志指向 `FUN_001a1720 @ 0xa1720 → FUN_001a1800 @ 0xa1800`，引用 `0xa1788 → 0x10e2f8` 与 `0xa1868 → 0x10e418`。包装函数在上下文存在时，经回调对象虚表 `+8` 分发。入参错误 `0x62` 被映射为 `0x42`，其他值映射为 `0xc`。`OnSessionFailed @ 0x225e0` 则在对象 `+0x140` 已安装回调时，调用回调首槽并传 `param_3`，旁证为 `OnSessionFailed`、`SessionFailed() callback enter/leave`（新 `0x22630 → 0xfc1b0`、`0x22674 → 0xfc1c0`、`0x226c4 → 0xfc1e0`）。后者双版伪 C 文本相同、函数体哈希不同。两层之间的注册关系、哪个断开入口触发回调以及它与 `SessionFinalized` 的顺序，需要追加虚表/委托绑定和事件发布者后确定。
- **主动断开对照。** 同库 `FUN_00125fcc @ 0x25fcc` 有 `Disconnect` 日志、会话指针检查、锁与下游调用。新 `0x261d0 → 0xfcfa0` 为 `Disconnect() session is null`。它可用来打点区分主动请求和传输层自行报错。将 `HTTPConnectionDetach` 归给此函数需要额外证据。

### SessionFinalized、Idle 与结果 3/5

1. **活动设备记录。** §3 的 `StartConnectionProcess` 保存 `uniqueId` 和 BT MAC。退出时用同一个设备 ID 关联两进程日志。`carplay` 的 `SetDisconnectReason<SessionFinalized> @ 0x3d45c0 → 0x3d54e0` 将常量 `3` 交给 `ConnectivityFsm::setDisconnectReason @ 0x3c75c0 → 0x3c84e0`（新调用 `0x3d557c`）。setter 写入环境的内部 DisconnectReason 字段。事件动作签名交叉引用为 `0x3d45d8 → 0x5b50a0` 与 `0x3d54f8 → 0x5b6900`。
2. **上报守卫。** `Idle::onEntry<SessionFinalized> @ 0x3d5140 → 0x3d6060` 校验事件类型，先调用守卫 `0x3c7260 → 0x3c8180`（新 `0x3d6140`，随后 `0x3d6144` 为 `tst w0,#0xff`）。守卫失败直接退出。通过时先执行辅助动作，记录 `A connection was active (or was being established), report state to DM`（新 `0x3d61d0 → 0x5b7440`），再直调 `reportDisconnectReasonToDm`（`0x3d52dc → 0x3d61fc`），随后执行准备下次连接的辅助函数。守卫读取的具体字段和准备动作需要补导这两个分支的 callee。
3. **两级映射。** `reportDisconnectReasonToDm @ 0x3c7690 → 0x3c85b0` 读内部原因，计算 ConnectivityManager 状态，再调用转发助手 `0x3c72c8 → 0x3c81e8`，伪 C 对尾调参数的恢复有限。`ConnectivityManager::setConnectionStatus @ 0x3b7880 → 0x3b87a0` 接状态及 `uint16_t deviceId`，构造 role `2` 与结果字节，经 proxy 对象虚表 `+8` 投递，实际虚调用点 `0x3b7a6c → 0x3b898c`。新 `connectionStatus:`、`deviceId:` 引用为 `0x3b8834 → 0x5afd70`、`0x3b88a8 → 0x5afd88`。两段导出的映射如下。把转发助手、proxy 实例和 DM 接收者连成直接调用链，需追加入口或按 IPC 实参对照。

| 内部 DisconnectReason | `reportDisconnectReasonToDm` 选择的状态 | `setConnectionStatus` 置入的 DM Results |
| --- | --- | --- |
| `1` | `1` | `5` |
| `0`、`2`、`3`（含此处 SessionFinalized） | `2` | `3` |
| 其他原因，记录 `Unknown reason` | `2` | `3` |
| 若直接收到上述以外的 ConnectivityManager 状态 | — | 结果字节保持默认 `0` |

4. **DM 接收。** `GlobalSequencer::connectionStatus @ 0x11a888c → 0x11d3ebc` 查全局记录。role `2` 的非 OK 分支在 `0x11a9434 → 0x11d4a64` 直调 `CarPlayHandler::connStatusCarPlay(record, false, results, role)`，附近 `connectionResult not OK` 引用为新 `0x11d49b0 → 0x16c1cd8`。role `2` 的成功路径另有 `true` 调用点。设备 ID、角色、Results 及 CommonAPI 回执应逐项关联。
5. **`0x10c5930 → 0x10f0ca4` 的状态分支。** `CarPlayHandler::connStatusCarPlay @ 0x10c48f4 → 0x10efc68` 刷新设备记录，先检查有效全局 ID 和内部标记。失败状态下，`+0x3c` 未置位且结果是 `3` 或 `5` 时，读取 `GlobalSequencer::getGlobalState()` 并比对 `Idle`。比对锚点处于准备比较参数的指令上，`Idle` 引用是 `0x10c5938 → 0x1674ad0` 和 `0x10f0cac → 0x16b0338`。命中 `Idle` 后，附加谓词为真时走前端动作 `0x1c`，其中结果 `3` 会先登记 role `2` 的 link lost 并更新记录。该 `Idle` 分支随后调用 `disconnectCarPlayRoles` 并传 LossReason `1`（`0x10c5af4 → 0x10f0e68`），另有条件变化通知。已处于断开处理的分支会写 `LastCarplayActiveID`，根据队列和全局状态收尾。`Results=3` 且记录仍连接 role `2` 时另加 link lost 后调回执助手，`5` 也可调相同回执助手。函数内还出现 `TaskManager::startTimedTask(..., 200, 1)`，例如 `0x10c5374 → 0x10f06e8`，这是投屏状态处理的定时任务，§3 的连接重试则由 Qt 定时器安排。
6. **实质版本差异。** `connStatusCarPlay` 函数体从 6096 字节到 5928 字节。旧版失败处理中的 `disableDevice` 分支在 `0x10c5f10` 可见 `WifiBackend::setCarplayWacpProperty(false)`。新版本对应分支仍调用 `disableDevice`，这一入口内已无该直接调用。其他入口是否设置 WACP 和对 204/230 的实际影响待验证。§2 的 SDIP 自身也能投递 `Results=5`。要定位某条 `5` 的生产者，应查接口、角色、deviceId 和发送进程。

### Main screen / Main Audio 与 Bluetooth 清理

- `libNmeCarPlay.so` 的 `ChangeModes @ 0x26730` 分别取模式对象的 `int[0]` 和 `int[0x44]` 对应 Main screen、Main Audio。值 `1` 走 take 日志（带 take/borrow constraint），值 `3` 走 borrow 日志（带 unborrow constraint）。两版借屏引用指令同为 `0x26998`，字符串 VA `0xfcf50 → 0xfd070`。借音引用指令同为 `0x268dc`，字符串 VA `0xfcfe0 → 0xfd100`。函数在 accessory info 可用时先更新模式，再在持锁下取当前会话，有会话时调下游（新 `0xa7284`，调用点 `0x267e0`）。无 accessory info 返回 `0xd`，无会话的可见分支仍可返回 `0`。同库转移类型格式化函数 `FUN_00154360 @ 0x54360` 将 `1/2/3/4` 映射为 `TAKE/UNTAKE/BORROW/UNBORROW`，新 `0x543f4 → 0x1012a0` 是 UNBORROW。资源实际归还以及 owner 变化要核对模式命令与接收方，`ChangeModes` 返回值只覆盖该函数的执行结果。
- `carplay` 的 `displayOnOffStateChangedImpl @ 0x38aad0 → 0x38b9f0` 在 Display Off 路径发模式动作并置 `+0x8e`，Display On 路径会看借用标记和弹窗，可能等待弹窗关闭（新 `0x38bc84 → 0x5ab780`）。`onSessionStarted @ 0x38b70c → 0x38c62c` 发现活动弹窗时置 `+0x8c` 抑制初次 UNBORROW（新 `0x38c8e4 → 0x5ab9c0`）。`requestNativeScreen @ 0x38c920 → 0x38d848` 有 BORROW 以 TAKE 结束后抑制下一次 UNBORROW 的分支（新 `0x38df64 → 0x5abcb0`）。消费这次抑制时清 `+0x8c`，显示关闭时另有延后 NOTIFICATION_DONE 的分支（新 `0x38e3a4 → 0x5abbc8`）。两版均可见上述分支。HMI 命令枚举与 Nme 转移类型分别按本层解释。
- `AudioHandler::onSessionFinalized @ 0x211000 → 0x211de0` 检查 `+0x48` 延迟清理标志，置位时执行 teardown 助手，再清标志。新调用点 `0x211e9c` 指向 `0x2118a0`，日志引用 `0x211e74 → 0x56a508`。Main Audio 的归还请求和延迟清理的完成需要各自的证据。
- `GeniviBTService` 的 `CBtStackModule::resetAdapter @ 0x9b460 → 0x9bb88` 先 detach 当前线程并视入参等待响应。收到响应时记 no reset required，进入重置分支时请求断电，读到 Powered 为 false 才 `nanosleep(2 s)` 并请求上电。新 `0x9bd20 → 0x2026e8` 为 `Response received no reset required`。此处 2 s 属适配器复位等待。
- `libbssservice.so` 的 `callback_rfcomm @ 0xb3a80` 在 FBUS 已打开的条件下，事件 `2` 记录断链（`0xb3b4c → 0x2c0d8f`），在 `0xb3b5c` 调 `fbus_handleDisconnect.isra.0` 后清连接标记。`BCM_RFCOMM_disconnect @ 0x174394` 按状态 `2` 走 `CMGR_RemoveDataLink` 与注销处理器并发本地回调，状态 `3/5` 走 `RF_CloseChannel`（新 `0x1744fc`）。可见 callers 是 SPPCRD、BTHS 和 HSPGW 三条入口。OBEX 的 `BtClientCallBack @ 0x196cf4` 和 `BtServCallBack @ 0x1973c0` 各有事件 `4` 的 Closed 分支。客户端可能在限定条件下另开 RFCOMM 通道，收尾时调 `BtDisconnectClientLink`（日志 `0x196e50 → 0x3093c8`）。服务端在状态大于 `1` 时复位状态并调用 `OBPROT_Disconnected`（`0x1975e0 → 0x3095ed`）。这些是可观察的 Classic BT 清理点。需要用连接句柄、RFCOMM 通道、服务类别和设备关联，确认一条 BT 事件是否属于 230 对应的 iAP2 会话。BT 复位和 OBEX/FBUS 断开到 AirPlay 结束的跨服务调用关系仍待证。

### 路径三函数差分

| ELF · 函数 | 006 入口 VA | 007 入口 VA | `body_sha256_equal` | `decompiled_c_equal` |
| --- | --- | --- | --- | --- |
| `libNmeCarPlay.so` · 累计读助手 | `0xc1e04`<br>`FUN_001c1e04` | `0xc1f04`<br>`FUN_001c1f04` | `false` | `false` |
| `libNmeCarPlay.so` · 单次成功读助手 | `0xc1f08`<br>`FUN_001c1f08` | `0xc2008`<br>`FUN_001c2008` | `false` | `false` |
| `libNmeCarPlay.so` · `AirPlayReceiverSessionScreen_ProcessFrames` | `0x98b20`<br>`FUN_00198b20` | `0x98c00`<br>`FUN_00198c00` | `false` | `false` |
| `libNmeCarPlay.so` · `_HTTPClientRunStateMachine` | `0xbacac`<br>`FUN_001bacac` | `0xbadac`<br>`FUN_001badac` | `false` | `false` |
| `libNmeCarPlay.so` · `_HTTPClientErrorHandler` | `0xbaa4c`<br>`FUN_001baa4c` | `0xbab4c`<br>`FUN_001bab4c` | `false` | `false` |
| `libNmeCarPlay.so` · `AirPlayServerSessionFailed` | `0xa1720`<br>`FUN_001a1720` | `0xa1800`<br>`FUN_001a1800` | `false` | `false` |
| `libNmeCarPlay.so` · `OnSessionFailed` | `0x225e0`<br>`FUN_001225e0` | `0x225e0`<br>`FUN_001225e0` | `false` | `true` |
| `libNmeCarPlay.so` · `Disconnect` | `0x25fcc`<br>`FUN_00125fcc` | `0x25fcc`<br>`FUN_00125fcc` | `false` | `false` |
| `libNmeCarPlay.so` · `ChangeModes` | `0x26730`<br>`FUN_00126730` | `0x26730`<br>`FUN_00126730` | `false` | `false` |
| `libNmeCarPlay.so` · 资源转移类型格式化 | `0x54360`<br>`FUN_00154360` | `0x54360`<br>`FUN_00154360` | `false` | `false` |
| `carplay` · `SetDisconnectReason<SessionFinalized>` | `0x3d45c0`<br>`FUN_004d45c0` | `0x3d54e0`<br>`FUN_004d54e0` | `false` | `false` |
| `carplay` · `ConnectivityFsm::setDisconnectReason` | `0x3c75c0`<br>`FUN_004c75c0` | `0x3c84e0`<br>`FUN_004c84e0` | `false` | `false` |
| `carplay` · `Idle::onEntry<SessionFinalized>` | `0x3d5140`<br>`FUN_004d5140` | `0x3d6060`<br>`FUN_004d6060` | `false` | `false` |
| `carplay` · `ConnectivityFsm::reportDisconnectReasonToDm` | `0x3c7690`<br>`FUN_004c7690` | `0x3c85b0`<br>`FUN_004c85b0` | `false` | `false` |
| `carplay` · `ConnectivityManager::setConnectionStatus` | `0x3b7880`<br>`FUN_004b7880` | `0x3b87a0`<br>`FUN_004b87a0` | `false` | `false` |
| `devicemanager` · `GlobalSequencer::connectionStatus` | `0x11a888c` | `0x11d3ebc` | `false` | `false` |
| `devicemanager` · `CarPlayHandler::connStatusCarPlay` | `0x10c48f4` | `0x10efc68` | `false` | `false` |
| `carplay` · `CarPlayManagerService::displayOnOffStateChangedImpl` | `0x38aad0`<br>`FUN_0048aad0` | `0x38b9f0`<br>`FUN_0048b9f0` | `false` | `false` |
| `carplay` · `CarPlayManagerService::onSessionStarted` | `0x38b70c`<br>`FUN_0048b70c` | `0x38c62c`<br>`FUN_0048c62c` | `false` | `false` |
| `carplay` · `CarPlayManagerService::requestNativeScreen` | `0x38c920`<br>`FUN_0048c920` | `0x38d848`<br>`FUN_0048d848` | `false` | `false` |
| `carplay` · `AudioHandler::onSessionFinalized` | `0x211000`<br>`FUN_00311000` | `0x211de0`<br>`FUN_00311de0` | `false` | `false` |
| `GeniviBTService` · `CBtStackModule::resetAdapter` | `0x9b460` | `0x9bb88` | `false` | `false` |
| `libbssservice.so` · `callback_rfcomm` | `0xb3a80` | `0xb3a80` | `false` | `false` |
| `libbssservice.so` · `BCM_RFCOMM_disconnect` | `0x174394` | `0x174394` | `false` | `false` |
| `libbssservice.so` · `BtClientCallBack` | `0x196cf4` | `0x196cf4` | `false` | `true` |
| `libbssservice.so` · `BtServCallBack` | `0x1973c0` | `0x1973c0` | `false` | `true` |

## 5. Ghidra 反编译实证与待动态/实车核实边界

### Ghidra 反编译实证

| 可复核事实 | 证据入口 |
| --- | --- |
| 热点停用有移网桥、改 tethering 状态和发布属性的实现。站点断开与 technology 状态有各自入口。 | §2，`connmand` 的 `0x303a0 / 0x8cd30 / 0x8cc00 / 0x544c0` 与 ConnMan D-Bus 库 |
| 热点离场更新 Wi-Fi 记录并可发角色通知。CarPlay 清理有角色 `8` 和确认角色 `2` 的守卫。BT 清理按传入能力清 URL。 | §2，`devicemanager` 的 `0xf16e30 / 0x13ab36c / 0x13a9be8` |
| DNS-SD browse 处理 PTR，resolve 合并 SRV/TXT。发送端按选定端点构造控制请求。失败存在库内重新解析与应用层 200 ms 单次调度。 | §3，`mdnsd` 的 `0x3ca60 / 0x3a7b4`，`libNmeCarPlay.so` 的 `0xd70ec / 0xd6960`，`carplay` 的 `0x3cbb24` |
| 活动或建连中的会话退出有状态守卫、两级结果映射与 DM 处理。HMI 有对弹窗、显示状态和借还顺序的分支。 | §4，`carplay` 的 `0x3d54e0 / 0x3d6060 / 0x3c85b0 / 0x3b87a0` 与 `0x38b9f0 / 0x38c62c / 0x38d848` |

### 待动态/实车核实边界

| 待闭合的边 | 需下一轮追加入口或采集项 |
| --- | --- |
| supplicant／ConnMan 属性或站点事件到 Wi-Fi 设备离场回调，及 SDIP 末连接确认调度 | `wpa_supplicant` 的事件分发 `0x167230`，`connmand` 的 `0x8c090` 与信号发送/接收，`devicemanager` 的 `extractProperties`、`+0x258` 虚调用绑定，`sdip-connman` 的 `0x5b960` 及其调度。同步采 D-Bus 接口、对象路径、station 身份、角色和先后顺序。 |
| 控制服务 TXT `id` 到设备表，以及旧 SRV 的保留和替换 | 补导 `libNmeCarPlay.so` 的控制 browse 回调、resolve 回调、失败分支 `0xe9700 → 0xe9820` 与 `carplay` 的写表动作。采 TXT 原始字节、解析后的匹配键、SRV TTL/flush、所选 ifindex 及两次控制端点。 |
| 发送结束到 200 ms 回调和下一次真正发起连接 | 补导 `carplay` 的定时回调 ELF VA `0x3caf20 → 0x3cbe40`、`RetryConnectionRequest` 接收动作、`0x3acca0 → 0x3adbc0` 和 `libNmeCarPlay.so` 的错误回调转接。记录定时器创建、到期、FSM 守卫和 SYN 的独立时刻。 |
| `HTTPConnectionDetach`、空口关闭到失败回调、`SessionFinalized`、资源归还 | 从 `0xec398 → 0xec4b8` 两个引用点识别 `HTTPConnectionDetach` 所属函数，追加 AirPlay 服务端连接生命周期、失败与结束回调注册/派发、`ChangeModes` 下游及 audio teardown。核对同一会话的 TCP 四元组、错误值、回调参数与 HMI owner。 |
| `carplay` 到 `devicemanager` 的实际结果交付，BT 清理与投屏结束关联 | 补导转发助手 `0x3c72c8 → 0x3c81e8`、CommonAPI 接收入口和 BT 上游处置。分别采发送实参、回执、DM 入口及蓝牙连接句柄／通道，再用同一设备和会话关联。 |

## 6. 对 204 / R3 与 230 的排查意义

### 204 / R3　返车零控制邀请

把返车后的第一处缺失事件定位到下列观测顺序。先核对网络代次、可达地址和方向覆盖，再对同一设备比较 **收到 PTR → 得到 SRV/TXT → 设备匹配 → 选定 host/port → 车端 SYN → 控制邀请**。如果连旧口 SYN 都未出现，优先检查状态回调是否到站点记录、服务是否进入可用表、`findByBtMac` 是否命中和发送是否实际被调用。发送失败后的定时器路径要有失败结果才进入。若已有旧口 SYN/RST，则进入重新解析与重选路径，确认下一次是发往原端口还是更新后的端口。以上诊断分界分别由 §2 的热点上报、§3 的查询与发送入口支持。

对同一配对记录做一次角色状态对照。区分锁车网络退场、手动断开及正常保持配对三个条件。对齐 `br67`／站点变化、`State` 旧新值、角色 `0/8`、角色 `2` 的确认状态、能力 `6/10` 与结果接收。用 §2、§4 的日志和入口定位哪个清理有机会走到，以及 `LastCarplayActiveID` 是否更新。要判定它影响下次返车，还需在返车一轮里看到该记录进入发送决策。

### 230　收到邀请后短时退屏

以同一控制邀请及随后建立的 AirPlay 会话为锚点。分别记录邀请响应、首个媒体读写／出画、首个 FIN/RST 或读错误、`OnSessionFailed`、`SessionFinalized`、`Results=3/5`、屏幕和音频资源动作。若先有同一会话的传输错误，再有 finalize 和资源收尾，优先核对 §4 的传输与结束路径。若控制与媒体继续而屏幕先切走，优先对照 `Display Off`、弹窗、`BORROW → TAKE` 和被抑制的 UNBORROW。若 BT 事件先出现，先用 HCI 连接句柄、RFCOMM 通道和 iAP2 会话绑定确认归属。结果 `3/5` 用于定位投递分支。归因还需要最早的触发事件和同轮关联。

### L3 虚拟无线与 mDNS 台架校准

| 对照 | 台架参数与观测 | 判据 |
| --- | --- | --- |
| 无线状态与网桥 | 用 §2 的 `br67`、网关、掩码及地址池作为镜像默认起点。将网桥 link up/down、站点离场、D-Bus 属性发布、DHCP/可达更新各做成独立可定时的动作。固定同一已配对设备，分别跑角色 `0`、角色 `8` 且角色 `2` 已确认、角色 `8` 且未确认的用例。 | 同轮日志能定位 `State` 旧新值、通知实参和 iAP/CarPlay 清理是否进入。L3 环境可验证可达性和 IP 层对照，真实 nl80211／CommonAPI 路径需在有对应组件的环境验证。 |
| TXT `id` 候选匹配键 | 固定实例名、SRV target/port、接口和同一个配对身份，先用同设备成功样本的原始 TXT 作为基线。逐轮只改 `id` 的值、大小写/分隔符、缺失与重复字段。再固定 `id`，单独改实例名或 ifindex。一并记录原始 BT MAC、匹配实参及 map 的输出。 | 检查 resolve 回调后的候选对象和 `findByBtMac` 命中是否随单个字段变化。取得调用者或同轮观测后再固定归一化规则。 |
| 200 ms 计时 | 按 §3 以失败回调时刻为零点，固定 Qt 单次定时参数为 `0xc8`（200 ms）。分别记录 timer schedule、timer fired、匹配、resolve、首个 SYN。将新服务可见时刻分别放在定时器前、附近和之后，按相同条件重复。 | 核对每次失败到单次调度的参数和实际到期偏差，并分别量化到期至发送的额外延迟。另记 §4 的 DM `startTimedTask(..., 200, 1)`。 |
| 旧端口 RST 与缓存刷新 | 同一实例先通告旧口，确认其进入 resolve 缓存。接着只拒绝旧口连接并保持 DNS-SD 记录不变。将 SYN 被 RST 拒绝和已建连后收到 RST 作为独立用例。再分别做新 SRV、带 cache-flush 的替换、TTL=0 移除后再发布、以及自然过期的对照。记录 SRV ＋ TXT 的实例名、时钟、接口、TTL、回复标志和回填字段。另用超时无 RST 做对照。 | 以应用实际选择与车端下一次 SYN 的目的端口为准。捕获连接失败、重新查询、缓存旧值或新值及分支顺序。只有“无 DNS 更新的 RST”一组能检验 RST 自身是否触发旧记录失效。 |
| 230 的传输与资源对照 | 固定同一次邀请参数，分轮比较正常会话、已建连传输关闭、会话继续但弹窗或显示改变。记录 HTTP/RTSP 响应、EOF/errno、结果 `3/5` 和 Main screen/Main Audio transfer type、约束、owner 及归还确认。 | 在同一会话上定位最先变化的层，并能解释 HMI 资源动作和会话是否仍活动。用日志或实际画面确认出屏/退屏时刻。 |

用同一尝试 ID、配对设备的全局 ID、接口索引和 TCP 四元组把 APP 与双向 PCAP 对齐。HCI 再用连接句柄和 RFCOMM 通道关联。至少选两个跨采集源的语义锚点校核时钟差，保留包号和日志行号。相邻时间只用于缩小候选。单播覆盖不足时，把“零邀请”和“未见 SYN”留在该采集窗口的可见范围内。

## 附录　函数体 SHA-256

下方完整指纹对应 §2 至 §4 所引函数。每个小节第一列为版本和 ELF VA，第二列为 `body_sha256`。指纹相同的函数仍保留两条版本记录，便于逐文件检索。

<details>
<summary>mdnsd</summary>

```text
006  0x3da20     ccf4c20bf653ef6f9ad6a424336964e52a78a032031a6cc1d1e1f921081c34fc
007  0x3da20     ccf4c20bf653ef6f9ad6a424336964e52a78a032031a6cc1d1e1f921081c34fc
006  0x3ca60     90d340a4ea15f4c9f2b858c317f02cc98bb5636db3e26a4faac2afd710c5cf0d
007  0x3ca60     90d340a4ea15f4c9f2b858c317f02cc98bb5636db3e26a4faac2afd710c5cf0d
006  0x47994     66f4bf72e9d2c17c592a2d1e3228f67eef5209e5c5ce409f90f6765675bc9d89
007  0x47994     66f4bf72e9d2c17c592a2d1e3228f67eef5209e5c5ce409f90f6765675bc9d89
006  0x3ddc0     f771b07ac40d838e8a1990e178ef4096c955e4a9092e78690c184b96fa67fbb3
007  0x3ddc0     f771b07ac40d838e8a1990e178ef4096c955e4a9092e78690c184b96fa67fbb3
006  0x3a7b4     4a8f546a7f59381696048526a2031f8c88789b80ce641c1094b0f2cc94a0a1f0
007  0x3a7b4     4a8f546a7f59381696048526a2031f8c88789b80ce641c1094b0f2cc94a0a1f0
006  0x35a54     5d182f47fa6fa020d856afab881dfb5740c756da6332d0209d4a2d321b25579e
007  0x35a54     5d182f47fa6fa020d856afab881dfb5740c756da6332d0209d4a2d321b25579e
006  0x17cb8     3810f7412d64f366db8fb721867681469b7b386814d0ea955f4ddadbff6439d8
007  0x17cb8     3810f7412d64f366db8fb721867681469b7b386814d0ea955f4ddadbff6439d8
006  0x16f14     1d5dee94859a4a56aed1315990f1dc99af889a36948548a2937069601198b8ee
007  0x16f14     1d5dee94859a4a56aed1315990f1dc99af889a36948548a2937069601198b8ee
006  0xbdec      f564fa1d305117bbd0ba04f6cca8642babe8dbdbcce5a860ce0c138900f797df
007  0xbdec      f564fa1d305117bbd0ba04f6cca8642babe8dbdbcce5a860ce0c138900f797df
```

</details>

<details>
<summary>libdns_sd.so.1</summary>

```text
006  0x4688      853acfbfb5051116906323f2181125c8e3b397c062b4324beb94b49bf00467f4
007  0x4688      853acfbfb5051116906323f2181125c8e3b397c062b4324beb94b49bf00467f4
006  0x41e0      a774115360a1eeb5bc8f9c87eee80d4976f4980b577cfd44790eb1b044242239
007  0x41e0      a774115360a1eeb5bc8f9c87eee80d4976f4980b577cfd44790eb1b044242239
006  0x439c      ac248d67fb2d901050bf1e5c4375a5db59ddd14d1b9f161c088f88129ad73c52
007  0x439c      ac248d67fb2d901050bf1e5c4375a5db59ddd14d1b9f161c088f88129ad73c52
006  0x3960      a1aecd2c736d84e4125e928d5b46f4955de7f7e0c01b27183d9776bbd8fff787
007  0x3960      a1aecd2c736d84e4125e928d5b46f4955de7f7e0c01b27183d9776bbd8fff787
006  0x223c      28daac0048987c80c42506eb5e10374d325bacefb06db71aba847b263435c49d
007  0x223c      28daac0048987c80c42506eb5e10374d325bacefb06db71aba847b263435c49d
006  0x216c      24d2b4a6efa0b4087312f89c5926d07441394d9c53a4d64b81613d5e48378f04
007  0x216c      24d2b4a6efa0b4087312f89c5926d07441394d9c53a4d64b81613d5e48378f04
```

</details>

<details>
<summary>sdip-connman</summary>

```text
006  0x302c0     9d4737765e04de3286bbea484dae8c212341c998f2183b932394168c83b80a42
007  0x302c0     9d4737765e04de3286bbea484dae8c212341c998f2183b932394168c83b80a42
006  0x44a2c     3874b1b12de5dd4df0baba0a602b13904e9a23779f0e5d5b27a00c1c110a5683
007  0x44a2c     3874b1b12de5dd4df0baba0a602b13904e9a23779f0e5d5b27a00c1c110a5683
006  0x431e4     e8b9f55e14ffe49dca374629fb5fad6e163c0d742dcc9cc834dd409fa4693661
007  0x431e4     e8b9f55e14ffe49dca374629fb5fad6e163c0d742dcc9cc834dd409fa4693661
006  0x42b28     c555142b26fb2de5e6afe3949ae20074dc9ca8f47e4c2fb05a8a7257004a2c15
007  0x42b28     c555142b26fb2de5e6afe3949ae20074dc9ca8f47e4c2fb05a8a7257004a2c15
006  0x41eec     9cfabf9fe53d67e6f45a31c5628a540d44ec0684f7a1e8e1794ad7aae45a21bd
007  0x41eec     9cfabf9fe53d67e6f45a31c5628a540d44ec0684f7a1e8e1794ad7aae45a21bd
006  0x2cb40     327c2dfa4795c73476359d4006a80a4295047bd2cffc2a1e60811b0e74314a9c
007  0x2cb40     327c2dfa4795c73476359d4006a80a4295047bd2cffc2a1e60811b0e74314a9c
006  0x2bbe0     fac99f8f77b67511a15af6d8ce3c016ac7d099c1d8d229881b1a5534722f6edc
007  0x2bbe0     fac99f8f77b67511a15af6d8ce3c016ac7d099c1d8d229881b1a5534722f6edc
```

</details>

<details>
<summary>libNmeCarPlay.so</summary>

```text
006  0xd7660     dc8f0f090e2095f4303646e736600973ae82af91ddf5783cdc01eb29cb6c6b6c
007  0xd7780     63c8d464b1df2e4b3879ccbe3baa4983ff57c9f73beb7d788521fc50699cb607
006  0xe8bc0     62c9c66fa5d505678e55c4a02d532884daabdf60a221a904b985ab7d7e972ea2
007  0xe8ce0     0153aed9181284e3282a36d53e8b976e575e3355d6fd1233feecdd65fad698d9
006  0xd6840     4455d6b993e31dfdc22d1eda66b36bd673da04a7754e0076fd2dc22b24a1f35b
007  0xd6960     a7f844535e3960d230bc834d884b49df8e2a0913071f2b7f2a64834db66c82ad
006  0xe7140     acefedc5a2f4f3d50933541341445ae31577efc4b00befef62bce80dff33233d
007  0xe7260     c6a44357047a67cf6e8b8da188c69f4f9d8ba440546175a60624b006d3fd2342
006  0xafdcc     034c9474cbdb3b4a3cd32f0195412762b4e87a80ab68acd2fd9c1ef63ec0151a
007  0xafeac     c25d8af879c8b8b22f592a2529a2fd2b44e7fcbafa1e7c9390f9530ce75a1ba0
006  0xd65a8     a5971332fda7cba343f958e48467c3d9c190bc7ae6f702c51f63440a95f67f2b
007  0xd66c8     94e8affffca92bb6582e100761b57d9385bb444c45d35d3e39cf059fe2ebeb31
006  0xd5b40     23144d48e3b05090e7224b95d7533721c50c308207857f42a6d7eb2f5237a42b
007  0xd5c60     23144d48e3b05090e7224b95d7533721c50c308207857f42a6d7eb2f5237a42b
006  0xd6fcc     fb79cb4111fb8135fb7986750b8163d82f6d345b0acebf33d5877fa863df0afa
007  0xd70ec     87184cbf09e2298d239b70f85b5f6e66850f2c517c6edf812a27011a760af554
006  0xc1e04     fe19945a7663fba9be15b15cf3c5bbe1f0ca0813712f8be9eb967838fb93444a
007  0xc1f04     5e1864f12268b1e967568bc0e34c5510d80984bf8a7278a3cd27a06380ea8601
006  0xc1f08     927529fd013dcb2e7afdafd24153f2c61a2d5a212c9613f9f09b57bee0c6b1dc
007  0xc2008     7f80fbc14cbb4e7f9a3c32d5d2293b44f60961ec85e8cc6215cce0bd71a3c8b0
006  0x98b20     bc4ab97f2e6bc16bbcb474cc2da5f70e9dbeb8ac05b99485be8992e78bc334b3
007  0x98c00     442c62dec8d430fa1a2c9a6f739a5be17edcb3df9379ee9e22204ef5d1ff0fcd
006  0xbacac     18c2116cdb5944501e512c3b2c828e69131cb99d6337a8b11d36df198ad47adf
007  0xbadac     de3c6d833fcde9db6eedea53924c4ed6bbf70372bae693f12879e6b5b1d8cdb9
006  0xbaa4c     9a583a38ff630e5f4f1d2692a7b52d2edaa9651cb0342b7285af765d35aaa9f2
007  0xbab4c     400c2a014c4a0f4e87c7866142a78ce2030d0647c06285afe9abbe0eb409d544
006  0xa1720     e15dcb347f89b7ad8a495d8aa92e7a8e3c2fadb670f513928044a677f17ee220
007  0xa1800     0443bcae5fb4456e12533e1cedde0ee035edc92f09894e384b265fbbcef3c14e
006  0x225e0     7100e50d99e72931b27a23e6839e49a3cc20cec32541a693d4dc7902aadb8c10
007  0x225e0     1a24a6290d476b9824c0c56aeea31841ff07cb63f49ed702230818209003c35a
006  0x25fcc     745b0f5a7509e53532ff8c41e12fce193cc04233421831b7a3548d172c087802
007  0x25fcc     0f00595e77aeff7d1e1b95c068a4a58d59537c5e5260416654d30061bdeabfcf
006  0x26730     26bd29c9f29422a487d047e38c4c98d4941d0d9bd57e79fb64bcdb913f2bdce3
007  0x26730     811c1a305e457d238812944ca1dd3c31d24c5c3c7315d11a428f9fd48211224f
006  0x54360     adf72c0646f41cb3f648a82d33f60a4cf0f54cb2ea1e24f97b9382b2a6637783
007  0x54360     00c095bc4e5ee379c79e4de93c27a207e9403f996c394065d216a446d2ec3af9
```

</details>

<details>
<summary>carplay</summary>

```text
006  0x3d4a40    1c8786913ec34ba6f30a255e2e2415fc0fa43237cc44de2eff8e001aad87ead5
007  0x3d5960    7bb33dc594934c7ed7913df9b90b1b5740b57f3c6b089fe615fc1b0651c4040d
006  0x3c5ba0    233a3988259df3e3bdc0256e183b7d527008729e9966d49ad61354ce8d07054a
007  0x3c6ac0    53cabdf2f12cef06c9e4e221da7b8646637f3f0892b549e58fa7a5ef1ab457b8
006  0x3c63c0    9e2fa8afd5b56adc2a5ee6bfc67c324eff3ab671a1969a3e940315f74512a439
007  0x3c72e0    3b37b7f767828e541b65b078941dfc2c8268eca7da89dcb4d36e57228253bde0
006  0x3cac04    7498fa5840a66224772b0fc53089c84ccd39a4d09e27dfd67f09e3537a9a1906
007  0x3cbb24    2e4a4075f2b13bee4f388d18a64f43e66544008cc9b6646ecb0e4af7fb184933
006  0x3e9200    818fe6cea5b8245144ea2985073e9b1fe6a5c3877078c12a1cfbd1aa53dbafd1
007  0x3ea120    e296a68dde9fea18a03b2681bc7279fcf14088de08844e95981aba61d3781617
006  0x3d45c0    a86c090875b96db2c109388c4704dffb612a1e6aa32cde7aa8a731746ba6710e
007  0x3d54e0    ab37e3cccd862b0f5e58c7330c2a7defeca26b34aa89205969fef796a3d39154
006  0x3c75c0    3fb1d618511bb6eed1d914dadcb475394d57a83efa95d03c2ddd150385bbc64c
007  0x3c84e0    91a1c97c11df96909c16d41700e94e45553d01294f70189eb4eb2c1fd20aa306
006  0x3d5140    0c53fc5f517ebb3b46fae7c9e905f7c21563538cd2a2bca2add912c6cfe6d66a
007  0x3d6060    c82d8ee23e56abe8276cbcde7b548dcc72e0600eed16edae344218df7b32140c
006  0x3c7690    e656352e40929c0fd48ae4fe962fecb753ec8c29385c2a811b2b4751b57025d6
007  0x3c85b0    8000ade4516a06a7b08a732ed515002d5c15d29c951fdd60104f13959d8055bd
006  0x3b7880    d7fe1248651727a28f36b59fd03ea060d894d9839fffc7df841bc23b69bb41d0
007  0x3b87a0    a67eab518d57b17361d109ad3b8f9628501a6030ed38a870870e65f016f7f888
006  0x38aad0    87ef64e1f56dc91c80664aeb482a6395442a2125a090f65b144d44d58d1d1a9e
007  0x38b9f0    77146e92c0e986b119fcc3949194e4b3c97ca004b121c600982f7c469e9d1bfe
006  0x38b70c    c08ecf81fc7b637563bb84e69b627b87ac6b80526c816e48733887302847988f
007  0x38c62c    2e629b8388019911150ab2025b1bb96510825d9784a8d84bff491c847a79712d
006  0x38c920    60c30f71183199da33b26707eba11fa5820f29442ff2b7339c17f7a4fa605493
007  0x38d848    8350986b3b990539582fc1f25582985bf22b5bca51cd2d03dadeaf23f09f93da
006  0x211000    0dab7692f1ac3a099cf394b76d0494d9b965ea127fa8eae54fa00affac9bd35f
007  0x211de0    b59629a173ae8cbce27beddfa7ba9c393bbb09bae8edc7a4ba0ec787f5cdefb8
```

</details>

<details>
<summary>devicemanager</summary>

```text
006  0xe0c210    b42e38d6b6f0cab969395b190ee45c7f4f820b14d343a8559d5e8ee7734edf0f
007  0xe35628    dfaebcba87327f04b01ba2ff3a53a4e5e1428d7da63946821f968d54a55f788b
006  0xeee920    7305ee1d4f9102d778f2d809197f48b90475fab7b768bfe845e57d14b94ca6e6
007  0xf16e30    dc58939d870c99feb6e33b44b9ad984ae0570e27ce45f0dbc1143cabf66ce298
006  0xef1ed0    8da578366af0a767b3381a725c4ce480209d1ec894c143f460447221baf6e1ad
007  0xf1a508    0a7389c2525b553510f8283edf94889564d661ca714fde9b77236878d3eee327
006  0x1375b78   14cb50c296365f77f52afe904f39cb0a532468859719537d319352d5c51a8aed
007  0x13ab36c   cc33a1ff088b2012ffc76fcbfca11e3171d2d1b9f1e731505d336ef77627453c
006  0x10e53a8   c3d1e2a9dc3fab861f622bf01cce9ec5381e737e29820cfb62d9077e017e1838
007  0x1110c10   3455cb26ff4a7694df220d7386df99969ca83ecaba624db697a1c240494d2b19
006  0x1374474   3e732078cdfb91eb9a5e1e2913dffee71d8e57964b2b7cf98151acc6f9af7cdc
007  0x13a9be8   6b19dcd845d997c5863cd77ac672eedbbf2d09ddc75357c259868cd1444b2924
006  0x11a888c   412121a892db058ba3266124d50d423f55802d152e51d5107963ddd1c6d3096b
007  0x11d3ebc   4d85eb5660e52adc5656e76545fc2d933157a3fc465bb6a09f42d3b76b08df45
006  0x10c48f4   bbcb7c24f31b5ae3ab14bc1bdfc5abd5b29c77ca72781dc794f5b07dbdb0e5a1
007  0x10efc68   cb52f48fa90647f1633095bfb03a9b395689f5fddc8513c9965dd57c19a17291
```

</details>

<details>
<summary>connmand</summary>

```text
006  0x303a0     8201197fd9cbba3bf6e858c1279baa6fef1316b247f790f99a7bd8226febc230
007  0x303a0     8201197fd9cbba3bf6e858c1279baa6fef1316b247f790f99a7bd8226febc230
006  0x8cd30     7bcf0fd4604fff6c9ee71e57e84351c2970303032c459fa904f69f1988adfdb7
007  0x8cd30     7bcf0fd4604fff6c9ee71e57e84351c2970303032c459fa904f69f1988adfdb7
006  0x994ec     897380dd57ff9d3d88b5b38aaa7f110065e63fd3af630be4dae85174aa5c2d2b
007  0x994ec     897380dd57ff9d3d88b5b38aaa7f110065e63fd3af630be4dae85174aa5c2d2b
006  0x8cc00     07d671664c059112bbccc080e7398f718298cfec41dbffc031e40ed8288d8a98
007  0x8cc00     07d671664c059112bbccc080e7398f718298cfec41dbffc031e40ed8288d8a98
006  0x456c0     7dd3bb01df220e2059ef3d7e79aca7b213e8be82a7828c32c83c8bb59bbe033c
007  0x456c0     7dd3bb01df220e2059ef3d7e79aca7b213e8be82a7828c32c83c8bb59bbe033c
006  0x544c0     20800c9130a97326556a40ae35c4017085fd99fa1b3f041b15adfe51cbe44a66
007  0x544c0     20800c9130a97326556a40ae35c4017085fd99fa1b3f041b15adfe51cbe44a66
```

</details>

<details>
<summary>wpa_supplicant</summary>

```text
006  0x1887e0    06d7a338dd93c40219d8f6caf3fed8fe43423cacd52bbd9565a46ecb3884fe89
007  0x1887e0    06d7a338dd93c40219d8f6caf3fed8fe43423cacd52bbd9565a46ecb3884fe89
006  0x190270    5648b9eadea273f03043999e41a97ca2904a2cf5c1d07d485fecc528c015a706
007  0x190270    5648b9eadea273f03043999e41a97ca2904a2cf5c1d07d485fecc528c015a706
006  0x161ecc    f911a444097924fb1785d808b8e06acacd7682fc42b9e268dd90a910c5af6fd6
007  0x161ecc    f911a444097924fb1785d808b8e06acacd7682fc42b9e268dd90a910c5af6fd6
006  0xc41c4     666844bd5ca681b238df6b8b706c521a48603c2b8a2a649923ee71dd130af03d
007  0xc41c4     666844bd5ca681b238df6b8b706c521a48603c2b8a2a649923ee71dd130af03d
```

</details>

<details>
<summary>libconnman.proxy.dbus.so.3.2.3-2</summary>

```text
006  0x2e500     499a1a838ea9ffbede2daf0f1eef339579a885c9b5daaa936406717e2c213be5
007  0x2e500     499a1a838ea9ffbede2daf0f1eef339579a885c9b5daaa936406717e2c213be5
```

</details>

<details>
<summary>libconnman.stub.dbus.so.3.2.3-2</summary>

```text
006  0x2b120     2becc2f6ad4dc3bb67ebbba3e5ea278ddb30ac4fb47770dc11ba34b691ac3000
007  0x2b120     2becc2f6ad4dc3bb67ebbba3e5ea278ddb30ac4fb47770dc11ba34b691ac3000
006  0x29360     e750dd5571e286b7242342faaabdd702fdf268f9fd954737df8a11f25e2c0e5b
007  0x29360     e750dd5571e286b7242342faaabdd702fdf268f9fd954737df8a11f25e2c0e5b
```

</details>

<details>
<summary>GeniviBTService</summary>

```text
006  0x9b460     156e9d1559349a0949bb05bb476dd7a63513eab8221aaf4d0df6cf0631815ae2
007  0x9bb88     d7674b1f9999a7314525f3c8e5f8863c86225b6483e4a1d609fa1d27bb44ada8
```

</details>

<details>
<summary>libbssservice.so</summary>

```text
006  0xb3a80     506f6ce0c376af22cbf399a27125a9a3a29399066050e9206bd09752e69fa766
007  0xb3a80     bfdc16d59e92d7771f034bebad84913a009a8682cc5d224d906bb9bb8ccaeaf4
006  0x174394    9c0566826204a2409add578c4e26e5f48dfc3dfe12106700ee1134febe1c10f9
007  0x174394    77bfc20b450792dae976c9f94c4f5038d5d96001ab2a6796f7405982e7ac327f
006  0x196cf4    8552f77f87df9c2b610566afae4c4cc924612e4f3853639ed8c21702406cdfa4
007  0x196cf4    e484cf0f096debc8886fc55d303cf60588f5b80524421ba92eda2b025e5dc032
006  0x1973c0    74dd559006a9b4b924a65dcb6990ada80e9289c841a9b941f16b42def16858a4
007  0x1973c0    3346c8e1991cd8a701ff2bcdb516f8a52b4f501db34e0c187f0a44921637caa5
```

</details>
