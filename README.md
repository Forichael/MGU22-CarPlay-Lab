# MGU22 无线 CarPlay 返车台架

> **完整使用手册与最新实车数据总览**：[237 号完整使用手册与近期实车数据汇总](docs/237-MGU22仿真台架完整使用手册与近期实车数据汇总.md)（含 Windows/WSL2 环境、五大工作流命令、iPhone/194/197/200/204/230/2026-12-02 实车汇总及 Codex 交接流程） · [235 号 Ghidra 三栈逆向报告](docs/235-Ghidra三栈协议逆向与双版本差分.md) · [236 号 L3 虚拟无线与蓝牙验收](docs/236-L3虚拟无线与蓝牙协议栈仿真验收.md)

用同一条已配对、已投屏的设备记录，比较手动断开和保持投屏直接锁车。主基线为 PSdZData 4.55.41 的 MGU22／SWFL 00009FC6／007.022.010，对照为 006.012.003。本车显示的 0726-34 与两个 SWFL 后缀的对应关系仍未知。

[219 号验收报告](docs/219-双版本返车仿真验收.md) 包含两版结果、与 V15/V17/204/iPhone 的对照及覆盖边界。

追踪结束通知请使用 `tools/replay_teardown_delivery.py`。历史 `--callback early` 只检查第一个 Idle 分支；车端在其他状态仍可完成清理。[220 号投屏收尾与 215 APP 复核](docs/220-投屏结束通知与215复核.md)

## 在原工作站运行

本工程使用 Python 3.13、JDK 17、TShark，以及本地只读固件、AnyCar 编译类和抓包样本。日常返车验收使用 IPv4 回环，无需生成 APK 或连接手机。

~~~powershell
$env:JAVA_HOME = 'C:\Users\as971\.local\lib\jdk-17'
$env:Path = "$env:JAVA_HOME\bin;$env:Path"
Set-Location K:\code\AnyCar
.\gradlew.bat --offline :app:compileDebugKotlin
Set-Location K:\code\MGU22-CarPlay-Lab
& 'D:\anaconda3\python.exe' -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m mgu_lab acceptance --out out\acceptance-mainline.json
~~~

若已准备好依赖和当前主线的编译类，在台架根目录直接执行最后一条。按需查看单条轨迹、汇总历史观测或复核蓝牙档案 A/B 与延迟邀请。

~~~powershell
.\.venv\Scripts\python -m mgu_lab visit --version 007_022_010 --end lock --trigger list --out out\lock.json
.\.venv\Scripts\python -m mgu_lab visit --version 007_022_010 --end lock --trigger list --callback idle --out out\lock-idle.json
.\.venv\Scripts\python -m mgu_lab captures --out out\captures.json
.\.venv\Scripts\python tools\l3_net_bench\rfcomm_profile_control.py --pace-long --out out\rfcomm-mainline.json
~~~

默认主线为相邻的 `..\AnyCar`，Java 桥接和类摘要使用 `com.forichael.anycar`。单独验收主线无需 145A。仅在已准备好独立 145A 工作树、回放清单和样本时运行下列历史对照。

~~~powershell
.\.venv\Scripts\python.exe -m mgu_lab acceptance --app-profile 145a --out out\acceptance-145a.json
.\.venv\Scripts\python.exe tools\compare_app_tracks.py --mainline ..\AnyCar --baseline ..\HyperCarBridge-145A
~~~

对比结果默认写入 `out/track-diff.json`。清单记录仓库 HEAD、工作树状态和实际加载的类摘要。145A 的回放修订号另列为 `replay_revision`。查看 `claimed_receiver_source` 可区分 145A 的 `receiver_device_id` 和主线的 `connection_id`。

145A 会用发布信任根单独核验历史挑战样本。AnyCar 的宝马 iD8.5 档案使用 `compat_passthrough`，`authentication_aa05` 只统计发出的 `0xAA05`。主线自检使用一份历史 `0x1D01` 和实验签名载荷，历史验签数为零。清单中的 `trust` 记录编译产物摘要，不能据此推断执行了验签。

媒体联验使用 WSL Ubuntu，需要该机已有的 Cargo 离线缓存、Windows JDK、回放目录中的 FFmpeg、215 隔离媒体夹具和 204 的 Git 对象。它从 Git 归档编译 Rust，使用系统临时目录生成配对密钥与测试二进制，并把计数写回台架。

~~~powershell
wsl -- bash -lc 'cd /mnt/k/code/MGU22-CarPlay-Lab && python3 tools/media_smoke.py'
~~~

| 输入 | 默认位置与要求 |
|---|---|
| 两版固件 | 相邻 carplay-research/firmware-analysis/20261120-psdz-ivi。各版本的 elf 目录。程序验证所用 ELF 的 SHA-256。可用 --firmware-root 替换。 |
| 手机实现 | 默认相邻 `AnyCar`。`--app` 可指定仓库，`--app-profile auto` 识别 AnyCar 的 Kotlin 发送类或 145A 的回放清单。 |
| 蓝牙识别 | 主线读取 `../sample_data/diag-20261202-223852/bluetooth/hci-458010.cfa` 第 210 帧，校验档案 B 的正文摘要后通过管道交给 JVM。`BMW_REPLAY_IDENT` 可指定含 v2 行的 TSV。双轨对比固定共用 145A 的 `bluetooth-ident.tsv`。 |
| 实车材料 | 相邻 docs。既有封存样本按摘要定位。可用 --docs 和 --tshark 替换。 |
| JDK 与缓存 | 默认用户目录下 .local/lib/jdk-17，可用 LAB_JDK 指定。主线从本地 Gradle 缓存解析依赖，支持 GRADLE_USER_HOME。Android 35 SDK 可用 ANDROID_HOME 指定，默认查找 .local/lib/android-sdk。 |
| 运行输出 | out 目录不入库。包含每一层的输入、实际执行的分支、固件 PC、逐次 TCP 结果以及手机回调、收据。 |

## 怎样读一条轨迹

1. **自动返车是否选到这部手机**。看 auto_candidate.selected_id，表示上一台活动设备和重连条件过滤后实际传给记录查找的 ID。列表操作由用户点名，对它单独看 role_requested 和 role_selected。
2. **有没有为 CarPlay 拨号**。看设备管理器的 outcome、能力 5/6 和代理调用，再看蓝牙阶段的定向 SDP 及 RFCOMM。无线交接还要观察附件识别、MFi 交换与凭据交付。
3. **邀请是否真的到达**。看控制器按设备地址、服务名和端口选出什么，再对照 HTTP 状态与 APP 一次性收据。看见 PTR、发现手机、TCP accept 各有独立字段。
4. **自动失败后直接点列表**。automatic_then_first_click 里的两个动作连续使用同一份设备内存。runs 里的同名列表行是独立实验，从相同投屏状态重建，适合隔离按钮本身的作用。
5. **和旧实车记录对照**。observations 按原件、方向、时间窗、帧号／日志行列事件。缺少相应记录的字段为 null。holdout 只对有覆盖的 V17 数据判分。

车机原进程的事件调度、控制器和整车休眠信号由台架边界提供。运行目录不需要拷入固件、抓包、APP 凭据或真实蓝牙身份。

## 221 返车事件链与 APP 分支覆盖

见[实验结论与离线复跑](docs/221-返车事件链与APP分支覆盖.md)、[两版逐场景对照](docs/221-双固件逐场景.md)及[独立窗口复核](docs/221-实车窗口复核.md)。源码清点另需在台架虚拟环境安装 `requirements-inventory.txt`。复跑后可用浏览器打开 [APP 与台架分支对比图](out/221/branch-map.html)。

222 单独把 204 走远返车的真实时序输入 215 生产类，区分手机主动 SDP、宝马的定向查询、普通 ACL 退场和新端口的所有权。见[返车回放、现场结果及复跑命令](docs/222-204返车时序回放215手机协调器.md)。
