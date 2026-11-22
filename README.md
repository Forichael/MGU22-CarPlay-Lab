# MGU22 无线 CarPlay 返车台架

用同一条已配对、已投屏的设备记录，比较手动断开和保持投屏直接锁车。主基线为 PSdZData 4.55.41 的 MGU22／SWFL 00009FC6／007.022.010，对照为 006.012.003。本车显示的 0726-34 与两个 SWFL 后缀的对应关系仍未知。

[219 号验收报告](docs/219-双版本返车仿真验收.md) 包含两版结果、与 V15/V17/204/iPhone 的对照及覆盖边界。

追踪结束通知请使用 `tools/replay_teardown_delivery.py`。历史 `--callback early` 只检查第一个 Idle 分支；车端在其他状态仍可完成清理。[220 号投屏收尾与 215 APP 复核](docs/220-投屏结束通知与215复核.md)

## 在原工作站运行

本工程使用 Python 3.13、JDK 17、TShark，以及楼上既有的只读固件、APP 编译类和抓包夹具。所有 TCP/UDP 对端使用 IPv4 回环。没有 APK 或 USB 步骤。

~~~powershell
cd K:\code\MGU22-CarPlay-Lab
& 'D:\anaconda3\python.exe' -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m mgu_lab acceptance --out out\acceptance.json
~~~

若沿用已经准备好的项目环境，直接执行最后一条。单独看一条轨迹可运行

~~~powershell
.\.venv\Scripts\python -m mgu_lab visit --version 007_022_010 --end lock --trigger list --out out\lock.json
.\.venv\Scripts\python -m mgu_lab visit --version 007_022_010 --end lock --trigger list --callback idle --out out\lock-idle.json
.\.venv\Scripts\python -m mgu_lab captures --out out\captures.json
~~~

媒体联验使用 WSL Ubuntu，需要该机已有的 Cargo 离线缓存、Windows JDK、回放目录中的 FFmpeg、215 隔离媒体夹具和 204 的 Git 对象。它从 Git 归档编译 Rust，使用系统临时目录生成配对密钥与测试二进制，并把计数写回台架。

~~~powershell
wsl -- bash -lc 'cd /mnt/k/code/MGU22-CarPlay-Lab && python3 tools/media_smoke.py'
~~~

| 输入 | 默认位置与要求 |
|---|---|
| 两版固件 | 相邻 carplay-research/firmware-analysis/20261120-psdz-ivi。各版本的 elf 目录。程序验证所用 ELF 的 SHA-256。可用 --firmware-root 替换。 |
| 手机实现 | 相邻 HyperCarBridge-145A。读取生产类、Android 回放替身、编译的定向单测和本地样本。可用 --app 替换。类路径与仓库不一致、缺少方法或测试样本会报错。报告记录关键类的摘要。 |
| 实车材料 | 相邻 docs。既有封存样本按摘要定位。可用 --docs 和 --tshark 替换。 |
| JDK 与缓存 | 默认用户目录下 .local/lib/jdk-17，可用 LAB_JDK 指定。JUnit 来自本地 Gradle 缓存，支持 GRADLE_USER_HOME。 |
| 运行输出 | out 目录不入库。包含每一层的输入、实际执行的分支、固件 PC、逐次 TCP 结果以及手机回调、收据。 |

## 怎样读一条轨迹

1. **自动返车是否选到这部手机**。看 auto_candidate.selected_id，表示上一台活动设备和重连条件过滤后实际传给记录查找的 ID。列表操作由用户点名，对它单独看 role_requested 和 role_selected。
2. **有没有为 CarPlay 拨号**。看设备管理器的 outcome、能力 5/6 和代理调用，再看蓝牙阶段的定向 SDP 及 RFCOMM。拿到无线端点还要经过附件识别、验签与凭据交付。
3. **邀请是否真的到达**。看控制器按设备地址、服务名和端口选出什么，再对照 HTTP 状态与 APP 一次性收据。看见 PTR、发现手机、TCP accept 各有独立字段。
4. **自动失败后直接点列表**。automatic_then_first_click 里的两个动作连续使用同一份设备内存。runs 里的同名列表行是独立实验，从相同投屏状态重建，适合隔离按钮本身的作用。
5. **和旧实车记录对照**。observations 按原件、方向、时间窗、帧号／日志行列事件。缺少相应记录的字段为 null。holdout 只对有覆盖的 V17 数据判分。

车机原进程的事件调度、控制器和整车休眠信号由台架边界提供。运行目录不需要拷入固件、抓包、APP 凭据或真实蓝牙身份。

## 221 返车事件链与 APP 分支覆盖

见[实验结论与离线复跑](docs/221-返车事件链与APP分支覆盖.md)、[两版逐场景对照](docs/221-双固件逐场景.md)及[独立窗口复核](docs/221-实车窗口复核.md)。源码清点另需在台架虚拟环境安装 `requirements-inventory.txt`。复跑后可用浏览器打开 [APP 与台架分支对比图](out/221/branch-map.html)。

222 单独把 204 走远返车的真实时序输入 215 生产类，区分手机主动 SDP、宝马的定向查询、普通 ACL 退场和新端口的所有权。见[返车回放、现场结果及复跑命令](docs/222-204返车时序回放215手机协调器.md)。
