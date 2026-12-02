# Metroplex

面向麒麟 V10、Linux 4.19 和 x86_64/ARM 异构 Kubernetes 集群的 NFS 客户端观测项目。

目标：识别谁在访问哪个 NAS、挂载是否慢或卡住、挂载后哪些操作慢，并以挂载生命周期、客户端操作延迟、RPC 行为及等待调用栈解释主要耗时。

## 当前状态

2026-11-03：完成项目初始化、六阶段路线图、资料清单、指标约定和只读环境采集脚本。

已完成 x86 挂载后资料和 BTF 内容检查，见 [最新 x86 评估](docs/reports/X86-NFS-BTF-2026-11-03.md)。当前样本为 NFSv3/TCP，共有 160 个目标事件格式；BTF 已按架构、release、SHA-256 迁入 `artifacts/kernels/`，保留导入 manifest。首次未挂载场景见 [历史评估](docs/reports/X86-2026-11-03.md)。

2026-11-04：已实现 C 探针 → perf → Go 解码 → NFS collector → JSON Lines 的短时采集原型。在本地 ARM64 LinuxKit 6.12 上完成真实 NFSv3/TCP 与 NFSv4.1/TCP 读写，59 条事件与独立 ftrace 的 10 个字段逐条一致；中断、输出失败和缓冲压力检查已执行。详见 [端到端验证记录及限制](docs/reports/RPC-SLICE-2026-11-04.md)。

尚未在麒麟内核加载探针，也未实现常驻采集 Agent；目标 ARM 节点资料仍待补充。原始耗时单位尚未验证，暂不换算或解释为 NAS 内部耗时。

2026-12-02 新增目标：持续观察 NFS 挂载耗时、失败及未完成挂载；区分单次内核挂载、上层挂载流程和 Kubernetes 卷准备的计时边界。具体口径见 [指标草案](docs/METRICS.md)，探针接口与实现尚待审阅。

2026-12-02 已实现 007 A：内核按 NFS 版本/操作名累计次数，Go 支持重复快照及停止后的最终读取；分组容量有界，聚合失败可见。真实 v3/v4.1 的 33 次统计与独立 ftrace 完全一致，完成两分钟容量压力测试，原详细事件链路也已回归。详见 [累计计数验证记录](docs/reports/RPC-COUNTERS-2026-12-02.md)。这是持续观测的数据源，尚未提供常驻命令或监控接口，也不包含挂载耗时实现。

已实际完成 Docker/Linux 离线验证：7 项测试和真实 x86 BTF 校验全部通过。复现命令 `bash scripts/validate-docker.sh`，环境边界与 QEMU 计划见 [本地验证流程](docs/VALIDATION.md)。

`internal/bpf` 拥有 C 源码、布局解析、事件解码、加载和读取；`internal/collector/nfs` 负责 NFS 筛选。当前模块测试命令为 `go test ./...`；macOS 上只运行可移植部分，Linux 专用代码需在 Linux 上验证。97.7% 是早期布局解析包的历史覆盖率，不代表当前整个原型。

已知环境：

- Kubernetes 1.23，节点通过 NFS 挂载 NAS。
- 麒麟 V10；已知 x86 内核为 `4.19.90-52.41.v2207.ky10.x86_64`。
- 同时存在 ARM 节点，具体架构与内核构建待确认。
- 不提供内核源码；可以尝试提供匹配的 vmlinux。

## 从这里开始

1. 阅读 [需要提供的资料](docs/INPUTS.md)。第一轮只需代表节点环境输出和简要业务说明。
2. 在一台 x86 和一台 ARM 的宿主机上分别运行 [环境采集脚本](scripts/collect-environment.sh)。同架构存在不同内核构建时，每种构建各采一份。
3. 审阅采集结果，按公司要求脱敏，再提供给开发环境。
4. 根据 [六阶段计划](docs/ROADMAP.md) 推进阶段 1 的真实能力验证。

```bash
bash scripts/collect-environment.sh --output-parent /tmp
```

完整采集可能需要管理员权限；脚本自身不调用 sudo。不具备权限的项目会记录失败，其他项目继续。请在宿主机执行；容器中的挂载和权限视图可能不同。

## 设计约束

- 每个小功能先审阅方案、函数接口和代码风格，用户确认后再实现；详见 [协作约定](AGENTS.md)。本轮原型使用 C 与 Go，模块路径和依赖见 go.mod。
- 支持目标包含 NFSv3 与 NFSv4；当前 NFSv3/TCP 样本仅代表已获得的环境证据。
- 用户无法提供内核 RPM 或麒麟镜像，不作为开发前置条件；精确构建兼容性留待授权测试节点验证。
- 内核源码不作为启动前提。以目标节点的事件格式、符号、匹配开发包和可用调试信息建立适配证据。
- tracepoint 优先，必要时补充 kprobe/kretprobe；所有挂载点、字段及语义按实际构建验证。
- 不把 BTF、CO-RE、fentry/fexit 或 BPF ring buffer 作为基础环境的默认能力。
- 应用操作、RPC、协议子操作使用不同指标口径。
- 异步回写不能按完成时的当前 PID 直接归属 Pod；保留共享和未知类别。
- 常驻聚合与按需诊断分开设置开销预算；暴露采集丢失和关联覆盖情况。
- 当前加载器和工具链仅用于已讨论的最小链路；部署权限、常驻模式和后续依赖另行审阅。

## 文档

- [待审：RPC 延迟观测的范围与代码结构](docs/design/002-RPC-LATENCY.md)
- [已确认：按子系统扩展的 Collector 与独立 BPF 包](docs/design/003-COLLECTOR-BPF.md)
- [已实现：首个 RPC 探针的事件布局函数](docs/design/004-TRACEPOINT-FORMAT.md)
- [历史提案：BPF 输出事件、解码函数与读取接口（由 006 接续）](docs/design/005-RPC-EVENT-READER.md)
- [已实现原型：C 探针到 Go 接收端的完整最小链路](docs/design/006-RPC-VERTICAL-SLICE.md)
- [A 已实现：持续观测与内核累计计数；后续项待审](docs/design/007-CONTINUOUS-OBSERVATION.md)
- [累计计数、独立对账与两分钟压力验证](docs/reports/RPC-COUNTERS-2026-12-02.md)
- [最新：真实读写、字段对照、质量计数与待办](docs/reports/RPC-SLICE-2026-11-04.md)
- [阶段路线图](docs/ROADMAP.md)
- [资料清单与填写模板](docs/INPUTS.md)
- [架构与兼容策略](docs/ARCHITECTURE.md)
- [指标口径与验收](docs/METRICS.md)
- [技术依据](docs/REFERENCES.md)
- [Docker 与本地虚拟机验证](docs/VALIDATION.md)
- [首份 x86 能力评估与下一步](docs/reports/X86-2026-11-03.md)
- [挂载后资料、BTF 内容和存放约定](docs/reports/X86-NFS-BTF-2026-11-03.md)

目录 `evidence/` 用于本地环境资料，`artifacts/` 用于调试文件和离线构建产物，二者默认不纳入版本控制。
