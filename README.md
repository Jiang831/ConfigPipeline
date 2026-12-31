# ConfigPipeline

独立轻量级 Mihomo 多机场配置整理、名称优化、双端并开编译、增强核心校验与原子发布服务。

## 特性
- 兼容现有 Quicker 工具链（单核双前端同源契约，保留 `QPC-NODE-HANDOFF:1` 与 `qpc-node-quality-v4` 拓扑签名）。
- 默认开启「追加机场前缀」与「节点名深度优化」，默认全选 4+1 产物（`gateway.yaml` + `dashboard-topology.json` + 3 份 `endpoint*.yaml`）。
- 支持 RSA-SHA256 验签热更新内置校验用增强 Mihomo 核心，更新核心时无需重建 Docker 镜像。
- 严格目录白名单隔离，只写 4+1 目标文件，绝不触碰更新通道或外部诊断输出。
