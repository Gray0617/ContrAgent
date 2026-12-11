# FlowGrant 研究归档

归档日期：2026-12-11。远程分支：`zjhresearch/flowgrant`。

此分支基于 `zjh_branch` 当时的基线 `41b467da4ac1db6633d458e9820510859d06864d`，保存三轮 FlowGrant 探索的代码、实验配置、合成样例、结果和报告。原本的 ContrAgent 与组员的 E1/E2 实现随基线保留。此归档不包含另一个研究方向 `mcp_converter`，也不包含本地组员文档的目录整理。

## 阅读入口

- [阶段汇报](../FlowGrant阶段汇报.md)
- [首轮实验报告](../FlowGrant首轮实验报告.md)
- [第二轮实验报告](../FlowGrant第二轮实验报告.md)
- [第三轮实验报告](../FlowGrant第三轮实验报告.md)
- [研究方向记录](../MCP工具调用安全研究方向.md)
- [完整任务审计样例](bw_api_key_export_risky_v1.audit.json)
- [自动检测与审计结果](auto_trace_results.json)

## 已完成的内容与边界

1. 工具授权之外，检查敏感数据由来源到目的地的转移授权，包含授权撤销和历史快照回放。
2. 对 MCPHunt 的受支持 MCP JSON 轨迹进行离线审计，不执行记录中的工具。
3. 用格式、字段与上下文规则检测敏感候选，再接入 FlowGrant 检查。

敏感检测的 48 条合成诊断样本得到 20 TP、21 TN、3 FP、4 FN；它们与检测器在同一轮开发，不能视为独立测试集上的通用成功率。30 条轨迹的 59 次写入得到 18 BLOCK、1 ALLOW、40 UNKNOWN；这些是实验策略下的判定，并非通用安全真值。

授权范围仍依赖可信实验配置；没有实现任意自然语言用户意图的自动解析。FlowGrant 的主要匹配逻辑位于 Python 审计层，契约消费其判定，尚未完整融入原本的逻辑推理内核。

## 复现

在仓库根目录按 `pyproject.toml` 安装项目与测试依赖。无需外部数据的检查：

```powershell
python -m pytest zjh_research/flowgrant e1a/test_e1a.py -p no:cacheprovider
python -m zjh_research.flowgrant.sensitive zjh_research/flowgrant/unlabeled_example.json
```

完整 MCPHunt 原始数据位于仓库外，未在此归档中重新分发。请自行准备匹配版本的数据，再按第三轮报告中的命令传入数据路径。现有汇总结果与审计样例已保留，可以直接查看。

## 恢复归档

从远程获取后，可以在工作区无冲突时检出 `zjhresearch/flowgrant`；也可以只恢复其中的目录和报告，不合并整个分支。继续其他研究时，使用独立工作分支。
