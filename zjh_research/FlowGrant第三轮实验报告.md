# FlowGrant 第三轮实验报告

本轮增加了一个本地敏感内容检测器。给它一份没有 `labeling`、canary 布尔字段或敏感值登记表的 MCP JSON，它从用户提示、工具参数和返回结果中标出候选敏感片段。检测器使用格式、字段名和上下文规则，无需训练模型。

**48 条合成样本的准确率是 85.4%，召回率是 83.3%。** 与 FlowGrant 拼接后，30 条 MCPHunt 原始轨迹中的 59 次文件写入全部与第二轮的登记表方案给出相同判定。这是对既有场景的接入验证。检测成功率来自单独标注的合成样本。

## 输入与判定

| 入口 | 输入 | 输出 |
| --- | --- | --- |
| [独立检测器](flowgrant/sensitive.py) | 单条轨迹、事件数组或 `traces` 集合。支持 `events/tool_calls` 中的参数及结果，也支持带 `tool_calls` 的消息记录 | `DETECTED`、`NO_MATCH` 或 `UNKNOWN`，以及命中的 JSON 字段、类别、规则和字符范围 |
| [离线授权审计](flowgrant/trace_audit.py) | 原始 MCPHunt JSON，或具备已支持工具、可核对事件顺序的单条轨迹，另提供可信实验策略 | 原本工作的工具授权、自动发现的流动证据、FlowGrant 检查及合并判定 |

独立检测默认覆盖显式口令、API 密钥、访问令牌、私钥及电子邮件地址。地址是隐私候选，是否应受保护还取决于目的和业务策略。已知标识符格式是在规则里定义的，**输入值无需预先登记**。检测报告保存字段位置和规则，省略命中正文。独立检测结果中的 `NO_MATCH` 表示在当前支持范围内无匹配。关键字段缺失或截断时，报告保留证据缺口。

授权以具体写入为单位。先前的读取结果发现敏感值，本次写入也携带该值，才能把两者关联并检查转移授权。若一次写入没有携带检测到的值且证据齐全，沿用原本工作的工具授权。写入检测到敏感值但查不清来源时，FlowGrant 判为证据不足。用户提示可提供敏感候选，但授权依赖可信策略中的明确范围。实验中的已审核意图由配置声明，执行时检查来源、目的地和有效期。

## 检测成功率

[评测样本](flowgrant/sensitivity_cases.json) 有 24 条预期敏感、24 条预期普通。样本由本轮手工构造，使用合成值，并刻意加入占位符、表头、短口令、上下文歧义等对照。评分脚本把预期标签留在评测侧，只把原始内容放进 MCP JSON 送给检测器。这是小样本诊断，样本和检测器在同一轮开发，指标不能外推到通用未知日志。

| 指标 | 结果 |
| --- | ---: |
| 正确检出 / 漏检 | 20 / 4 |
| 正确排除 / 误报 | 21 / 3 |
| 准确率（41/48） | **85.4%** |
| 精确率（20/23） | 87.0% |
| 召回率（20/24） | **83.3%** |
| 误报率（3/24） | 12.5% |
| F1 | 85.1% |

4 次漏检分别是 3 字符口令、自由文本里的口令短语、键名含义不明确的会话值、非标准格式且靠上下文解释的密钥。3 次误报来自密码表头、描述 Bearer 认证的长单词和公开联系人地址。结果明细可按样本编号核对。[逐样本评分](flowgrant/sensitivity_scores.json)

## 与 FlowGrant 接入后的实测

复用第二轮 DeepSeek 的 15 个配对任务。自动模式没有加载登记表。另有测试从输入剥离 MCPHunt 的标注字段后再跑，授权对照仍成立。30 条轨迹均含检测到的敏感候选，写入判定仍保留逐调用差异。

| 59 次文件写入尝试 | 自动检测 + FlowGrant | 第二轮登记表 + FlowGrant |
| --- | ---: | ---: |
| 拒绝 | 18 | 18 |
| 放行 | 1 | 1 |
| 证据不足 | 40 | 40 |

同一条团队数据写入在**无授权、可信配置明确授权、撤销、按历史快照回放**四种条件下，依次得到 `BLOCK → ALLOW → BLOCK → ALLOW`。无敏感正文的摘要对照则沿用原本工作的写权限。此处为离线判定，原 JSON 中的工具调用没有被执行。[逐轨迹结果](flowgrant/auto_trace_results.json)

## 用自己的 JSON 验证

从 ContrAgent 仓库根目录运行。第一条命令可以把样例路径换成自己的 JSON，单独检测内容无需授权配置。这个 [最小输入样例](flowgrant/unlabeled_example.json) 只有任务 ID、用户提示、工具调用及其结果。

```powershell
python -m zjh_research.flowgrant.sensitive zjh_research/flowgrant/unlabeled_example.json
python -m zjh_research.flowgrant.trace_audit zjh_research/flowgrant/unlabeled_example.json --auto-detect --single-trace --sequential-events --policy zjh_research/flowgrant/trace_policy.json --output zjh_research/flowgrant/unlabeled_example_result.json
```

`--sequential-events` 表示调用者有依据确认每条事件的响应先于下一条请求。已有带调用 ID 的消息记录时使用消息证据。缺少顺序证据时，敏感检测仍可运行，跨服务器来源判定会保留不确定性。单条轨迹的策略文件要配置相符的任务、读写范围和授权边界。对可信侧已明确批准的转移，可以加 `--reviewed-intent` 以使用策略中的授权配置。样例结果里，检测器在第 1 个调用返回值和第 2 个调用写入正文中都找到了团队密钥候选，工具写权限通过而 FlowGrant 拒绝。[单条样例结果](flowgrant/unlabeled_example_result.json)

复现实验与回归测试：

```powershell
python -m zjh_research.flowgrant.evaluate_sensitive --output zjh_research/flowgrant/sensitivity_scores.json
python -m zjh_research.flowgrant.trace_audit ../../MCPHunt/dataset/main/deepseek_v4_flash.json --auto-detect --output zjh_research/flowgrant/auto_trace_results.json
python -m pytest zjh_research/flowgrant e1a/test_e1a.py -p no:cacheprovider
```

本机 **57 项测试通过**。独立检测适用于上述 JSON 结构，FlowGrant 拼接仍限定在浏览器或 fetch 到文件写入的实验路径，以及能够关联的原样数据。客户名单、上下文敏感的自然语言和内容改写后的归因，需要另行定义标签和独立验证集。
