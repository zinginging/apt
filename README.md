# DataCon APT 日志分析 Agent v2

每个场景由模型调查日志、调用只读工具并给出最终证据。平台将 OpenAI 兼容网关、模型名单及任务密钥注入环境。运行时只需要通过内网连接该网关。所有日志索引和 ATT&CK 检索均在容器内完成。

## 运行和提交

在同一个 shell 中通过安全配置设置 `OPENAI_BASE_URL`、`OPENAI_API_KEY`、`OPENAI_MODEL`。网关地址应为 OpenAI API 基址（通常以 `/v1` 结尾），模型名采用平台的 JSON 数组格式，例如 `["glm-5.3-flash"]`。本地测试使用可从容器访问的网关地址。

```sh
make build IMAGE_NAME=apt-agent:v2 TARGET_PLATFORM=linux/amd64
mkdir -p .local-output/v2 dist
docker run --rm \
  -e OPENAI_BASE_URL -e OPENAI_API_KEY -e OPENAI_MODEL \
  -e DATA_PATH=/data -e ANSWER_PATH=/output \
  -v "$PWD/data/train:/data:ro" -v "$PWD/.local-output/v2:/output" apt-agent:v2
docker save -o dist/apt-agent_v2.tar apt-agent:v2
```

提交平台上传导出的镜像 tar。对于本次提供的训练数据，将四个分卷按 001–004 拼接成 ZIP，解压至 `data/train/`。本地可用 `make train-test IMAGE_NAME=apt-agent:v2 SCENARIO=<场景名>` 单场运行并在容器外评分。

## 模型如何获得证据

1. **按场景建立证据索引。** Agent 按 `Label_Index.json` 读取日志，在临时 SQLite 中保存带原始 ID 的摘要、时间、主机和关联键。场景处理结束后删除临时索引。
2. **候选召回。** 行为提示、当前场景内少见的父子进程关系、稀有行为模板分别提供调查入口。按来源和提示类别限制重复候选。输入模型的序号仅在当前场景有效。
3. **模型调用工具。** `investigate` 按模型指定的序号读取证据、查关联记录，支持对全场景作文字检索和翻页。关联结果会注明共享的进程、会话、网络连接或文件标识，仅按同主机时间窗召回的结果单独标注。模型同时给出知识查询，可在下一轮修改假设。
4. **知识召回。** 本地索引包含 MITRE Enterprise ATT&CK v20.1 的 706 项有效技术与子技术、战术映射、检测策略标题和日志源。查询支持中英文别名，使用 BM25 排序、精确技术编号及战术加权，并对同一技术家族去重。工具返回技术编号、来源链接和应核查的遥测。知识条目帮助解释日志，作为证据提交的对象始终是原始记录。
5. **模型裁决。** `submit_findings` 接收模型选择的证据和战术排序。程序核验每个序号都曾向该模型展示，检查战术和前三条证据约束，再还原为原始 ID，原子写出 `predict.json`。全部场景成功后创建空的 `done.txt`。模型可以否决全部候选。

支持原生 function calling。若网关明确返回工具不兼容错误，则改用 JSON 工具协议，模型仍需请求调查并提交裁决。配置缺失、预算耗尽或模型多次返回无效结果时，进程报告失败；已成功场景的答案仍可收取。stderr 输出模型名、请求次数、供应方返回的 token 数（如有）、计费估值及工具命中数。日志中不记录 API 密钥、原始提示或推理内容。

## 运行约束

按发布的模型单价维护整次运行的 3 元额度，在剩余场景间分配可用预算。每个请求按请求字节数加余量和最大输出 token 数预留额度；有 usage 时按网关报告结算，未返回 usage 的请求保留预估费用。模型按 `glm-5.3-flash`、`hy4-flash`、`deepseek-v4.1-flash`、`hy4`、`glm-5.3` 顺序从实际发布的名单选择。赛题未列出 deepseek-v4-pro 的价格，当前计费器只选择已公布价格的模型。

单场最多四轮决策；单次 HTTP 超时上限 45 秒，有限重试同样占用预算。程序按整次 58 分钟的模型请求截止时间分配场景时间，给平台的 60 分钟时限留出收尾余量。整体耗时还取决于输入规模、存储速度及模型延迟。

## 验证与复现

```sh
python -m unittest discover -s tests -v
```

测试包括日志逻辑行号、跨源关联、模型扩大检索范围、否决规则命中、拒绝幻觉 ID、网关兼容性、缺少网关和预算耗尽。独立构造的场景更换主机、应用、物理 ID 和记录顺序，并检验无规则命中的稀有进程关系能否被召回。脚本化网关测试用于验证工具协议。获取模型准确率需要真实模型服务和独立场景的评分。

知识库使用固定的上游 STIX 快照。可从该版本下载 `enterprise-attack/enterprise-attack.json`，运行 `python scripts/import_attack.py <STIX文件> submission_agent/knowledge/enterprise.json` 重建目录。镜像随附 MITRE 授权文本。[MITRE 源数据](https://github.com/mitre-attack/attack-stix-data/tree/a8db2f52eb933c9c99060c123e088b3326d3a607) · [授权文本](submission_agent/knowledge/LICENSE.txt)
