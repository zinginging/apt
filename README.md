# DataCon APT 日志分析 Agent

离线分析每个场景的原始日志，在 `$ANSWER_PATH/<场景名>/predict.json` 写出攻击记录 ID 和每个 ATT&CK 战术的前三条候选证据。全部场景成功完成后生成空的 `done.txt`。Agent 仅使用 Python 标准库，模型调用费用为零。

## 运行三个训练场景

下面的命令从仓库根目录执行。本次提供的四个分卷按字节拼接后得到普通 ZIP，其顶层直接包含场景目录。若使用当前工作区，训练数据已解压，可从构建镜像开始。

```sh
cat train.zip.001 train.zip.002 train.zip.003 train.zip.004 > train.zip
unzip train.zip -d data/train
make build IMAGE_NAME=apt-agent:v1
mkdir -p .local-output/train
docker run --rm --network none \
  -e DATA_PATH=/data -e ANSWER_PATH=/output \
  -v "$PWD/data/train:/data:ro" -v "$PWD/.local-output/train:/output" \
  apt-agent:v1
for scene in data/train/*; do make train-score SCENARIO="${scene##*/}"; done
```

单场景可以使用 `make train-test IMAGE_NAME=apt-agent:v1 SCENARIO=<场景名>`。本机没有 Docker 时，可用 `DATA_PATH="$PWD/data/train" ANSWER_PATH="$PWD/.local-output/train" python3 main.py` 运行相同入口（Python 3.10+）。评分脚本单独读取训练标签。正式推理只需要各场景的 `Label_Index.json` 和 `data/`。

## 检测方法

- 按索引中的文件和逻辑记录号读取 JSONL、Windows Event XML、多行 Bash 历史及文本日志。原始日志逐文件扫描。
- 从进程命令行、父子进程关系、模块加载、配置变更和 TLS 证书提取行为证据。三个公开场景中反复出现的行为模板用于降低常见运维操作的误报。
- 在同一场景内按主机、进程、登录会话、Zeek 连接或文件标识和时间窗口关联证据。弱线索需要其他证据支持，频繁命中的关联键限制扩展。按证据强度选择每个战术的前三个不同 ID。
- `submission_agent/background.json` 是跨场景重复出现的模板摘要。可用 `PYTHONPATH=. python3 scripts/build_background.py submission_agent/background.json data/train/*` 重新生成。构建过程只读取无标签索引和原始日志。

原始记录的计数方式和字段解释见 [Label_Index 字段说明](docs/Label_Index_字段说明.md)。输出格式由 [官方评分器](scoring/score_predictions_v2.py) 校验。攻击步骤覆盖、物理记录集合 F1、战术证据 F1 的权重分别为 50%、20%、30%。

## 导出比赛提交文件

```sh
make build IMAGE_NAME=apt-agent:v1 TARGET_PLATFORM=linux/amd64
mkdir -p dist
docker save -o dist/apt-agent_v1.tar apt-agent:v1
```

提交平台接受 Docker 镜像 tar。训练集、标签、评分报告和密钥均不包含在镜像里。
