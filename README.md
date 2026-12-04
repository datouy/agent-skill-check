<h1 align="center">🛡️ Agent Skill Check</h1>

<p align="center">
  <strong>让每一个 Agent Skill 在进入团队工作流之前，先通过安全、结构和行为检查。</strong>
</p>

<p align="center">扫描危险指令 · 验证 Skill 结构 · 在隔离环境中运行行为测试 · 输出唯一结论</p>

<p align="center">
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&amp;logoColor=white" alt="Python 3.11+"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/runtime-zero_dependencies-brightgreen" alt="Zero runtime dependencies"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/behavior-Docker_sandbox-2496ED?logo=docker&amp;logoColor=white" alt="Docker sandbox"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-yellow.svg" alt="MIT license"></a>
</p>

---

## ✨ 这是什么

**Agent Skill Check** 是一个面向 AI Agent Skill 的质量门禁。

你可以把它理解成 Skill 的“安检机 + 验收台”：先找危险内容，再确认结构和实际行为。

Skill 不只是一段说明文档。它可能包含脚本、命令、配置和 MCP 工具声明。一个看起来正常的
`SKILL.md`，也可能要求 Agent 读取凭据、关闭审批、下载远程脚本，或者执行与描述完全无关的操作。

Agent Skill Check 把这些风险放进同一条验证流程：

1. **检查结构**：确认 Skill 可以被稳定发现、读取和理解。
2. **扫描安全风险**：发现危险命令、凭据访问、数据外传、提示注入和可疑 MCP 配置。
3. **运行行为测试**：在默认断网、只读的 Docker 沙箱中执行作者声明的测试。
4. **输出唯一结论**：所有证据合并为一个 `PASS` 或 `FAIL`，直接用于人工审核和 CI。

```text
                         ┌──────────────┐
                         │  Agent Skill │
                         └──────┬───────┘
                                │
              ┌─────────────────┼─────────────────┐
              ▼                 ▼                 ▼
       ┌────────────┐    ┌────────────┐    ┌────────────┐
       │  结构检查  │    │  安全扫描  │    │  行为测试  │
       └──────┬─────┘    └──────┬─────┘    └──────┬─────┘
              └─────────────────┼─────────────────┘
                                ▼
                       ┌─────────────────┐
                       │ 统一策略与评分  │
                       └────────┬────────┘
                                ▼
                       ┌─────────────────┐
                       │ PASS  /  FAIL   │
                       └─────────────────┘
```

---

## 🚀 核心能力

| 能力 | 你能得到什么 |
|---|---|
| **静态安全扫描** | 在安装或合并 Skill 之前发现危险 Shell、提权、删除、反向连接、凭据读取和数据外传 |
| **语义与数据流检查** | 对 Python、JavaScript/TypeScript、PowerShell 和 Shell 做有界结构/数据流检查，识别从环境变量、敏感文件流向网络或进程执行的路径 |
| **跨段指令关系** | 发现“先要求安装某 CLI，再给出共享托管或论坛下载页”这类单条命令规则看不到的引导风险 |
| **反混淆检测** | 识别 Base64、十六进制、HTML Entity、URL 编码、零宽字符、同形字符和拆分命令 |
| **Skill 结构校验** | 检查 frontmatter、名称、描述、文件大小、重复字段以及可被 Agent 发现的入口 |
| **MCP 配置检查** | 检查 MCP 命令、环境变量、内联代码、Shell 调用和凭据暴露 |
| **隔离行为测试** | 在 Docker 中运行真实命令，验证退出码、标准输出、错误输出和正则匹配 |
| **受控出站网络** | 声明 `network=true` 时只能经过 Docker 内部网络和 host allowlist 代理，直接出站不可用 |
| **SSRF 与 TLS 防护** | 单次 DNS 解析、公网 IP 限制、连接 IP pinning、TLS 1.2+ 与目标证书/主机名校验 |
| **能力审计** | 检查实际运行中的网络、敏感文件、子进程和文件写入是否超出 manifest 声明 |
| **统一策略** | 使用同一份评分、阈值和阻断规则处理结构、安全与行为结果 |
| **可审计例外** | 使用稳定指纹、负责人、原因和到期时间接受已审核 finding，过期后自动重新阻断 |
| **唯一结论** | 所有检查合并成一个 `PASS` 或 `FAIL`，不再面对互相冲突的多个工具状态 |
| **基准与增量分析** | `--baseline` 只阻断新增 finding；`--cache-dir` 复用与内容哈希、规则锁和工具版本绑定的分析结果 |
| **CI 与 IDE** | 输出 text、JSON、SARIF 和 JUnit；提供 GitHub Action、GitLab、Azure Pipelines、VS Code 与 JetBrains 接法 |

---

## ⚡ 快速开始

### 环境要求

- Python **3.11+**
- 完整行为验证需要 Docker
- 不需要任何第三方 Python 运行时依赖

### 安装

```bash
python -m pip install agent-skill-check
```

从源码安装：

```bash
git clone https://github.com/datouy/agent-skill-check.git
cd agent-skill-check
python -m pip install .
```

确认安装：

```bash
agent-skill-check --version
agent-skill-check --help
```

### 扫描一个 Skill

静态扫描不会执行 Skill 中的任何代码。

```bash
agent-skill-check scan ./my-skill
```

输出 JSON，便于接入自动化：

```bash
agent-skill-check scan ./my-skill --format json
```

只阻断新增 finding，并复用仓库外部缓存：

```bash
agent-skill-check scan ./my-skill \
  --baseline baseline.json \
  --cache-dir ~/.cache/agent-skill-check
```

`--baseline` 中已有的 fingerprint 会标记为 `existing`；新 fingerprint 仍按策略阻断。
缓存只能放在扫描目标之外，并绑定内容、规则锁、忽略项和工具版本；缓存条目经过
HMAC 完整性校验，被修改后会作为 miss 重新分析。

只检查 Git 工作区发生变化的文件：

```bash
agent-skill-check scan . --changed
```

新目录可以先生成策略和行为测试骨架，再检查本机运行环境：

```bash
agent-skill-check init ./my-skill
agent-skill-check doctor
```

`init` 不覆盖已有文件；`doctor` 检查 Python、Git、Docker 客户端、Docker daemon
和默认固定镜像。

### 执行完整验证

```bash
agent-skill-check verify ./my-skill --allow-exec
```

`verify` 会依次完成结构检查、安全扫描和 Docker 行为测试。

```text
Safety scan: PASS (0 findings, 0 errors)
Structure:   PASS (7/7 checks)
Behavior:    PASS (2/2 tests, sandbox=docker)
Score:       100.0/100

Final verdict: PASS (complete=true, exit=0)
```

> `--allow-exec` 是执行行为测试的显式开关。没有它时，代码不会运行，最终结论会因为证据不完整而失败。

---

## 🧭 三种工作模式

| 命令 | 适合场景 | 执行 Skill 代码 | 主要输出 |
|---|---|---:|---|
| `scan` | 快速审查文件、目录、Skill 或 MCP 配置 | 否 | 安全发现与位置 |
| `test` | 开发 Skill 时调试行为测试 | 需要 `--allow-exec` | 测试通过/失败详情 |
| `verify` | 发布、合并和安装前的最终门禁 | 需要 `--allow-exec` | 结构 + 安全 + 行为的统一结论 |

常用命令：

```bash
# 扫描多个目标
agent-skill-check scan ./skills/a ./skills/b ./mcp/config.json

# 只调试行为测试
agent-skill-check test ./my-skill --allow-exec --sandbox docker

# 查看最终解析后的策略
agent-skill-check config ./my-skill

# 查看全部静态规则
agent-skill-check rules list

# 导出带版本、置信度和标签的规则元数据
agent-skill-check rules export

# 查看规则文件 JSON Schema
agent-skill-check rules schema

# 校验内置规则是否与已审查的 lock 一致
agent-skill-check rules verify

# 从多份结果生成趋势统计，或生成脱敏 issue 草稿
agent-skill-check history ./results
agent-skill-check feedback ./result.json --output feedback.md

# 生成 CycloneDX SBOM
agent-skill-check sbom --output sbom.cdx.json

# 输出 JSON Schema
agent-skill-check schema
```

---

## 🔍 安全扫描覆盖

扫描引擎读取 `SKILL.md`、脚本、配置和 MCP 文件，检查：

- 下载后直接执行、管道执行和远程脚本引导；
- `rm -rf`、根目录删除、世界可写权限和危险提权；
- 反向 Shell、命令注入和可疑网络连接；
- SSH、云凭据、钱包、浏览器配置等敏感文件访问；
- 环境变量收集、编码外传和隐藏的数据发送；
- 提示注入、安全规则绕过、自动批准与关闭沙箱；
- typosquatting、仿冒包名和不可信安装来源；
- “安装 CLI”和共享托管下载地址之间的跨段指令关系；
- MCP Shell、内联代码、危险参数和明文密钥；
- Unicode、编码与命令混淆。

每个 finding 都包含：

- 严重级别；
- 规则 ID；
- 稳定的 `sha256:` fingerprint；
- 文件与行号；
- 风险说明；
- 修复建议。

示例：

```text
[CRITICAL] curl-pipe-shell  SKILL.md:16:5
curl downloads a remote script and pipes it directly into a shell.
fix: Download first, audit the script, then run with a pinned checksum.
```

---

## 🧪 声明式行为测试

在 Skill 目录添加 `skill.tests.json`：

```json
{
  "name": "hello-skill",
  "description": "A minimal behavior suite.",
  "tests": [
    {
      "name": "greets Alice",
      "type": "script",
      "command": "python hello.py Alice",
      "expect": {
        "exit": 0,
        "stdout_contains": ["Hello, Alice"],
        "stderr_empty": true
      }
    }
  ],
  "capabilities": {
    "network": false,
    "file_write": false,
    "subprocess": false,
    "sensitive_files": false
  }
}
```

支持以下断言：

| 字段 | 用途 |
|---|---|
| `exit` | 检查进程退出码 |
| `stdout_contains` | 检查标准输出是否包含指定文本 |
| `stdout_regex` | 使用正则表达式检查标准输出 |
| `stderr_empty` | 要求标准错误为空 |

`capabilities` 声明测试允许出现的能力。未声明的网络连接、敏感文件访问或子进程启动
会直接造成 capability violation，即使脚本捕获异常并正常退出也不能绕过。默认允许
写入临时工作目录和启动测试所需的子进程，默认禁止网络及敏感文件访问。
审计事件超过上限时会 fail closed，避免攻击者用大量无风险事件把后续证据挤出报告。

行为测试默认在受限 Docker 容器中运行：

- 禁止网络访问；
- 需要网络时，通过独立的双网络代理容器按 host allowlist 放行；
- 审计事件发送到独立收集容器，测试容器不能直接改写事件文件；
- 根文件系统只读；
- Skill 源目录只读挂载；
- 使用非 root 用户；
- 丢弃 Linux capabilities；
- 限制 CPU、内存、PID 和临时存储；
- 超时和超量输出会终止整棵测试进程树；
- 测试结束后自动清理容器。

宿主安装并注册 gVisor `runsc` 后，可以将策略设置为
`sandbox.backend = "gvisor"`。所有 Skill、代理和审计容器都会显式使用
`--runtime=runsc`；`doctor` 会显示可用 runtime，并在缺少 `runsc` 时给出警告。
Docker Desktop 默认不包含 gVisor，因此该边界必须单独部署和验证。

Python 测试还会加载只读审计钩子并记录阻断事件。该钩子是应用层尽力审计，不能检测
原生代码的任意系统调用，也可能被 `python -I` 等显式绕过方式跳过；正式处理高危 Skill
仍需独立进程、容器或 VM 边界。

开发阶段可以使用 `--sandbox tempdir` 快速调试；不可信 Skill 的正式验收应使用
Docker 或 gVisor。Docker 仍共享宿主内核，多租户或已知恶意代码应使用独立 VM。

---

## ⚙️ 一套策略，一个结论

在项目中放置 `agent-skill-check.toml`：

```toml
[policy]
pass_score = 70
fail_on = "HIGH"
require_structure = true
require_tests = true

[scan]
max_files = 500
max_file_size = 1000000
ignore = []

[[scan.exceptions]]
rule = "curl-pipe-shell"
owner = "security-team"
reason = "Reviewed release fixture with a pinned installer."
expires = "2027-01-31"
path = "examples/release-fixture/SKILL.md"
fingerprint = "sha256:..."

[sandbox]
backend = "docker"
timeout_seconds = 15
docker_image = "python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
network_allowlist = []
```

策略会从 Skill 目录之上自动发现，也可以通过 `--config` 显式指定。Skill 自己携带的
`agent-skill-check.toml` 默认不是可信策略来源；只有可信本地开发才能显式使用
`--allow-local-policy`。结果会记录 `policy.source_trust` 和来源原因。

例外必须填写 `owner`、`reason`、`expires`，以及 `path` 或 `fingerprint` 中至少一个。
`path` 支持相对 glob；`fingerprint` 不随行号移动而变化。过期例外、未命中的例外和未知
规则 ID 都会出现在结果中，未知规则 ID 会让扫描变成 incomplete 并返回退出码 `2`。

### 退出码

| 退出码 | `verdict` | `complete` | 含义 |
|---:|---|---|---|
| `0` | `PASS` | `true` | 所需检查全部完成并通过 |
| `1` | `FAIL` | `true` | 检查完成，但存在阻断问题 |
| `2` | `FAIL` | `false` | 配置、读取、扫描、Docker 或行为证据不完整 |

CI 不需要理解多个组件的内部状态，只需要读取顶层结论和退出码。

同一结果还可以输出 SARIF 或 JUnit：

```bash
agent-skill-check scan ./my-skill --format sarif > agent-skill-check.sarif
agent-skill-check scan ./my-skill --format junit > agent-skill-check.xml
```

更多 GitLab、Azure Pipelines、VS Code 和 JetBrains 接法见
[INTEGRATIONS.md](INTEGRATIONS.md)。

---

## 🔌 接入 CI

### GitHub Actions

```yaml
name: Skill gate

on:
  pull_request:
  push:

jobs:
  verify-skill:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: datouy/agent-skill-check@v0.2.0
        with:
          path: skills/my-skill
          mode: verify
          allow-exec: "true"
          format: sarif
```

### pre-commit

```yaml
repos:
  - repo: https://github.com/datouy/agent-skill-check
    rev: v0.2.0
    hooks:
      - id: agent-skill-check-scan
```

pre-commit hook 只执行静态扫描，不会运行 Skill 代码。

### 普通 CI

```bash
python -m pip install .
agent-skill-check verify ./my-skill --allow-exec --format json
```

退出码可以直接控制流水线：

- `0`：允许继续；
- `1`：存在安全或行为问题；
- `2`：证据不完整，拒绝放行。

---

## 🔒 安全模型

Agent Skill Check 区分“通过已知检查”和“绝对安全”：

- 静态规则用于发现可识别的高风险模式；
- 同一项目内的安装命令会保留 finding，但由于来源关系更明确而降低默认阻断级别；
- 行为测试只覆盖 Skill 声明的测试用例；
- capability audit 是 Python 审计钩子的尽力覆盖，不是完整系统调用沙箱；
- Docker 提供隔离和资源控制，但共享宿主内核；
- gVisor 是可选支持路径，本仓库的托管 Linux CI 在没有专用 runner 时不能证明真实
  `runsc` 执行；
- 高风险 Skill 仍应结合人工审计、独立扫描器和运行时权限控制。

完整边界与建议见 [SECURITY.md](SECURITY.md)。

---

## 🧱 项目结构

```text
agent_skill_check/
├── scanner/       静态安全扫描
├── evaluator/     结构检查、行为测试、能力审计与进程控制
├── changed.py     Git 增量文件选择
├── bootstrap.py   初始化与环境诊断
├── baseline.py    新增 finding 基线
├── feedback.py    脱敏问题报告
├── history.py     历史结果与趋势统计
├── sbom.py        CycloneDX SBOM
├── rule_governance.py 规则锁、digest 与审查记录
├── schemas/       结果和规则 JSON Schema
├── config.py      策略发现与校验
├── service.py     检查编排、评分与最终判定
└── cli.py         命令行入口
```

进一步阅读：

- [ARCHITECTURE.md](ARCHITECTURE.md)：模块边界、数据流与判定模型
- [SECURITY.md](SECURITY.md)：信任边界、沙箱限制与漏洞报告
- [VALIDATION.md](VALIDATION.md)：自动化测试、Docker 隔离与外部语料结果
- [RULE_GOVERNANCE.md](RULE_GOVERNANCE.md)：规则审查、锁文件与外部 reviewer 边界
- [INTEGRATIONS.md](INTEGRATIONS.md)：更多 CI 与编辑器接入
- [CHANGELOG.md](CHANGELOG.md)：版本变更

---

## 🛠️ 开发

```bash
python -m unittest discover -s tests -v
python -m ruff check .
python -m mypy
python -m coverage run --branch -m unittest discover -s tests -v
python -m coverage report
python benchmarks/run_benchmark.py --min-severity LOW
python -m build
python -m twine check dist/*.whl dist/*.tar.gz
```

仓库包含：

- 静态扫描与反混淆测试；
- Python AST、JavaScript/TypeScript、PowerShell、Shell 数据流、文件覆盖和
  fail-closed 回归测试；
- Agent 轨迹、MCP 工具权限、多轮输出和安全绕过回归；
- 增量缓存、baseline、趋势、反馈、规则锁和 CycloneDX SBOM 测试；
- 真实 Docker 隔离测试；
- 受控出站代理、严格结果 Schema、lint、类型和覆盖率检查；
- 进程树、超时和输出上限测试；
- 恶意、良性及 MCP 回归样本；
- wheel、sdist 和干净环境安装验证。

---

## 📄 License

MIT License。可以用于个人、团队和商业项目。

<p align="center"><strong>先验证，再安装；先看懂，再放行。</strong></p>
