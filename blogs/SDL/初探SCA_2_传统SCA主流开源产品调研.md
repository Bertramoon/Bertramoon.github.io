---
title: 初探SCA（二） 传统SCA主流产品调研
date: 2026/12/14
tags:
  - 应用安全
  - SCA
categories:
  - SDL
---

> 本文只整理我调研的部分核心产品，不代表没有更优秀的产品

传统SCA（区别于AI原生SCA）解决的问题是：**企业如何知道正在使用哪些存在风险的开源组件？**

## 一、产品横向对比

| 评估维度                     | Dependency-Track                                             | Trivy OSS                                                    | OSV-Scanner                                                  | Dependency-Check                                             | Syft + Grype + Grant【AI调研】                               | OpenSCA SaaS（含OpenSCA CLI）                                | OpenSCA 源鉴【AI调研】                                       | 墨菲SCA【AI调研】                                            |
| ---------------------------- | ------------------------------------------------------------ | ------------------------------------------------------------ | ------------------------------------------------------------ | ------------------------------------------------------------ | ------------------------------------------------------------ | ------------------------------------------------------------ | ------------------------------------------------------------ | ------------------------------------------------------------ |
| 集中式项目管理               | 强                                                           | 不支持                                                       | 不支持                                                       | 不支持                                                       | 不支持                                                       | 一般。支持在线集中管理，但能力远不如Dependency-Track         | 强。功能比OpenSCA SaaS更丰富，管理能力更强                   | 强。有团队、项目组、项目、扫描历史、资产视图、结果分享，以及组织级和项目级策略。适用于集中做多仓库治理 |
| 组件识别准确性               | 取决于上游SBOM 质量                                          | 较强。具体取决于扫描的对象                                   | 较强。根据上游情报落地到OSV.dev数据库并做统一维护，优势是漏洞版本范围和生态匹配精度更高 | 中等。通过CPE识别进行匹配，因此天然存在准确度不如PURL的情况  | 识别手段较全，准确性取决于输入。 Syft 按生态解析锁文件、安装元数据、制品和镜像。Java 可递归识别嵌套 JAR 中的 Maven 元数据 | 依赖输入，表现分化。对于npm锁文件、jar包和python的requirements.txt识别能力较弱 | 识别手段较全，预计识别能力较强。覆盖包管理器解析、源码同源、哈希和结构特征匹配、二进制、容器及运行时组件。公开资料未给出可横向比较的准确率或召回率 | 识别手段较全，公开资料不足以量化准确率。支持包管理文件解析和构建解析，以及源码、二进制同源分析、容器、固件检测。Maven、Gradle 等场景依赖构建环境和私服配置 |
| 漏洞情报能力                 | 支持多源镜像（NVD、OSV、GHSA等）、内置第三方分析器（Synk、Trivy、Checkmarx等）和私有漏洞库 | 使用 Trivy 漏洞数据库，不可自定义                            | 较强。OSV.dev 聚合情报、精确版本范围匹配                     | 较强。NVD 为主，多个生态专项情报补充                         | 多源聚合。接入 GHSA、NVD、Debian、Ubuntu、Alpine、Red Hat 等来源 | 支持厂商云库和本地自定义库，兼容CVE、CWE、NVD、CNVD、CNNVD，优势是国内情报源较丰富 | 支持多源情报和资产联动。 支持 CVE/NVD、CNNVD、CNVD、CWE 编号查询，联动 XSBOM 投毒、漏洞和停服断供情报，新情报可回查历史 SBOM | 多源情报加厂商研判。官方列出 CVE/NVD、CNNVD、CNVD、CAVD，并提供自研情报、影响版本、利用条件和修复信息 |
| SBOM 生成                    | 无原生扫描生成。支持从项目库存导出CycloneDX SBOM             | 支持                                                         | 支持。不过，生成的SBOM中虽然可列出已识别的传递组件信息，但是不导出依赖关系，例如CyCloneDX中没有dependencies字段 | 不支持                                                       | 支持。Syft 可从目录、制品及容器镜像生成 Syft JSON、SPDX JSON/tag-value、CycloneDX JSON/XML | 较强，支持多种格式，包括SPDX、CycloneDX、SWID、DSDX、BOM-SW  | 支持按项目或应用生成和导出。 官方明确列出 SPDX、CycloneDX、SWID、DSDX、BOM-SW | 支持。可从源码、二进制、镜像生成清单，公开文档明确有树状依赖视图和 Excel 导出，也记录了客户端 sbom 命令 |
| SBOM 导入                    | CycloneDX                                                    | 根据CycloneDX/SPDX进行组件漏洞识别                           | 根据CycloneDX/SPDX进行组件漏洞识别                           | 不支持                                                       | 支持。 Grype 可直接扫描 Syft JSON、SPDX JSON/XML/tag-value、CycloneDX JSON/XML | 支持通过SPDX、CycloneDX、SWID、DSDX、BOM-SW格式进行扫描识别  | 支持导入、风险扫描和清单对比                                 | 企业版明确列有「组件清单」接入。公开资料未说明能否直接上传第三方 SPDX 或 CycloneDX 并保留依赖关系后重新扫描 |
| 许可证检测                   | 支持许可证声明解析和合规策略。源码许可证发现依赖上游扫描     | 支持，但对于双许可证等复杂场景识别准确度不足                 | 支持，但识别能力一般。采用deps.dev 元数据 + SPDX 白名单，整体识别能力弱于Trivy | 不支持                                                       | 支持识别与策略门禁。 Syft 采集包元数据及部分许可证文件证据，Grant 可按许可证类别、允许规则、缺失或未知许可证拦截，并解析 SPDX 表达式的 AND、OR、WITH。覆盖深度随输入和生态变化 | 支持基础识别。 SaaS 实测显示 MIT、Apache-2.0 等许可证及风险信息。手工提供的 MIT OR Apache-2.0 未保留，说明其可能不会直接扫license文件进行识别 | 支持组件许可、兼容性和冲突分析，以及许可证黑白名单           | 支持许可识别、冲突判断和合规治理。资料覆盖源码、二进制、固件和代码片段级许可风险 |
| 组件级可达性                 | 不支持                                                       | 不支持                                                       | Go/Rust/Jar包 的有限分析支持                                 | 不支持                                                       | 不支持                                                       | 不支持                                                       | 支持依赖链路分析和运行时组件追踪。 可沿图谱追溯上下游，也可使用探针识别实际加载的第三方组件 | 支持区分线上依赖和可触发漏洞。有相应标签、筛选和组件引入路径 |
| 函数级可达性                 | 不支持                                                       | 不支持                                                       | Go 支持，Rust 实验性                                         | 不支持                                                       | 不支持                                                       | 不支持                                                       | 4.9 已公开确认。 可展示入口到漏洞函数的调用链，并区分「可达」与「外部可达」。完整语言和框架覆盖未公开 | 支持。官网确认分析代码调用关系，版本文档有漏洞触发路径。厂商方案明确列出 Java、JavaScript 的缺陷组件真实调用分析 |
| 数据流可达性                 | 不支持                                                       | 不支持                                                       | 不支持                                                       | 不支持                                                       | 不支持                                                       | 不支持                                                       | 部分公开证据。 4.9 展示了 Java 场景的外部可达判断。通用跨函数污点追踪、净化识别及覆盖范围未确认 | 支持                                                         |
| 修复建议                     | 只显示受支持仓库的最新版本。修复说明随漏洞情报来源而异       | 主要提供漏洞修复版本升级建议                                 | 支持显示修复版本，实验性 fix 针对npm、maven等部分语言生态可计算升级方案并应用修改 | 较弱。主要停留在漏洞报告层面                                 | 提供修复版本建议和修复状态                                   | 实测支持按漏洞给出最小安全修复版本和处置建议或临时缓解措施   | 支持升级推荐和影响分析。 可衡量候选版本对组件及子依赖漏洞的修复收益，并考虑兼容性、生命周期、许可变更。部分漏洞可提供社区或厂商补丁 | 支持多种修复路径。提供最小修复版本、升级兼容性评分、IDE 一键修复，以及配置修改或虚拟补丁等非升级方案 |
| EPSS                         | 支持                                                         | 不支持                                                       | 不支持                                                       | 不支持                                                       | 支持                                                         | 不支持                                                       | 4.9版本已确认支持                                            | 未确认原生支持                                               |
| KEV                          | v5.1起原生支持                                               | 不支持                                                       | 不支持                                                       | 支持                                                         | 支持                                                         | 不支持                                                       | 未确认                                                       | 未确认原生支持                                               |
| 软件供应链攻击防护           | 一般。支持已知恶意包检测、哈希比对两项基础防护               | 弱。防护能力有限，官方明确把供应链攻击防护能力置于商业版高级功能中 | 较弱，主要是发现已知恶意包                                   | 弱。基本不支持组件漏洞识别之外的检测能力，不支持包括哈希校验、恶意包检测等基础防护能力 | 较弱。Grype 可匹配已进 GHSA 的部分已知恶意包                 | 较弱。实测支持已知投毒版本匹配                               | 支持检测和阻断。 官网列出已知恶意组件和投毒检测、镜像恶意文件检测、私服仓库入库/出库拦截及 CI/CD 门禁 | 支持投毒检测。4.0 增加 Skills 安全检测。Nexus、JFrog 在拉取时实时拦截风险组件、按黑白名单准入，属于 源安全网关 |
| VEX                          | 支持CycloneDX VEX                                            | 支持在扫描时消费 VEX 并据此过滤结果                          | 不支持原生VEX。有自己的忽略规则标记能进行过滤                | 不支持原生VEX。有自己的XML格式文件误报抑制规则               | 支持。Grype 接收 OpenVEX 和 CSAF VEX                         | 不支持                                                       | 支持                                                         | 未确认原生支持                                               |
| Gitlab CI集成                | 先通过其他工具生成SBOM，再通过API调用提交SBOM到Dependency-Track | 在 GitLab CI 中运行 CLI                                      | 在 GitLab CI 中运行 CLI                                      | 在 GitLab CI 中运行 CLI                                      | 运行三套 CLI，归档 SBOM/报告，用 Grype 严重级别及 Grant 许可策略做门禁 | 在 GitLab CI 中运行 CLI                                      | 提供 GitLab CI Pipeline 脚本                                 | 企业版原生支持。不依赖Gitlab CI，通过提供Gitlab地址和访问密钥，在平台上选择需要扫描的项目 |
| API集成                      | 具备完整的REST API，覆盖SBOM上传和导出、查询发现、审计等     | 主要通过 CLI、结构化报告及 Client-Server 模式集成。后者用于扫描架构，并不是Dependency-Track那种面向项目、资产和漏洞生命周期管理的 REST API | CLI、Go SDK、实验性 MCP 三种接入方式                         | CLI、Maven/Gradle 插件、报告输出                             | 支持。 CLI 可在内网运行。Grype 可用预置漏洞库离线扫描或指向内部数据库镜像。若开启 Maven 等远程元数据补全，需提供相应内网源或关闭联网查询 | CLI、SaaS 同步                                               | 支持REST API，包括提交扫描、查询任务状态、拉取检测结果、查询质量门禁状态 | 支持对外API。版本文档明确列出按团队触发扫描、获取任务详情和历史组件、读取依赖路径、最小修复版本和许可证，以及安全问题相关接口 |
| 内网部署                     | 在内网部署前端、API 服务和 PostgreSQL。API 可经 HTTP 代理访问外部源，也可使用内部漏洞情报镜像和包仓库 | CLI 或 Client/Server 均可部署在内网。可从私有 OCI 仓库拉取待扫镜像和数据库，Java 项目也可配置内网 Maven 镜像 | 可在内网运行 CLI，用 --offline-vulnerabilities 将漏洞查询切到本地库。其他功能仍可访问外部服务，例如 Maven 传递依赖解析可指向内网仓库 | 可通过代理访问 NVD、建设内网 NVD 镜像，或由一个更新节点维护中央数据库。Java CLI 扫描可用内网 Nexus／Artifactory 补充 JAR 元数据 | 支持。Grype 可用预置漏洞库离线扫描或指向内部数据库镜像。若开启 Maven 等远程元数据补全，需提供相应内网源或关闭联网查询 | 支持                                                         | 确认有本地部署版                                             | 支持私有化部署方式                                           |
| 多语言组件识别               | 广。组件发现取决于上游SBOM生成器，漏洞覆盖取决于对应生态的情报与匹配能力 | 广。核心覆盖 Java、JavaScriptt、Python、Go、.NET、Rust、PHP、Ruby。另覆盖部分 C/C++、Dart、Swift、Elixir、Julia 输入 | 较广。核心覆盖 Java、JavaScript、Python、Go、Rust、.NET、PHP、Ruby，另支持 Conan、Dart、Elixir、Haskell、R | 一般。成熟支持以Java、.NET和 JavaScript为主，也有 Ruby Bundler Audit。Python、Go、PHP、Dart、Swift 等分析器仍属实验性 | 广。Syft 覆盖 Java、JavaScript、Python、Go、.NET、Rust、PHP、Ruby，以及 Debian、RPM、Alpine 等系统包 | 一般。但覆盖了主流语言，包括Java、JavaScript、PHP、Ruby、Go、Rust、Erlang、Python | 广。手册列出 Maven、PyPI、GoMod、npm、NuGet、Composer、RubyGems、CocoaPods 等组件库生态。4.9 公告里的 84 种语言对应代码同源引擎，依赖解析和可达性需按各自的语言矩阵验收 | 广。企业版文档列出 Java、Go、JavaScript/TypeScript、Python、PHP、Ruby、.NET/C#、C/C++、Rust、Swift、Kotlin、Scala、ArkTS、Lua 等 |
| AI降噪                       | 不支持                                                       | 不支持                                                       | 不支持                                                       | 不支持                                                       | 不支持                                                       | 不支持                                                       | 支持基于可达性、依赖路径和情报确定修复优先级                 | 明确披露 AI 降噪，结合可达性和项目上下文做研判与排序         |
| MCP接入支持                  | 有社区实现。未见官方原生 MCP                                 | 官方开源插件trivy-mcp，支持 stdio、Streamable HTTP、SSE      | 内置实验性 MCP，可扫描源码目录中的依赖、查询漏洞详情         | 不支持                                                       | 不支持                                                       | 不支持                                                       | 渠道资料披露支持 Claude Code、Cursor，通过 stdio / SSE 调用扫描 | 支持                                                         |
| 开源代码同源识别（源码溯源） | 不支持                                                       | 不支持                                                       | 有限支持，覆盖 C/C++                                         | 有限支持，依赖特定文件特征                                   | 不支持                                                       | 不支持                                                       | 支持文件级和片段级溯源                                       | 支持文件级和片段级溯源                                       |

### Dependency\-Track

官网：https://dependencytrack\.org

#### 漏洞情报能力——内置多源，可扩展

![image-20261214220720712](初探SCA_2_传统SCA主流开源产品调研.assets/image-20261214220720712.png)

除了漏洞情报源之外，也可以直接调用外部分析器，将SBOM提交给外部分析器进行分析

> 这些外部分析器对应的产品往往是不公开自己的漏洞库的，只提供扫描能力，采用这种外部分析器的设计，就能实现调用外部SCA产品进行分析的能力。可以看到分析器中有一个Internal，这个就是内置的默认分析器，其使用的情报源就是上面我们所配置的
>

![image-20261214220753901](初探SCA_2_传统SCA主流开源产品调研.assets/image-20261214220753901.png)

#### 许可证策略

如下所示，可以定义组件License的筛选策略，支持多个筛选条件类型

![image-20261214220828316](初探SCA_2_传统SCA主流开源产品调研.assets/image-20261214220828316.png)

创建策略后，之后上传的项目，就会进行策略评估，命中的组件就能在"Policy Violation Audit"中查阅

![image-20261214220839996](初探SCA_2_传统SCA主流开源产品调研.assets/image-20261214220839996.png)

在项目视图中，也能看到

![image-20261214220903730](初探SCA_2_传统SCA主流开源产品调研.assets/image-20261214220903730.png)

#### EPSS和KEV检测

能在项目试图中查看具体组件的EPSS数据和KEV情况

![image-20261214220919665](初探SCA_2_传统SCA主流开源产品调研.assets/image-20261214220919665.png)

#### 漏洞策略——自动化处置漏洞

可以通过定义漏洞策略，筛选对应组合的漏洞用于自动化处置

![image-20261214220933537](初探SCA_2_传统SCA主流开源产品调研.assets/image-20261214220933537.png)

![image-20261214220947339](初探SCA_2_传统SCA主流开源产品调研.assets/image-20261214220947339.png)

### Trivy

官网：[https://trivy\.dev](https://trivy.dev)

#### 常用命令

比较简单，命令少。用于SCA主要的命令就是以下的：

```Bash
# 扫描本地项目
trivy fs .

# 只扫描依赖漏洞
trivy fs --scanners vuln .

# 许可证
trivy fs --scanners license .

# 全量文件级许可证扫描
trivy fs --scanners license --license-full .

# 生成 CycloneDX SBOM
trivy fs --format cyclonedx --output sbom.json .

# 生成 SPDX SBOM
trivy fs --format spdx-json --output sbom-spdx.json .

# 使用comprehensive模式生成SBOM
# 能够对一些模糊的版本进行简单推测，例如"requests>=2.34.2"会被推测为2.34.2版本
trivy fs --detection-priority comprehensive --format cyclonedx --output sbom.json .

# 扫描已有 SBOM
trivy sbom sbom.json

# 只输出高危、严重漏洞
trivy fs --severity HIGH,CRITICAL .

# 只显示存在修复版本的漏洞
trivy fs --ignore-unfixed .

# 输出 JSON 扫描报告
trivy fs --format json --output report.json .

# 将 JSON 报告转换为 SARIF
trivy convert --format sarif --output report.sarif report.json

# CI/CD：发现漏洞时返回非零退出码
trivy fs --exit-code 1 --severity HIGH,CRITICAL .
```

#### 扫描对象

| 扫描对象          | 主要依据                                           |
| ----------------- | -------------------------------------------------- |
| npm 项目源码      | `package-lock.json` 等锁文件（`package.json`无效） |
| 已安装的 npm 包   | `node_modules` 中各包的元数据                      |
| Python 项目源码   | `requirements.txt`、支持的锁文件                   |
| Python 已安装环境 | `site-packages` 中的安装元数据                     |
| Maven 项目源码    | `pom.xml`                                          |
| Java JAR          | JAR 内部元数据及 Java 索引库                       |

主要的不足：

- 扫描Python源码时，如果扫描的是`requirements.txt`等非锁文件，则会存在部分扫描失败，因为无法识别版本。例如，`requests==2.19.1`能扫描成功，而`requests>=2.19.1`会扫描失败，结果中不包含该组件

- 扫描npm源码时，只会扫描锁文件。如果只存在`package.json`，则会直接跳过扫描。这一点跟Python有所区别，Python是扫描不完整，npm是直接跳过扫描。因此，只能扫描比较规范的存在lock文件的npm源码

#### 漏洞情报能力

Trivy OSS的漏洞情报来自公开情报数据，不具备商业产品那样准确的情报，属于能用但算不上好用的等级。并且，虽然号称有NVD、GHSA、OSV、GitLab Advisories、OS 厂商公告等多个情报来源，但Java、JS和Python主要还是采集自GitHub Advisory Database，并且也不具备EPSS

#### 许可证检测准确性

- 默认的标准模式只解析包管理器元数据及可用的许可证信息

- 完整模式额外扫描 LICENSE、源码、Markdown、文本文件，通过许可证文本分类器识别，但也存在误识别等问题

此外，复杂情形仍需人工或专业策略处理，例如双许可证（MIT OR GPL）、许可证表达式、修改后的许可证文本、Copyleft 义务，以及静态链接和动态链接带来的合规差异。

**结论：** Trivy 的标准模式适合读取组件元数据中的许可证声明；full 模式能补充识别许可证正文和完整源码头部，但两种模式都不能保证识别所有许可证，也不会自动判定声明与正文是否一致

### OSV\-Scanner

![image-20261214221000073](初探SCA_2_传统SCA主流开源产品调研.assets/image-20261214221000073.png)

#### 常用命令

```Bash
# 扫描当前项目（递归）
osv-scanner scan -r .

# 扫描指定目录
osv-scanner scan -r ./my-project

# 扫描指定 Lockfile
osv-scanner scan -L package-lock.json

# 输出 JSON
osv-scanner scan -r . --format json --output-file report.json

# 输出 SARIF
osv-scanner scan -r . --format sarif --output-file report.sarif

# 输出 CycloneDX SBOM（包含全部组件）
osv-scanner scan -r . --format cyclonedx-1-7 --all-packages --output-file sbom.json

# 输出 SPDX SBOM
osv-scanner scan -r . --format spdx-2-3 --all-packages --output-file sbom.spdx.json

# 输出 HTML
osv-scanner scan -r . --format html --output-file report.html

# 启动本地 HTML 报告服务（默认 8000 端口）
osv-scanner scan -r . --serve

# 扫描并统计许可证
osv-scanner --licenses .

# 设置许可证白名单
osv-scanner --licenses="MIT,Apache-2.0,BSD-3-Clause" .

# 启用所有支持语言的可达性调用分析
osv-scanner scan --call-analysis=all -r .

# npm：原地修改 Lockfile
osv-scanner fix --strategy=in-place -L package-lock.json

# npm：放宽依赖版本约束并重新生成 Lockfile
osv-scanner fix --strategy=relax -M package.json -L package-lock.json

# Maven：通过 dependencyManagement 覆盖依赖版本
osv-scanner fix --strategy=override -M pom.xml
```

#### 许可证检测

![image-20261214221013194](初探SCA_2_传统SCA主流开源产品调研.assets/image-20261214221013194.png)

### OpenSCA SaaS

![image-20261214215814714](初探SCA_2_传统SCA主流开源产品调研.assets/image-20261214215814714.png)

#### 集中式项目管理

明显比Dependency\-Track弱许多，只有简单的项目管理和资产管理，信息量少，不支持多个条件或者角度进行查询和聚合，菜单也非常简陋

![image-20261214215845387](初探SCA_2_传统SCA主流开源产品调研.assets/image-20261214215845387.png)

## 二、商业SCA的主要优势

- **覆盖更复杂的交付物**。源鉴公开支持源码、二进制、镜像和运行态分析，墨菲公开支持源码和二进制深度检测。对外采软件、拿不到源码的交付件、固件和改名嵌入的组件，这类能力比多接一个漏洞库更有用

- **缩短从发现到修复的时间**。源鉴用可达性和依赖路径排优先级，墨菲进一步提供升级兼容性分析和修复建议。对需要逐条核查、担心升级破坏业务的团队，这些功能直接减少研判和修复工作

- **提供持续运营和交付支持**。例如情报订阅、重大事件应急和受影响资产定位，相当于请了一个团队帮自己外包这部分工作

## 三、开源组合选型建议

对于开源产品来说，在漏洞情报、可达性分析、供应链防护、开源代码同源识别、AI降噪、AI原生扫描等更深入的技术或功能方面存在缺失或不足。在这个条件下，一般来说能满足的实际需求场景是：**能快速识别使用某一组件某一版本的项目**、能审计所有项目中使用的组件及风险情况。

因此，推荐的工具组合是Dependency\-Track \+ Trivy OSS。Dependency\-Track作为集中管理平台满足实际需求，Trivy OSS作为SCA扫描器扫描源码/产物生成SBOM并上报Dependency\-Track做集中管理。Trivy OSS并不是最优秀的，但是是最均衡的，其次可以考虑cdxgen动态模式。

其他扫描器的主要问题：

- OSV\-Scanner：能够识别更多 Maven 组件，但实测生成的 SBOM 缺少依赖关系和许可证缺失问题

- OpenSCA CLI：输出的SBOM存在依赖关系导出异常、许可证缺失等问题

- cdxgen：动态模式需要开启对应的构建环境，不适合多语言的场景，另外组件依赖存在重复引用问题
