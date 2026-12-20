# keyclaw

<!-- languages:begin -->
[English](README.md) · [Русский](README.ru.md) · **中文** · [Español](README.es.md)
<!-- languages:end -->

[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)
[![CI](https://github.com/oxidestack/keyclaw/actions/workflows/ci.yml/badge.svg)](https://github.com/oxidestack/keyclaw/actions/workflows/ci.yml)

用 Rust 重新实现的 [Keycloak](https://www.keycloak.org)™ 26.5.3。目标是可直接替换（drop-in）：相同的 HTTP 行为、
相同的 PostgreSQL 表结构和存储格式、相同的容器镜像布局、命令行和配置，使客户端、现有数据库和部署无需修改即可
使用 keyclaw，并以一个原生可执行文件取代 JVM。

**状态：尚未完成。** 这是一个进行中的项目，按现状公开，以便开发在公开环境中继续。请勿将它交给真实用户，也不要
存放真实数据。Keycloak 的大部分功能已经移植并与真实服务器对照检查，其余部分仅部分实现或尚未实现。
[`docs/divergences.md`](docs/divergences.md) 列出了与 Keycloak 26.5.3 已知的差异；其中每一行都是待完成的工作，
而不是可接受的差异。

目前已有的内容（按此代码树统计）：

- 1100 多个预言机（oracle）场景（`tests/scenarios/`）和约 170 个进程场景（`tests/process/`），均从真实的
  Keycloak 26.5.3 镜像录制，并针对 keyclaw 重放；
- 针对 PostgreSQL、MySQL、SQL Server、Oracle 和内嵌 H2 文件存储的数据库测试套件，用于比较表结构和存储行与
  Keycloak 写入的是否一致；
- 在两个镜像上运行 Keycloak 自身测试套件和第三方客户端测试套件的驱动脚本（`upstream-tests/`、
  `consumer-tests/`）；
- 由此代码树构建并与 Keycloak 镜像对照检查的容器镜像（`make image`）。

上游测试套件通过多少，这里不作说明：它要靠运行来测量，数字随每次提交而变化。

## 如何测试

Keycloak 26.5.3 本身，即镜像 `quay.io/keycloak/keycloak:26.5.3`，是参照标准（*oracle*）：当它、上游文档和本仓库
不一致时，以 oracle 为准。每一次行为变更都从询问 oracle 开始。

1. **Oracle 场景**（`tests/scenarios/<name>.json` 与 `<name>.golden.json`）：针对按场景选项启动的服务器重放的
   一系列请求。基准答案从 oracle 镜像录制；比较时头部名称、大小写和顺序都必须完全一致。
2. **进程场景**（`tests/process/`）：`kc.sh` 调用，包括退出码和错误语义。
3. **上游测试套件**：Keycloak 自身的测试套件，不作修改，分别在 oracle 和 keyclaw 上运行，并比较逐项结果
   （`upstream-tests/`）。
4. **消费者测试套件**：第三方客户端的测试套件，在两个镜像上运行（`consumer-tests/`）。

## 快速开始

克隆时带上子模块：`upstream/keycloak` 是 Keycloak 在标签 `26.5.3` 的源码（只读参考），`crates/` 存放移植的
Java 库。

```sh
git clone --recursive https://github.com/oxidestack/keyclaw.git
cd keyclaw
```

如果克隆时没有加 `--recursive`，请执行一次 `git submodule update --init`。

需要: 当前稳定版 Rust 工具链（CI 使用 1.98）和 `git`.

```sh
cargo build --release     # 服务器；Rust 版本为 2024 edition
cargo test                # 单元测试，以及针对 keyclaw 重放的 oracle 场景
```

`cargo test` 重放已录制的基准答案，不需要 Keycloak 容器，但部分场景会启动辅助容器（目录服务器、数据库），需要
Docker；`KEYCLOAK_RS_NO_DOCKER=1` 会跳过这些场景并列出名称。按名称子串运行单个场景：

```sh
KEYCLOAK_RS_SCENARIO=health cargo test --test oracle
```

要把实际答案写入某个目录以便与基准比对，请加上 `KEYCLOAK_RS_DUMP=<dir>`。

使用 Docker：

```sh
make image                # 可直接替换的镜像，标签为 keycloak-rs:26.5.3
make oracle               # 手动探索用的 Keycloak 26.5.3（start-dev，admin/admin，:28080）
make record               # 从 oracle 重新录制基准答案（很慢：每个场景一个容器）
make upstream-tests UPSTREAM_TARGET=rs TRANCHE=smoke   # 在 keyclaw 上运行 Keycloak 自身套件的一部分
```

重型测试套件很慢并且会启动大量容器；项目在 pull request 上通过 GitHub Actions 运行它们，而不是在开发者的机器上
运行（[CONTRIBUTING.md](CONTRIBUTING.md)）。

项目已从 keycloak-rs 更名为 keyclaw；镜像、`KEYCLOAK_RS_*` 变量和文档的更名尚未完成，因此这些旧名称仍会出现。

## 参与和获取帮助

[CONTRIBUTING.md](CONTRIBUTING.md) 说明如何构建、测试和提交修改；提交需要签署（[DCO](https://developercertificate.org/)）。
缺陷和想法请提交到 [issues](https://github.com/oxidestack/keyclaw/issues)，漏洞请通过私密报告提交
（[SECURITY.md](SECURITY.md)）。所有参与者都应遵守[行为准则](CODE_OF_CONDUCT.md)。

## 许可证

代码采用 [Apache License, Version 2.0](LICENSE)（`Apache-2.0`）许可。来自其他来源的材料保留其自身许可证，并在
[`NOTICE`](NOTICE) 中注明。

Keycloak 是 The Linux Foundation 的商标。keyclaw 是一个独立项目，与 Keycloak 项目和 The Linux Foundation 没有
关联，也未获得其认可。
