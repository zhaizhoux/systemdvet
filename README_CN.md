# systemdvet

零依赖的 systemd 单元文件（`.service`、`.timer`、`.socket`、`.mount` 及 drop-in `.conf`）静态安全加固与可靠性检查工具，无需 systemd PID 1，可在任意 CI 容器与 macOS/Linux/Windows 本地秒级运行。

[English](README.md)

## 核心特性

- **零外部依赖**：纯 Go 1.22+ 标准库单二进制，无需 Python 环境、无需 `strace`、无需真实 systemd 宿主。
- **14 条高价值安全与可靠性规则（`SV001`–`SV014`）**：检测 `Environment=` 明文密钥、危险 Capabilities（`CAP_SYS_ADMIN` 等）、`curl|sh` 与 `/tmp` 执行、root 运行、缺失 `NoNewPrivileges`/`ProtectSystem`/`ProtectHome`/`PrivateTmp`/`PrivateDevices`/内核隔离、无节流 `Restart=`、`KillMode=none`、缺失内存/进程限额及 `.timer`/`.socket` 常见陷阱。
- **加固评分与暴露评级**：为每个单元计算 0–100 加固分数与暴露等级（`SAFE` / `MEDIUM` / `EXPOSED` / `UNSAFE`）。
- **原生 CI/CD 集成**：支持 Table、JSON、**SARIF 2.1.0**（附 CWE 标签）、`--fail-on`、`--ignore`、目录递归扫描及标准输入 `-`。
- **支持 Drop-in 覆盖文件**：自动识别 `*.service.d/*.conf` 并仅报告显式弱化配置，避免误报。

## 安装与快速体验

```bash
go install github.com/zhaizhoux/systemdvet/cmd/systemdvet@latest
systemdvet --demo
```

扫描目录或管道输入：

```bash
systemdvet ./deploy/systemd/
systemdvet --format sarif --fail-on medium /etc/systemd/system/app.service > results.sarif
cat app.service | systemdvet -
```

## 开源协议

MIT
