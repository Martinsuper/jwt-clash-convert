# jwt-clash-convert

一个使用 Rust 编写的轻量级命令行工具，用于将常见的代理订阅链接（SS、VMess、Trojan）转换为 Clash 兼容的 YAML 配置文件。

## 功能特性

- **协议支持**：支持解析 Shadowsocks (SS)、VMess 和 Trojan 协议。
- **自动解码**：自动处理 Base64 编码的订阅内容。
- **节点分组**：自动生成代理组（Select 类型），包含所有节点及 DIRECT 备选。
- **自动补全**：处理 VMess 链接中常见的 Base64 填充位缺失问题。
- **多平台支持**：支持 Linux、Windows、macOS (Intel/M1/M2)。
- **自动化发布**：通过 GitHub Actions 自动构建并发布各平台二进制文件。

## 安装

### 方式一：直接下载（推荐）
您可以前往 [Releases](https://github.com/Martinsuper/jwt-clash-convert/releases) 页面下载适合您系统的二进制文件。

### 方式二：从源码编译
确保您的系统中已安装 Rust 环境 (Cargo)：

```bash
git clone https://github.com/Martinsuper/jwt-clash-convert.git
cd jwt-clash-convert
cargo build --release
```
编译后的文件位于 `target/release/jwt-clash-convert`。

## 使用说明

运行工具并指定订阅链接：

```bash
./jwt-clash-convert --url "您的订阅地址" --output "config.yaml"
```

### 参数说明
- `-u, --url`: **必填**。代理服务器订阅链接。
- `-o, --output`: **选填**。输出文件名，默认为 `config.yaml`。

## 示例

```bash
./jwt-clash-convert --url "https://example.com/sub?id=xxxx" --output "my_clash.yaml"
```

## 开发与测试

运行内置单元测试：
```bash
cargo test
```

## 开源协议

本项目采用 MIT 协议。
