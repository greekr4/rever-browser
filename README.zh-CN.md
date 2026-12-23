<div align="center">

<img src="./docs/media/logo.png" alt="Rever Browser 标志" width="720" />

# Rever Browser

**供编程智能体使用的桌面浏览器，用 Rust 编写，基于 Servo 引擎，帮你梳理自己网站的 API。**

<sub>[English](./README.md) · [韩语](./README.ko.md)</sub>

</div>

## 它能做什么

Rever Browser 会记录标签页发出的每个请求，方便你弄清自己的网站调用了哪些接口，并检查有没有安全漏洞。

- **API 地图（API Map）**：列出网站调用的所有接口。在 Repeater 中可以修改请求、重新发送，并查看响应。
- **API Scan**：AI 智能体代替你点击和输入，记录网站调用的接口，点击或输入后才会发出的请求也能记录下来。对不属于你的网站，会修改数据的请求只记录、不发送。扫描结束后会打开报告，找到的 API 可以导出为命令行工具。
- **安全检查（Red Team）**：检查自己的网站有没有安全漏洞，并生成报告。强度较高的检测只针对本机和靶场主机，已验证归你所有的主机也算靶场主机。
- **revb 命令行工具**：随应用附带，Claude Code、Codex 等编程智能体可以用它操作浏览器。

<img src="./docs/media/readme/report.png" alt="en.wikipedia.org 的 API Scan 报告，包含概览数字和由 7 个接口组成的 API 地图。" width="800" />

<sub>API Scan 报告示例（维基百科）。扫描时安全限制已开启，会修改数据的请求只记录、没有发送。</sub>

**请只用于自己的网站或已获得授权的系统。** 未经许可探测 API，可能违反网站服务条款和相关法律法规，后果由使用者自行承担。

## 开始使用

1. 从[最新版本](https://github.com/greekr4/rever-browser/releases/latest)页面下载 dmg（目前只支持 Apple Silicon 的 Mac），打开后把应用拖到“应用程序”文件夹。
2. 应用已签名，但还没有经过苹果公证，首次打开会被 macOS 拦截。请先打开一次应用，在弹窗中点“完成”，再到“系统设置 > 隐私与安全性”（macOS 27 中名为“隐私与安全”），在有关 Rever Browser 的提示旁点击“仍要打开”，并输入密码确认。
3. 安装 `revb` 命令，以及供 Claude Code 和 Codex 使用的 `rever` Skill：

   ```bash
   "/Applications/Rever Browser.app/Contents/MacOS/revb" install
   ```

4. 在 Rever Browser 中登录自己的网站，然后告诉编程智能体要做什么，例如“用 Rever 看看我的网站在搜索时调用了哪个 API”。智能体会使用你的登录状态，也能读取 cookie 和网页存储。

API Scan 和 Red Team 都依赖 Claude Code，请先安装，并确保 `claude` 命令在 PATH 中。只使用 `revb` 时，也可以搭配 Codex 等其他编程智能体。

## 性能对比（作者自测）

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/media/readme/benchmarks-dark.svg" />
  <img src="./docs/media/readme/benchmarks-light.svg" alt="三组条形图。同时运行 5 个浏览器的内存占用：Rever Browser 3.8 GB，Chrome 5.7 GB，Playwright MCP 6.6 GB，Chrome DevTools MCP 7.8 GB。从启动到打开本地页面的时间：依次为 0.29 秒、0.41 秒、0.57 秒、0.69 秒。每个维基百科任务中工具输出的 token 用量（估算值）：Rever Browser 约 24,000，Playwright MCP 约 350,000，Chrome DevTools MCP 约 400,000。" width="560" />
</picture>

三组图依次为内存占用（同时运行 5 个浏览器）、启动时间（从启动到打开本地页面，10 次的中位数）和 token 用量（每个维基百科任务中工具输出的部分，估算值）。

## 平台与许可证

安装包目前只支持 macOS（Apple Silicon）。在 Windows 上需要[自行编译](./README.md#build-from-source)。

项目采用 [MIT](./LICENSE) 许可证，`patches/` 中针对 Servo 和 Stylo 的补丁沿用 MPL-2.0，详见 [NOTICE](./NOTICE)。更多示例，以及 `revb` 会拒绝哪些操作、哪些操作需要你确认，请看[英文 README](./README.md)。
