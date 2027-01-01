<div align="center">

<img src="./docs/media/logo.png" alt="Rever Browser 标志" width="720" />

# Rever Browser

**供智能体使用的浏览器，用 Rust 编写，Servo 引擎针对网站 API 分析做了调整。**

在 Rever 中登录你的网站，只需登录一次，然后让 Rever 保持运行。<br />
你的编程智能体会通过 `revb` 浏览这些网站，读取每个页面背后的 API 调用。

<sub>[English](./README.md) · [韩语](./README.ko.md)</sub>

<br />

<img src="./docs/media/readme/hero.png" alt="Rever 中的 Airbnb 首尔搜索结果，已启用三个筛选条件，下方的 API 地图显示 POST /api/v3/StaysSearch 被调用了三次。" width="1000" />

<sub>在 Airbnb 上搜索一次，共产生 107 次调用，其中 59 次发往同一个跟踪接口。房源列表来自 StaysSearch。</sub>

</div>

## 它能做什么

Rever 是一款桌面浏览器，会记录标签页发出的每个请求。它提供两种扫描。

- **API Scan**：代替你操作网站，把访问到的每个 API 整理成地图，包括点击或输入后才会发出的调用。对不属于你的网站，发往该网站的 POST、DELETE 等写入类请求，以及地址看起来像删除或退出登录的 GET 请求，只记录，不发送。扫描结束后会打开报告，找到的 API 可以导出为命令行工具。
- **安全检查（Red Team）**：检查网站有没有安全漏洞，并把发现的问题写成报告。强度较高的检测只针对本机（loopback）和靶场主机。对于已验证归你所有的主机，每次扫描开始前应用都会先询问，你同意后才会运行。每条发现旁都有一个按钮，可把它复制成交给编程智能体的修复任务。

API 地图（API Map）列出网站调用的所有接口。在 Repeater 中可以修改请求并发送，再查看响应。

Rever 内置的智能体聊天可以运行 Claude Code，也可以运行 Codex 或其他任何支持 ACP（Agent Client Protocol）的智能体。Rever 之外的编程智能体则通过应用自带的命令行工具 `revb` 操作 Rever。

## 开始使用

1. 从[最新版本](https://github.com/greekr4/rever-browser/releases/latest)页面下载 dmg，打开后把应用拖到“应用程序”文件夹。
2. 应用已用 Developer ID 签名，但还没有经过苹果公证，因此首次打开会被 macOS 拦截。请先打开一次应用，点击**完成**，再到**系统设置 > 隐私与安全性**（macOS 27 中名为“隐私与安全”），在有关 Rever Browser 的提示旁点击**仍要打开**，并输入密码确认。
3. 安装命令行工具和 Skill：

   ```bash
   "/Applications/Rever Browser.app/Contents/MacOS/revb" install
   ```

   这条命令会把 `~/.local/bin/revb` 链接到应用自带的命令行工具，并把 `rever` Skill 写入 `~/.claude/skills`；如果已安装 Codex，还会写入 `~/.codex/skills`。如果那里已有同名的 Skill 文件夹，且不是由 revb 写入的，会先把它移到 `skills-backup/rever-<日期>`。`revb uninstall` 只删除 `revb install` 写入的内容。
4. 在 Rever 中登录你的网站，然后让编程智能体使用 Rever。

如果 Rever 没有运行，`revb` 会启动它。有新版本时，请自行运行 `revb upgrade`。扫描会启动 Claude Code 工作进程，因此 PATH 中需要有 `claude` 命令。

## 示例

### API Scan 能在维基百科上找到什么？

<a href="./docs/media/readme/api-scan.png"><img src="./docs/media/readme/api-scan.gif" alt="Rever 在维基百科上运行 API Scan：五个智能体并排浏览页面，活动日志记录它们的点击，顶部显示页面数和接口数。" width="800" /></a>

五个智能体浏览了维基百科，找到了 `GET /w/api.php` 和 `GET /w/rest.php/v1/search/title`，页面预览来自 `GET /api/rest_v1/page/summary/<标题>`。扫描时安全限制（safety fence）已开启，因此写入类请求只记录、没有发送。

### 扫描结束后能得到什么？

<img src="./docs/media/readme/report.png" alt="Rever 对 en.wikipedia.org 的 API Scan 报告，包含概览数字和由七个接口组成的 API 地图。" width="800" />

Rever 会在新标签页中打开一份 HTML 报告。报告分别统计读取和写入，并显示按主机和路径分组的 API 地图，标出每个接口的请求方法和状态码。

### 这些 API 可以马上调用吗？

<img src="./docs/media/readme/export.png" alt="Rever 报告中的 CLI 导出部分：每个维基百科接口对应一条生成的命令及其选项。" width="800" />

<img src="./docs/media/readme/export-run.png" alt="终端中列出了导出的维基百科命令行工具，并运行其中的标题搜索命令，返回三篇匹配的条目。" width="800" />

Scan 面板中的 **Export CLI** 会保存 `api.json`，其中每个接口对应一条命令，由应用自带的可执行文件 `rever` 运行。也可以让你的 AI 智能体根据 `api.json` 编写一个命令行工具。同时还会保存 `openapi.json`，以 OpenAPI 3.1 格式描述同一套 API。

```bash
alias rever='"/Applications/Rever Browser.app/Contents/MacOS/rever"'
rever api call api.json get-w-restphp-v1-search-title --q Rust --limit 3
```

不扫描也可以。在 Chrome 的网络面板中把请求保存为 HAR 文件，一条命令就能生成同样的命令行工具：

```bash
rever api export capture.har
```

`rever api check api.json` 只调用读取类命令，并告诉你哪些命令的响应和以前不一样了。`rever api diff <旧> <新>` 会显示两次导出之间的变化。`rever api diff openapi.json api.json` 会列出导出结果中没有写进该网站 OpenAPI 文件的调用。

### 翻译一句话时，Google 翻译会发送什么？

<img src="./docs/media/readme/case-1.png" alt="Rever 中的 Google 翻译把 &quot;Where is the nearest subway station?&quot; 译成韩语，下方的 API 地图显示 POST /_/TranslateWebserverUi/data/batchexecute。" width="800" />

它会发送 `POST /_/TranslateWebserverUi/data/batchexecute?rpcids=MkEWBc`，其中只有一个表单字段 `f.req`，内容是包在字符串里的 JSON 数组。响应以 `)]}'` 开头，译文位于嵌套数组的深处。

### 在维基百科搜索框中输入时，会调用哪个 API？

<img src="./docs/media/readme/case-2.png" alt="Rever 中显示 &quot;Rust programming&quot; 的维基百科搜索建议，下方的 API 地图显示 GET /w/rest.php/v1/search/title 被调用了三次。" width="800" />

输入过程中每停顿一次，就会调用一次 `GET /w/rest.php/v1/search/title?q=<输入内容>&limit=10`，这里共调用了三次。搜索建议在 JSON 响应的 `pages` 中。

### Twitch 的分类页面是怎么加载的？

<img src="./docs/media/readme/case-3.png" alt="Rever 中的 Twitch Just Chatting 分类页面，下方的 API 地图显示 gql.twitch.tv 上的 POST /gql 是调用最多的接口。" width="800" />

几乎所有数据都经由 `POST https://gql.twitch.tv/gql` 传输，请求体是 JSON 数组，一次包含多个命名操作。每个操作发送的是持久化查询的哈希，而不是 GraphQL 文本。频道列表来自 `DirectoryPage_Game`。

## 工作原理

1. 在终端或 Rever 的聊天中，问你的编程智能体，某个网站的搜索功能调用了哪个 API。
2. 智能体通过 `revb` 打开自己的标签页，使用你的登录状态在网站上点击和输入。
3. Rever 记录页面发出的每个请求，并把接口汇总到 API 地图中。
4. 智能体读取这个功能背后的请求，然后回答你，或者据此编写客户端。

## 智能体可以通过 revb 做什么

- 打开页面、点击、输入和滚动
- 读取页面内容和已捕获的流量
- 读取 cookie 和网页存储
- 发送请求，或重新发送已捕获的请求

多个智能体可以同时工作。智能体打开的标签页会带有标记，任何智能体都不能关闭你的标签页，也不能操作其他智能体的标签页。

有些操作会被拦截，有些则留给你来处理。

- 让智能体在页面中运行任意脚本，或对网站进行探测，都会被拒绝，`revb` 的退出码为 3。
- 登录由你自己完成。密码、一次性验证码和银行卡输入框不接受智能体的键盘输入。页面需要你操作时，智能体会把标签页交给你，完成后请点击 **Continue**。
- 上传文件，或清除某个网站的 cookie 和存储，每次都要等你在 Rever 中点击 **Allow** 才会执行。

## 基准测试（作者自测）

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/media/readme/benchmarks-dark.svg" />
  <img src="./docs/media/readme/benchmarks-light.svg" alt="三组条形图。同时运行 5 个浏览器的内存占用：Rever Browser 3.8 GB，Chrome 5.7 GB，Playwright MCP 6.6 GB，Chrome DevTools MCP 7.8 GB。从启动到打开本地页面的时间：依次为 0.29 秒、0.41 秒、0.57 秒、0.69 秒。每个维基百科任务的 token 用量：Rever Browser 约 24,000，Playwright MCP 约 350,000，Chrome DevTools MCP 约 400,000。" width="560" />
</picture>

## 从源码构建

如果 Rever 正在运行，请先退出。否则网址会在已打开的窗口中打开，新构建的应用不会启动。

把下面这段话粘贴到 Claude Code 或任何能运行 shell 命令的编程智能体中：

```text
Clone https://github.com/greekr4/rever-browser, run ./scripts/apply-rust-patches.sh,
then cargo build -p revb && cargo run -p rever -- https://example.com and tell me when the window is up.
```

也可以自己动手（使用稳定版 Rust）：

```bash
git clone https://github.com/greekr4/rever-browser && cd rever-browser
./scripts/apply-rust-patches.sh   # 下载 Servo crate 并打补丁（仅首次需要）
cargo build -p revb
cargo run -p rever -- <url>       # 首次构建要编译 Servo，需要一些时间
```

`revb install` 只能从应用包中运行，因此配置智能体时请使用正式发布的应用。如何报告 bug 和提交 PR，请看 [CONTRIBUTING.md](./CONTRIBUTING.md)。

## 当前状态

发布版本仅支持 macOS（Apple Silicon）。在 Windows 上，请[从源码构建](#从源码构建)。

## 许可证

[MIT](./LICENSE)。署名信息见 [NOTICE](./NOTICE)。`patches/` 中针对 Servo 和 Stylo 的补丁修改的是 MPL-2.0 文件，许可证沿用 MPL-2.0，而不是 MIT。发布的二进制文件所涉及的第三方许可证见 [THIRD_PARTY_LICENSES.html](./THIRD_PARTY_LICENSES.html)。

## 合规使用

Rever Browser 只能用于**经过授权的**安全研究、API 调试和集成工作。请只用于自己的网站或已获得授权的系统。未经许可探测 API，可能违反网站服务条款和相关法律法规。你须对自己的使用行为负责。
