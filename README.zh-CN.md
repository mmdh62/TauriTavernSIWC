# TauriTavernSIWC

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Português](README.pt-BR.md) · [Русский](README.ru.md)

**2026-12-17 · TauriTavernSIWC Maintainers**

**Alpha 预发行版** · 基于 TauriTavern 独立维护。[下载未签名 iOS IPA（v2.5.1-siwc.alpha）](https://github.com/mmdh62/TauriTavernSIWC/releases/tag/v2.5.1-siwc.alpha)，需自行签名后侧载。

## iPhone 16 Pro Max 真机测试

提交 `88d636e` 对应的 [GitHub Actions 构建](https://github.com/mmdh62/TauriTavernSIWC/actions/runs/49854257435) 已在 **iOS 27.2.1** 真机侧载并通过以下测试。

- 使用 ChatGPT 登录并获取订阅模型列表
- 使用角色卡进行多轮对话，逐步显示流式回复
- 完全关闭应用后重新打开，通过钥匙串保持登录
- 退出登录、撤销授权并重新登录

公开 Alpha 版与上述真机测试构建基于相同的源码提交。

## 主要功能

- ChatGPT 登录界面支持 17 种语言。
- 世界书可分开处理稳定条目和动态条目，便于复用提示词缓存。
- 支持自行签名并侧载到 iOS 设备。

本版还调整了推理强度设置和 Windows 宿主测试。登录前请阅读[隐私说明](PRIVACY.md)，只加载可信的角色卡和扩展。

本项目与上游及 OpenAI 无隶属关系。请在本仓库的 Issues 反馈问题，勿上传令牌、私人日志或聊天记录。

[构建与修改说明](docs/TauriTavernSIWC.md) · [隐私与撤销授权](PRIVACY.md) · [AGPL-3.0](LICENSE)

[Darkatse/TauriTavern](https://github.com/Darkatse/TauriTavern/tree/9e19cdfa) · [SillyTavern](https://github.com/SillyTavern/SillyTavern) · [Tauri](https://tauri.app/)

[完整致谢](README.md#credits)
