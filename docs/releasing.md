# 发布与 HACS / Marketplace 版本

## HACS 如何决定「版本」还是「commit」

- 仓库**没有**（有效的）GitHub **Release** 时：HACS / Marketplace 把 `version_or_commit` 视为 **commit**，可用版本是默认分支上**最新提交的 7 位缩写**（与 `manifest.json` 里的 `version` 无关）。因此 `main` 上任意新提交（含仅改 CI）都会显示为可升级。
- 仓库**至少有一个**非 draft 的 GitHub Release 后：改为按 **Release 标签** 比较版本；`manifest.json` 的 `version` 应与**最新发布标签**一致（Marketplace 文档亦要求与 release tag 对齐）。

本集成使用常规 `custom_components/bmc_e6/` 布局，**不需要** `zip_release` 或发布 ZIP 资产；HACS 直接从 release 对应 tag 的源码树安装。

## 维护者发版步骤

1. 在 `custom_components/bmc_e6/manifest.json` 中 bump `version`（语义化版本，如 `0.1.1`）。
2. 将变更合并到默认分支。
3. 打标签并推送，标签名**必须**与 manifest 中的 `version` 完全一致（例如 `0.1.1`，不要加 `v` 前缀，与工作流 `release.yml` 一致）：
   ```sh
   git tag 0.1.1
   git push origin 0.1.1
   ```
4. `release` 工作流会校验标签与 manifest，并创建 GitHub Release。

## 从「按 commit 跟踪」切到「按版本」后

已在用 commit 哈希作为已安装版本的用户，在仓库**第一次**发布 Release 后，Marketplace 通常会**再提示一次升级**（已安装显示为旧 commit，可用版本变为 release 标签，例如 `0.1.0`）。升级到该 release 后即按版本号比较，后续只有 bump 版本并新发 release 时才会再提示。