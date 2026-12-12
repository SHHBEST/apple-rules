# Apple Surge Rules

这是给 Surge 使用的 Apple 聚合规则仓库。

```ini
# Apple 策略组应在主配置中选择 DIRECT
RULE-SET,https://raw.githubusercontent.com/SHHBEST/apple-rules/main/dist/apple.list,Apple,extended-matching,no-resolve,update-interval=86400
```

## 文件分工

- 在 `custom-apple.list` 手动添加 `DOMAIN,主机名`、`DOMAIN-SUFFIX,域名后缀` 或 `DOMAIN-WILDCARD,通配主机名`，不要添加策略名。
- 从 [v2fly](https://github.com/v2fly/domain-list-community/tree/master/data) 的 `apple` 和 `apple-music` 仅筛选符合条件的区域域名及具体服务，许可见 [MIT](LICENSE-v2fly)。工作流抽查 [Apple 官方清单](https://support.apple.com/en-us/101555) 并在摘要中列出差异。共享域名需人工确认，网页不可用不影响核心规则构建。
- `dist/apple.list`：GitHub Actions 生成。它聚合 SukkaW/Surge 的 `apple_services`、`apple_cn`、`apple_intelligence`、`apple_cdn`，再加入 `custom-apple.list` 并去重。
- `build.py`：下载、聚合、校验脚本。
- `.github/workflows/build-apple.yml`：每天北京时间 04:17 检查；手动清单提交到 `main` 后也会构建，支持手动运行。

构建失败时不会提交坏文件，客户端会继续使用上一版 `dist/apple.list`。检查内容覆盖 `apple.com`、`icloud.com`、CloudKit、App Store、Apple CDN、Apple Intelligence、推送和 `custom-apple.list` 中的补充项。

主配置中使用这条聚合规则后，可以删除旧的四条 Sukka Apple 订阅和手写的 Apple 规则，避免重复匹配。Apple 策略组本身建议保持 `Apple = select, DIRECT`。

上游规则及生成清单依据 [SukkaW/Surge](https://github.com/SukkaW/Surge) 的 [AGPL-3.0 条款](LICENSE) 分发。`build.py` 保留 CDN 精确域名与后缀匹配的区别，使用 `no-resolve` 处理 IP 段，并移除上游标记域名。
