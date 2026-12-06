# OIDC 资料字段映射：代码审查

## 第二轮复审：修复后的工作树

**结论：上一轮的两项 P2、两项 P3 均已关闭。本轮未发现需要继续修改的问题。** 范围为 `9820978` 之后的未提交修复及直接调用路径；不是对整个身份系统重新审计。

- **分页：** 核对 Kratos v26.2.0 的 schema 处理器和分页实现，并在隔离实例注册 251 个 schema。按修复所用策略，从配置端点取第一页，再仅带返回的 `page_token` 请求同一端点，得到 250 + 1 个结果，合计 251 个不同 ID。另由 Forseti 的 HTTP stub 测试确认：仅第二页缺字段时只记录对应 schema 的告警；游标重复或下一页失败时不会把部分结果报告为完整检查。
- **引用作用域：** 复核了直接进入嵌套 `$id` 和通过 JSON Pointer 跨入嵌套资源的两条分支。对不支持的作用域保守地返回 `Unknown`，不会使用外层同名定义断言字段存在或缺失。
- **文案：** 十种语言的设置提示均区分门户可见性与第三方映射值；Forgejo、Gitea 的模板均保留 scope 要求，并说明映射启用后应检查 Kratos trait。
- **本轮验证：** `cargo fmt --all --check`、`git diff --check` 通过；`cargo test --locked --lib` 1,292 通过、0 失败、3 忽略；`cargo test --locked --test i18n_harness` 4 通过。真实 Kratos 检查验证分页协议，告警断言由 HTTP stub 完成；本轮未重跑完整 OIDC 登录或浏览器界面，也未访问生产环境。

## 上一轮修复记录

**修复状态：四项发现均已处理。** 下文保留初审时的证据和行号。

| 发现 | 修复与验证 |
|---|---|
| P2 · 资料共享 | 十种语言的设置文案现区分门户资料与应用收到的 Kratos 映射值；清空门户字段不等于撤回应用可见的值。 |
| P2 · 分页 | 启动检查沿配置的端点读取后续页；识别相对链接以及新旧游标，拒绝循环和不完整结果。双页 HTTP 测试验证仅第二页缺少字段的 `legacy` schema 打印对应告警。 |
| P3 · 嵌套 `$id` | 检查器遇到不支持的嵌套资源作用域时返回 `Unknown`，不再用外层定义判断内层路径；已添加同名内外定义回归测试。 |
| P3 · 客户端引导 | Forgejo 和 Gitea 模板均保留 `profile email` scope 建议，并分别指出默认 handle 和 Kratos 映射两种用户名来源。 |

修复后的本地验证：`cargo test --locked --lib`（1,292 通过，3 忽略），`cargo test --locked --test i18n_harness`（4 通过），`make check`（含 Clippy）、格式与 diff 检查通过。没有部署到 sg01。

**初审结论（`9820978`）：建议修正两项 P2 后合并。** 一项涉及用户对资料共享的预期，另一项会让启动检查漏掉部分 Kratos schema。这两项都不要求改变 `claim → trait` 的配置格式。

审查范围：`feat/oidc-username-source`，从 `upstream/master`（`537af79`）到 `9820978`，共三个提交、34 个变更文件。对照[实现计划](./2026-12-06-oidc-preferred-username-source-plan.md)。本报告不修改实现。

## 需要处理的发现

| 优先级 | 问题 | 代码位置（相对仓库根目录，基于 `9820978`） |
|---|---|---|
| P2 | 清空本地头像或网站，并不一定对应用隐藏该字段 | `templates/settings_profile.html:134–138`；`locales/en/settings.ftl:183–186`；`src/oauth/consent.rs:1867–1872` |
| P2 | Kratos schema 检查只读第一页，后续页的缺失字段不会告警 | `src/ory/profile_schema.rs:9–27`；`src/ory/kratos.rs:722–738` |
| P3 | 嵌套 `$id` 下的 `$ref` 可能在错误的 schema 中解析 | `src/ory/profile_schema.rs:48–69` |
| P3 | Forgejo/Gitea 配置说明仍把本地用户名当作唯一来源 | `src/admin/clients/app_templates.rs:560,583`；`src/oauth/consent.rs:1826–1831,1867–1872` |

### 1. 区分“在门户隐藏”和“不向应用共享”

启用扩展资料后，设置页面把组织成员可见性与 OAuth 共享放在同一段，随后告诉用户“Leave any field blank to hide it”。如果 `website` 映射到已填写的 Kratos trait，清空门户网站字段只会改变门户资料；客户端获准 `profile` 后仍会收到该网站。`picture` 同理。这不是绕过 scope，而是界面承诺了实际做不到的隐私控制。

**建议：** 修改设置说明及对应翻译，明确清空字段影响的是门户资料，第三方应用收到的值取决于部署者配置的来源。验收场景：本地网站为空、Kratos 网站非空、已启用映射时，页面不再暗示网站已对应用隐藏。

### 2. 分页检查 Kratos schema

`schema_documents()` 只对 `/schemas` 发送一次请求并解析响应体，没有消费分页信息。[Kratos v26.2.0 的实际处理函数](https://github.com/ory/kratos/blob/v26.2.0/schema/handler.go#L201-L225) 会切出一页并写入分页响应头。如果只有第二页某个 schema 缺少 `traits.username`，Forseti 不会打印该 schema 的警告，也不会提示检查不完整。现有注释里的 “Unpaged” 与上游行为不符。

**建议：** 通过已配置的 Kratos 端点遍历后续页，保留整个启动检查的超时；若中途失败，明确记录未完整检查。增加双页测试：第一页字段存在，第二页缺失，预期日志指向第二页 schema ID。无需扫描用户身份。

### 3. 无法解析嵌套 schema 资源时应报告“不确定”

`declaration()` 遇到 `#/…` 时一律调用 `root.pointer()`。在使用 draft-07 嵌套 `$id` 的 schema 中，片段可能指向内层资源；如果内外资源有同名但形状不同的 `definitions`，检查器会根据外层定义误报警或漏报警。影响仅限诊断，并不改变实际签发的 claim。

**建议：** 跟踪当前 schema 资源，或在暂不支持的嵌套 `$id` 边界返回 `Unknown`，不要把判断写成确定结果。用内外两层同名定义但字段不同的 fixture 验证。

### 4. 更新 Forgejo/Gitea 管理员引导

两个客户端模板均说明 `preferred_username` 由用户在 Settings → Profile 设置。对默认来源这仍然正确；对 Kratos 映射则不成立。尤其当来源字段缺失时，按引导补填 Forseti 本地用户名并不能恢复登录。

**建议：** 保留申请 `profile` scope 的说明，把用户名来源改为条件说明：默认使用门户 handle；启用映射时，应检查被映射的 Kratos trait。

## 验证与覆盖边界

- 已检查配置解析、旧用户名选项与 map 的优先级、登录引导、consent 构造、内置 OAuth 的 discovery、ID Token/UserInfo、启动 schema 检查及面向用户和管理员的说明。
- 源码核实：映射在获准 `profile` 后执行；显式来源缺失时省略，不回退到本地字段。内置 OAuth 的 ID Token 和 UserInfo 都通过 `GrantRow::id_claims_for()` 按有效 scope 过滤授权快照。此前已修复的刷新缩权问题不重复列为发现。
- 本轮 `cargo fmt --all --check` 通过；默认构建 `cargo test --locked --lib`：**1,289 通过，0 失败，3 忽略**。随后独立运行的内置 OAuth 缩权测试目标在编译阶段超时；同一命令链的 i18n 测试未执行，不计为本轮通过。
- 分页结论来自当前调用点与锁定版本上游源码的对照，未在本轮搭建多页 Kratos 实例。未重新运行真实 OIDC 交换或访问 sg01；跨模型复核未返回可用报告，未将其计作佐证。
