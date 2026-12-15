# Fork 说明：moonqianqiu/Sandboxie

> 仓库内文档，随版本控制同步；给后续维护者和 AI 助手看。
> 本 fork 的改动都是企业内部需求，**不是 bug，不要还原**。
> 权威清单以 tools/check_local_patches.sh（47 项静态自检）为准；本文只讲「为什么」和「改了哪几块」。

## 1. 这个 fork 是什么

- 上游：sandboxie-plus/Sandboxie（remote upstream）；本仓库 origin = moonqianqiu/Sandboxie，master 跟踪 origin/master。
- 目的：企业内部使用需要**去掉支持者证书认证**和**联网自动更新**，让内部构建无需证书即可全功能运行，安装与运行期不联网。
- 边界：只绕过「证书 / 更新」这一层。沙箱隔离、令牌限制、访问控制保持上游语义；verify.c 的四个签名原语仍是真实 BCrypt 校验，api.c 仍强制 MyIsCallerSigned()，util.c / driver.c 保留真实 test-signing 检查。
- 合并基线：已合并 upstream/master @ 02fd4803（tag v1.19.2，2026-12-14 发布）。历史：上一个基线 841ff05a（v1.19.2 预发布，merge 7d4099a6），再往前 0cbb7764（内容基于 1.19.1 / fcf79b87）。哈希会过时，以 git log 为准。
- 2026-12-15 这次合并只带来 5 个提交 / 7 个文件：AF_UNIX 路径翻译加固（net.c + file_misc.c 新增 File_ResolveAfUnixPath + dll.h 声明，PR #5791）、版本号 1.19.2 / 5.74.2、SbieSettings.ini 文档（新增 DisableMitigationClearing 条目）。net.c 是本 fork 与上游都改过的文件，但区域不重叠（本地只在 WSA_WSAStartup 和 WSA_InitNetProxy 删除 CertInfo 门控），合并没有冲突。

## 2. 改了哪几块（按组件，不逐行）

- 驱动 / 内核：Sandboxie/core/drv/verify.c 硬编码 Verify_CertInfo.type = eCertEternal、KphVerifyCurrentProcess() 返回 STATUS_SUCCESS、不再读 Certificate.dat；SboxDrv.vcxproj 定义 LICENSE_FREE。
- 服务端门控：UserServer.cpp（opt_enc）、dns_filter.c（opt_net）、net.c 不再用 CertInfo 门控功能。
- Plus UI：SandMan.vcxproj / SandMan.qc.pro / SandMan-Qt6.qc.pro 定义 LICENSE_FREE + NO_INSTALLER_UPDATE；OnlineUpdater.cpp 各入口由 #ifdef NO_INSTALLER_UPDATE 守卫；SandMan.cpp 的 CheckForUpdates() 与 sbie://、SettingsWindow.cpp 的 CertRefreshRequired()、SupportDialog.cpp 的 UpdateCert 均禁用。不伪造 g_CertInfo.active。
- Classic UI：Updater.cpp / MyFrame.cpp / AboutDialog.cpp 禁用在线更新与证书下载。
- 打包 / CI：Sandboxie-Plus.iss、SandboxieVS.nsi、copy_build.cmd 注释掉 UpdUtil。main.yml 已还原为上游原样（不再有本地改动，合并时不需要动它）；fork 自己的手动构建放在 .github/workflows/ci-x.yml（workflow_dispatch、x64、含 Verify local bypass patches，并在同一 workflow 的 Package_x64 job 里用 Inno Setup 无签名打出 exe）。iss 需要的 imdisk_files.cab / imdisk_install.bat 上游不跟踪、只在发布时手工提供，本 fork 已把这两个文件（取自官方 v1.19.1 安装包）纳入仓库，并把 .bat 标为 -text 保持字节不变。
- 版本号策略：`version.h` 一律跟随上游，不自行 bump（上游在发布时才改）。上游已在 1.19.2 发布时把 `VERSION_REV` 改成 2，所以安装包现在自动叫 `Sandboxie-Plus-x64-v1.19.2.exe`；CI X 的 `/DMyAppVersion` 直接读 `version.h`，无需人工改。
- MCP（1.19.1 新增）：Mcp/McpTools.cpp 的 CallVersion() 不再输出 Data["certificate"] 和 if (!g_CertInfo.active) 证书描述，文件内 g_CertInfo 引用为 0；保留 SettingsWindow.h 的 include（本机不能构建验证，避免引入间接头文件依赖风险）。
- 上游附带的新二进制：SbieMcp.exe（SandboxiePlus/SbieMcp，stdio 转 SandMan MCP 命名管道）由上游 qmake_plus.cmd 构建、copy_build.cmd 拷贝，iss 的 Release\** 通配符会自动打包。已确认它只用 QLocalSocket + QProcess，无 socket/HTTP 也无任何证书引用，故不排除、不改。

## 3. 自检（最重要）

- tools/check_local_patches.sh：47 项静态检查，覆盖上面所有不变量；.github/workflows/ci-x.yml 的 Verify local bypass patches 步骤用 shell: bash 调用它（main.yml 是上游原样，不含该步骤）。
- **合并上游、或改动上述任何文件之后都要跑** bash tools/check_local_patches.sh，退出码 0 才算通过。
- 原 check_local_patches.ps1 已删除（本机没有 pwsh 7）。
- 本机没有编译环境：**只做静态检查，不本地构建**；出包走 ci-x.yml 手动触发。

## 4. 合并上游的流程与坑

1. git fetch upstream，确认 merge-base；git merge --no-ff upstream/master。
2. 冲突高发处：.gitignore 末尾（本地加 .zcode/.vscode，上游加 docs pack 3 行）、以及本地改过的工程/打包文件（SandMan.vcxproj、*.qc.pro、iss、nsi、copy_build.cmd）—— 两段全保留，统一 LF。main.yml 已无本地改动，不必再处理。
3. 自动合并但必须人工复核的文件：SandMan.cpp、Windows/SettingsWindow.cpp，以及本轮新增的重叠项 copy_build.cmd / README.md —— 确认宏定义、#ifdef 守卫没被上游覆盖，且上游新增代码没有重新调用 CheckForUpdates / UpdateCert / SetCertificate / InitCertSlot；ci-x.yml 保持只做手动 x64 构建 + 自检 + 出包，不要被上游改动带偏。先 git merge-tree --write-tree HEAD upstream/master 预演冲突，再跑自检比较省事。
4. 跑自检 + git diff --check；提交信息用英文；一个 PR 一个逻辑变更。
5. push 需要凭据：本机 credential.helper 未配置，用 git -c credential.helper=wincred push origin master（凭据在 Windows 凭据管理器）。

## 5. 红线

- 不要把上述证书 / 更新相关改动「修回去」，不要删自检脚本或 CI 自检步骤。
- 不放松默认隔离、访问检查、令牌限制；不要把证书绕过扩大成签名绕过。
- 合并时不要接受上游重新引入的证书 / 更新调用。

## 6. 已知风险（每次升级重新审视）

- 1.19.1 引入的 MCP / HttpServer 会在 SandMan 内开本地 HTTP 监听；Sandboxie/core/drv/ipc.c 有内核改动 —— 已接受，但升级时要重看。
- Installer/build_docs_pack.cmd --force 会联网拉文档。
- CI：main.yml 是上游原样，但已在 GitHub 仓库设置里禁用（该状态不在 git 里），push 不会触发它；fork 自己的构建与出包只在 .github/workflows/ci-x.yml 手动触发。若重新启用、或上游把该文件删了重建，push 会重新跑 x64 + ARM64 全量构建，且不含本地补丁自检。winget.yml 的整段 on:、codeql.yml 的 push/pull_request/schedule 仍是注释，合并上游时别让它们被合回来。
- SandMan/main.cpp 在 Qt >= 6.8 下 include <QtCore/private/qcoreapplication_p.h>（自 buildVariables.cmd 的 6.8.4/6.8.3 起这段必然编译）；自制 Qt 带 private headers，已由 CI 构建确认，升级 Qt 后重看。
- 1.19.2 起 AF_UNIX 路径翻译改由 file_misc.c 的 File_ResolveAfUnixPath 处理（走 File_MatchPath 判定 + 只建父目录 + UTF-8），属于注入 DLL 内的文件创建路径，安全敏感；本机不能编译，只能靠上游 CI 与本仓库 ci-x.yml 的构建结果背书。后续升级若再改这块，重点看是否绕过 File_MatchPath 直接 CreateFile。
- verify.c 已被本 fork 精简：上游若再修证书解析（如 ID-46 的 Certificate.dat b64 溢出），冲突处保留精简版、只吸收四个 BCrypt 原语的修复，整段证书解析不要合回来。
- lupdate 会让 24 个 .ts 翻译文件产生巨大 diff，按上游版本接受即可，不必逐行审。
- 本文件已纳入版本控制；合并上游时保留本地版本（上游没有同名文件），并顺手更新第 1 节的合并基线。
