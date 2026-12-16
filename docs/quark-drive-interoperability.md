# 夸克网盘接入：只读协议参考，未启用

[夸克官方帮助](https://www.quark.cn/documents/help/quark-drive-skill)链接的公开 1.0.20 ZIP 含 1.0.20-5be3987 实际脚本。静态核对发现包内旧 `file-read.md` 写 `read-file`，实际入口注册的是 `download`，不应按旧文档执行。这个包的 `browse --all` 输出预览结果和单独的 JSONL 文件收据，不是[另一版本的目录浏览契约](https://github.com/quark-clouddrive/quarkclouddrive_offical/blob/main/skills/quarkclouddrive/references/file-ops.md)里的 `--task-dir` 单行结果。Happy 将两种输出分开，不自动尝试另一版本，也不运行、安装、更新或分发任一 CLI。

公开 ZIP SHA-256（本地计算，不是厂商签名）：`4e57e4328c80cf539caf518d6e773b4efee4a096f9822bf46acd0201762cfc24`。实际脚本 SHA-256：`39aa12702181ef3736f61bfb3159a04dfe88371163fc1f53f1b9c22efa38be9f`。

## 已在自有样本验证

- 浏览：两条结构化输出、文件数量和每项的父目录一致才予以接收。结果预览不作为数据来源。1.0.20 汇总不回传父目录标识，空目录无法单靠输出确认，当前参考实现拒绝标为空。
- 单文件读取：读取前后重新核对同一选定目录、文件标识、名称和大小；仅接收私有单次任务目录里与选定文件一致的普通文件。退出不成功、内容不符合独立 SHA-256、文件被移出或路径越界均不返回内容；上限 16 MiB。目录前后核对不能取代服务端针对文件的授权。当前文件摘要来自自有验收原件，不是厂商收据，也不把厂商的 `content_hash` 当 SHA-256。
- 断开后和创建新实例时，验收程序不触发取列表或取文件。它是本地内存的读取许可，不代表夸克平台已经撤销授权。

这里的早期协议验证没有使用真实账号、运行厂商 CLI、向厂商提交数据或开放管理台入口。上述验证不是正式连接器、服务端接入资格或真账号验收。

## 开放前必须完成

1. 确认官方允许第三方常驻服务使用具体运行版本、账户授权和分发边界；记录凭据保存、更新与出网隔离方案。不得将对话式安装、诊断上报或自动更新隐式引入 Happy。
2. 用已获授权的独立测试账号验明：固定目录的多页数据和可信空目录，授权前后具有一致的范围，文件移动时提供商拒绝越权。还要取得可绑定具体文件版本的完整性证据，不能用当前 CLI 的文件名和路径收据替代。
3. 在隔离容器用标准程序和浏览器验证目录、文件、撤销与重启；没有真账号互通及服务端授权证据前保持关闭。手动上传和同步分别验收。

## 存入 Happy 的前置隔离验证

自有文件样例通过了从上述收据读取到 Happy 目录存储的验证：用独立摘要、同一选定目录和文件条目核对完整字节，在 Happy 中新建副本；同名提交不覆盖，重新打开本地目录后仍能独立读回原字节。断开本地参考连接会取消正在等待的读取，不能继续进入本机落盘阶段。此操作使用测试运行器和隔离存储，没有调用官方 CLI、没有真实夸克账号，也没有在正式配置增加入口。


## 隔离浏览器工作流

仅显式组装的隔离验收服务器显示「夸克网盘（隔离参考）」。管理员确认自建目录后，可浏览完整清单、下载带独立摘要的文件，或选择 Happy 本地目录并确认导入；同名文件保持不变。未配置独立摘要的条目可以列出，但不能下载或导入。标准 Happy 不注册入口，不运行厂商 CLI，也不会向夸克发送请求。

浏览器只提交临时条目句柄；网盘边界只接收固定操作和验证过的目录／文件标识。管理凭据、聊天文本和本地路径不是网盘调用参数。隔离流程没有观察正式 CLI 的网络行为，因此不据此承诺关闭了厂商遥测。厂商隐私政策和 Skill 参数对遥测的说明仅用于评估日后正式接入。

每次运行使用全新的私有结果目录。失败结果、其他运行的旧文件、来源路径越界或同长不同内容均被拒绝。刷新会撤销旧的条目句柄，出错后用户需要显式重新浏览。断开会取消等待中的读取，已导入的文件不受影响；新进程不沿用授权。

```sh
(cd web && npm run build)
scripts/interop/quark/owned-read.sh /absolute/path/to/Chromium
```

### 定时单向导入（仅隔离）

明确确认本机目的目录之后，可单独启动定时任务。它固定在原授权目录和指定本地目录，不跟随后续浏览视图切换。只导入独立摘要可核对的直接文件；每轮最多 8 个、共 32 MiB。同名不下载、不覆盖；未改变时不传输。发布前会再核对本轮可验证文件的全集，仅改顺序不影响导入；已读取的文件若在同批另一文件读取期间被移出或换成新标识，本轮不会保存任何文件。清单或内容核对失败时停止，必须重新确认才再启动。停止、断开或重启不恢复任务，也不继续读取。旧文件保留。测试用缩短间隔不会改变默认五分钟间隔；隔离授权到期会先停止。此流程不包含上传、双向同步或官方连接启用。

### Owned create-only writer (not enabled in releases)

The isolated writer reviews one local file by exact byte count and SHA-256.
The confirmation names the pinned test directory; it cannot submit a destination
identifier. The append-only journal reserves the canonical name ahead of the
first step that could create the file. Preliminary fast completion, fast
completion after the hash update and ordinary transfer are distinct owned paths.
Only the fixture promises atomic preserve-existing semantics at all three
steps. A lost reply does not trigger a resend, even after a new consent.
The read-only check uses only a durable resulting FID and the original folder,
and verifies the original bytes; transfer record IDs, names from a listing and
aggregate results do not qualify. A separately retained original directory
identity is required to open the write profile; an archive or a copied marker
does not authorize a new journal. Default deployments do not register this
writer, vendor transport, or a real Quark account.

### Owned outbound schedule

Explicitly approve the arrow from a single enrolled Happy folder to the pinned
owned fixture folder. An empty folder is a no-op. A round inspects at most
four direct files, at most 16 MiB in all. An over-limit or changed local
selection is not partially uploaded. Before every issuing step, Happy checks
that the local snapshot, exact folder grant and owner session still hold.

Existing names are kept. Each newly created file is read back and checked by
its resulting FID before becoming a completed row. The journal stores this
terminal proof separately from the original attempt and any resulting FID. A
successful explicit check records local proof only; it makes no provider write.
An unchanged round sends no creates or file bodies. A missing, drifting or
uncertain prior result stops the schedule rather than inferring success from a
same-name file or resending it. Results remain separate by filename so a
verified previous row is not relabeled when a later file is uncertain.
Disconnect, stop and cold restart cannot revive an approval. Neither the
owned upload nor its schedule is registered by normal runtime configuration.

Run the full isolated browser workflow with:
`sh scripts/interop/quark/owned-outbound.sh /absolute/path/to/Chromium`.

### Owned, explicitly confirmed two-way fill

Select one enrolled Happy folder and the pinned owned test folder. Preview
uses only complete file rosters; the single-use review binds both rosters
and the enrolled path. The operation copies newly missing, verifiable files
only and leaves both originals intact at a name conflict. Either side's
changed roster invalidates review. After revocation or restart an earlier
review cannot execute even under fresh consent. Each round is capped at
four files and an aggregate 16 MiB. This is a one-shot operation, not a
recurring bidirectional job or vendor deployment.

### Owned automatic two-way pair

A separate explicit approval binds the enrolled Happy folder and exact
owned Quark fixture folder. The bounded worker repeats the same create-only
paired workflow at five-minute intervals for at most 30 minutes or until
the existing scoped grant expires. Each round takes fresh direct rosters. One new file per
side can be copied in a later round; unchanged names never cause a body
read or mutation. Same-name conflicts leave both originals untouched.

If a complete later list omits a previously verified FID, the job stops
with the discrepancy displayed. The list is not treated as authority to
resend the file. Earlier verified counts are retained. An inbound failure
after an already verified outbound leaves independent results for that round;
after a restart, a fresh approval can resume only the still-missing inbound
file. No previous approval or worker is restored. Quark’s real service and
its eventual-consistency behavior are not verified by these owned cases.

For isolated Linux cold-state recovery, use
`sh scripts/interop/quark/owned-cold-pair.sh /absolute/path/to/Chromium`.
It blocks an active paired import, drains old scheduling before making an
archive, and stages that archive in an independent private directory using
the supported cold-restore staging script. The restored handler must admit
the original enrolled owner and retain a disabled rule and already copied
bytes, but never restore the blocked transfer, previous approvals, sessions
or scheduled tasks. Copying the journal marker must not enroll a writer.
This validates the supported staging and separately opened gateway, not a
physical NAS or a service installation.

### Owned read-only subprocess entry point

On Linux, the isolated read-only profile can use a reviewed, statically
linked **owned test executable**, measured by its pinned SHA-256. Happy
executes a sealed copy of those exact bytes, never the mutable pathname.
The helper receives only a fixed browse/download operation and the
approved opaque folder/file identifier, with a fresh private work
directory and a fixed minimal environment. Browser session data,
conversation text, proxy settings and unrelated workspace paths are not
passed. Output and time are bounded; cancellation reaps the owned child,
and prior outputs cannot supply a new request's file.

The actual browser can consent, browse, download or explicitly import
into Happy, without a remote-write or sync route. The test refuses changed
executable bytes, wrong file bytes, raw FIDs and oversized output. Disconnect
terminates a held child; an independent cold state retains local imported
bytes and restores neither the profile nor consent. This is **not** a
general OS sandbox for running an arbitrary vendor program, a real Quark
login, or a production connector. Only the isolated harness registers it.
Run with `sh scripts/interop/quark/owned-process-read.sh /absolute/path/to/Chromium`.

The descriptor-only owned variant measures a separate trusted supervisor
as well as the reader. Happy opens exactly one stage output file and passes
that descriptor. The supervisor sets no-new-privileges and applies an
architecture-checked Linux syscall filter before running the exact sealed
reader. The reader cannot open or create files by pathname or create the
tested IPv4, IPv6 or Unix sockets. It does not need pathname opens for the
permitted artifact operation. The kernel limits any stage artifact write to
16 MiB; over-limit data is never accepted by Happy. Both images are pinned; a changed supervisor
or a denied filter has no path to an unsupervised reader. The tested controls
are not a universal sandbox for arbitrary vendor code. See the Linux
[syscall filtering documentation](https://docs.kernel.org/userspace-api/seccomp_filter.html).
Run with `sh scripts/interop/quark/owned-confined-read.sh /absolute/path/to/Chromium`.
