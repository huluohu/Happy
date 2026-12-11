# DLNA management integration and qualification

## Actual scope, not a completion claim

Linux 隔离网络已验证组播、媒体读取和管理页面。实体播放器、Docker 组播和生产网络未验收。

The branch implements a real independent protocol service, Gateway-owned controller,
owned-file snapshot adapter, typed authenticated management HTTP and standalone
`DLNAManagement.vue`. It does not certify playback, a DLNA profile or TV/phone
interoperability. Actual LAN sockets/multicast were deliberately not exercised.
App mounting and integrated product browser acceptance remain separate work.

Only explicitly selected owned File Browser records are accepted. A selection is
`fileId/revision/sha256/title/mime`, never a native path. The core adapter resolves
these through the existing owner ACL and exact-version download, streams/hash-pins
an anonymous immutable file snapshot. Confirmed stop closes active readers.
Individual selection is limited to eight records. Folder selection is limited to
16 eligible direct children and 128 MiB per snapshot. Both sources retain the File
Browser limit of 16 MiB per file. No native path input, recursive disk scan,
private-blob access, or RAM media copy exists.

Management login authorizes preparing and explicitly confirming a read-only public
share. It does not authenticate UPnP clients. Anyone in the exact approved client
CIDR scope can read the approved media while listening. UI review exposes the full
selected manifest, listeners, advertise URL, interface, client ACLs, callback/notify
targets, SSDP mode/TTL and limits. There is no transcoding or codec inference.

## Gateway and durable state

`Gateway` owns the only controller. Core API methods are `PreviewDLNA`,
`PreviewDLNAStop`, `ExecuteDLNA`, `CancelDLNA`, `DLNAStatus`, `DLNAReceipt` and
strictly read-only `DLNAReadReceipt`.
Preview imports the exact owned versions but creates no listening socket. Execute
requires the original session/identity/config/module binding, digest and idempotency
key. Pending durable state precedes network effects. The two-minute review expires
and disposes its snapshot; prepare time is bounded to 60 seconds. Core limits four
active shares, four pending/preparing reviews and sixteen saved share records.

Schema24 stores only opaque selections, resource metadata, complete approved config
and digests. It never stores media bytes or source filesystem paths. On Gateway
Close, logout or invalidation of the running owner/session authority, runtime stops and joins
readers/workers. An accepted folder snapshot does not continuously read or watch its source
registration. Folder re-registration or withdrawal is not a stop mechanism; stop the share first. Every process reopen leaves saved enabled records `restart_locked`
with no HTTP/UDP listener. A new exact review and explicit execute are needed.
Back up the complete stopped data directory with its matching Happy build. Older
builds do not read the new folder selection or its stale-review receipt even
when the enclosing schema number is unchanged. To revert, use a verified backup
from before the first folder share or stale-review receipt and its matching build.
Loaded enabled UI policy is read-only until separately reviewed stop; disabled
saved policy may be edited and reviewed again. Stop itself is a separate approval.

Unknown execution must not be resubmitted. Check the original receipt with its exact
plan/digest under fresh current authority for the exact original actor; no
execution key is needed or returned. A running receipt may be polled; missing, contradictory or unknown
proof remains unresolved. Generic public JSON includes typed sanitized Jobs, not
source IDs, hashes or the private share config. The central schema feature union
and recovery classification are integration responsibilities.

## Authenticated HTTP contract

The existing `api` queue supplies the signed-in cookie and `X-Happy-Session`.
Server enforces enrolled unrestricted owner authority, Host/Origin, strict closed
UTF-8 JSON, no query/raw-path aliases, 64 KiB body and shared control admission.

| Method / route | Body | Result |
| --- | --- | --- |
| GET `/api/dlna/status` | none | `DLNAStatus` |
| POST `/api/dlna/preview` | `DLNADraft` | `DLNAReview` |
| POST `/api/dlna/stop-preview` | `{name,version}` | `DLNAReview` |
| POST `/api/dlna/execute` | `{planId,digest,key,confirm:true}` | exact typed Job |
| POST `/api/dlna/cancel` | `{planId}` | `{cancelled:true}` |
| POST `/api/dlna/receipt` | `{planId,digest}` | original exact typed Job |

Execute without literal `confirm:true` is400. Unknown outcomes return their
nonempty original Job rather than discarding evidence. Network/owned-object ACLs
remain enforced by core, independent of cookie or button visibility.

## Standalone Vue mounting contract

No global model, App or navigation is changed. Mount within the session-generation
keyed authenticated workspace. Suggested owner-only navigation label: Media sharing;
`open-files` should activate the existing File Browser view.

Props:

- `state: State`, `locale: Locale`, `active: boolean`, `readStatus: string`.
- `blocked: boolean`: other mutation-owner hold, not this component's own hold.
- `enrolled: boolean`: actual enrollment, not a role label.
- `canConfigureLAN: boolean`: use server `canConfigurePrivateNetwork` permission.
- `recovery: DLNARecovery|null` where `DLNARecovery={receipts:DLNAReceipt[]}`.
- `currentContext:()=>DLNAContext`, returning `{session,owner,identity,version,
  active,current,allowed,blocked}`. `version` is main config version; identity is
  current identity-book version; `allowed` is actual owner+write capability.

Events:

- `mutation-state(pending,unknown,awaiting)` and `dirty(boolean)`.
- `recovery(fullRecovery)` always retains all unresolved original receipts.
- `receipts(fullEvidenceKeys)` contains complete DLNA keys, including empty array
  when genuinely all locally resolved. This is not permission to clear other
  modules or unproven central entries.
- `settled(exactEvidenceKey,verifiedJob)` only after matching the original
  detached tuple and terminal Job from the original owner-bound read endpoint.
  Central code should independently run `dlnaReceiptJob(expected,verifiedJob)`
  and remove only that exact original key. Arbitrary public-state jobs do not
  settle these receipts.
- Legacy `receipt(planId)` emits nonempty IDs only. Never use an empty receipt to
  clear a module. `refresh`, `unauthorized` and `open-files` have no payload.

`DLNAEvidenceKey` is `{module:'dlna',planId,digest,operation,version,moduleVersion,
ownerStamp,identityVersion}`.
`version` is the Job/main config version; `moduleVersion` is the original DLNA
module version. Each detached receipt seals the original ownerStamp
(epoch/AuthVersion) and identityVersion at operation creation, scopes all recovery
to that owner/session generation and preserves that scope across tab remounts.
The central ledger must retain it.
Do not infer owner from job display labels or allow a later owner to inherit it.

Recovery receipts are exact closed `{module:'dlna',planId,digest,operation,name,
version,moduleVersion,ownerStamp,identityVersion,resources,jobId,jobAt,state}`.
`resources` contains only public immutable metadata. No execute key, complete
review, config, source selections or approval expiry enters SessionWorkspace.
`dlnaDetachedReceipt(review,originalContext)` seals these values before sending.
`restoreDLNARecovery` rejects extra keys or old reusable-plan forms; a different
ownerStamp is rejected by the component. Original identityVersion is retained even
if the same owner's current identity-book version has since increased. Restore
renders only a read-only evidence panel and original-receipt check, never an
executable ApprovalReview. The current execution key lives only in the volatile
execute closure and is discarded with that request; it is never emitted.

`decodeDLNAJob(value,publicActor=false):Job|null` is exported for shared proof
validation. For public state use `(value)=>decodeDLNAJob(value,true)` so actor must
match `actor-` plus24 lowercase hex characters. The decoder permits only exact
Job keys, `dlna.start`/`dlna.stop`, valid48hex IDs/64hex digest, a safe integer
version, a real UTC calendar timestamp and the explicit status/code combinations.
It returns null for extra fields, malformed actors or contradictory evidence.
The central framework still must prove unique full tuple and owner scope; a valid
unrelated typed Job cannot settle a receipt.

The component uses existing `api`, authenticationTransaction, SessionReadGate,
PreviewGate and shared ApprovalReview. It has no direct fetch, browser storage,
new auth path, global CSS or replacement theme. Six existing locales are complete.
Native inputs and existing surface/fields/actions classes inherit the four themes.
Source updates do not silently rebase captured revisions.
The media-category picker narrows the current authorized owned-file list using
filename extensions only. It changes neither selection nor review, reads no
additional data and does not verify content decoding or playback.
Saved-share source details compare each already approved item ID, revision and
SHA-256 with the current complete owned metadata view. An absent active row is
not a deletion claim. An unavailable or stale catalog produces no comparison
claim. Opening the details reads no content, sends no request and leaves
publication and activation unchanged. Unknowns expose only
check-original, never replay. Late queued callbacks cannot cross auth/route state.

## 从已登记的文件夹分享

进入「媒体共享 → 选择自有文件夹」，浏览并选择一个具体的文件夹，再审阅资源清单和共享设置。
只纳入该目录的直属、格式受支持且未移入回收站的媒体。子目录、不支持的格式及相邻目录不纳入；
如需分享一个子目录，请进入它并单独选择。不接受系统路径。

完整目录分享最多 16 项、合计 128 MiB，正常单文件上限 16 MiB。对于通过
[独立文件盘的大文件入口](files/owned-folders.md#在独立文件盘启用-dlna-大文件)上传的大文件，
请选择确切文件并审阅，不要使用完整目录分享；仅支持大于 16 MiB、不超过 32 MiB 的 WAV
和 MP4。Happy 不会自动截取。批准前核对文件版本和完整清单；如清单在审阅后变更，重新选择并审阅。

若通过独立挂载登记文件夹，播放用临时副本占用该用户文件盘，不占用另一块应用数据盘。
原挂载不可用、变更或空间不足时，不会改用应用数据盘。未登记独立挂载的文件夹和逐个
选择的文件仍使用应用数据盘。Happy 会为应用数据保留写入空间；取消审阅、停止共享
或重启会释放相应的临时副本。
共享的是这一次确认的文件版本，后续新增的文件不会自动发布。切换目录、修改共享内容或撤换文件夹登记前，请先停止原共享，再重新审阅。运行中的共享不会监听文件夹登记变化。

## 在电视或媒体播放器上按类型浏览

新建媒体共享时，选择要共享的确切文件，再勾选「在播放设备上按类型分组」。
预览会明确显示分组方式；确认开启后，播放设备在共享根目录看到有内容的 Audio、Video
和 Photos 分类。可在各分类内浏览、排序和搜索，或从根目录跨分类搜索。未选中的文件
不会出现。分类采用审批时确认的媒体类型，不扫磁盘、不改文件、不转码，也不会扩大访问范围。

已有共享仍使用平铺清单。要修改已有共享，按原流程停止，加载配置后勾选或取消分组，
重新预览并确认。Happy 重启后配置仍保留，但不会自行重新开放共享。

## Linux 本机：诊断发现、浏览和播放

在「媒体共享 · DLNA / UPnP」选择文件，设置本机回环模式的 SSDP 监听端口，核对预览后确认。
没有确认的草稿不会出现在播放器里。Linux 上可用已安装的 `upnp-client` 对**这一个回环端口**
发单播查询（把 `PORT` 换成你批准的端口）：

```sh
upnp-client --timeout 2 search --bind 127.0.0.1 --target 127.0.0.1 \
  --target_port "$PORT" --search_target urn:schemas-upnp-org:device:MediaServer:1
```

核对结果的设备标识和描述地址，确认地址使用 `127.0.0.1` 和已批准的媒体 HTTP 端口，再把该条结果中的 `LOCATION` 交给同一客户端：

```sh
upnp-client --strict --timeout 2 call-action "$LOCATION" ContentDirectory/Browse \
  ObjectID=0 BrowseFlag=BrowseDirectChildren 'Filter=*' StartingIndex=0 RequestedCount=8 SortCriteria=
```

按类型分组时，将 `ObjectID=0` 换成结果里的分类 ID，再浏览一次；文件条目的
`res` 是可交给媒体播放器的 HTTP 地址。不要将媒体端口转发到公网。若不想继续分享，
在 Happy 中审阅并确认停止，再重新查询：设备不会被新查询发现，原来的文件地址也不能再打开。
本机单播诊断成功不代表电视组播、Docker 或真实局域网环境已通过。

## Verification and boundaries

Owned loopback tests exercise real UDP discovery/alive/byebye; real HTTP device,
SCPD, Browse/Search, Range/HEAD/errors; actual file streams above32 MiB in provider
stress; cancellation/idle/budgets/concurrency; GENA callback servers; socket release;
Gateway owned publication/share/stop/reopen locked; persistence-before/after failure;
idempotency/revocation; and authenticated HTTP confirmation/Origin/Host/ACL.
UI focused tests cover owned selection/review/confirm/stop, unknown check-only,
queued stale auth, six locales/four theme props, strict public Job decoding and
multiple unknown original receipts settling only one exact tuple. These are mounted
Vue tests, not browser-pixel or actual assistive technology acceptance.

Run the separate Linux stock-player check with
`HAPPY_DLNA_STOCK_PLAYER=1 go test ./internal/server -run TestDLNAStockPlayerDecodesOnlyApprovedReachableMedia -count=1`.
A local control point discovers the owner-confirmed share through unicast SSDP, follows its
ContentDirectory advertisement and browses Audio, Video and Photos. Installed FFmpeg
independently decodes the advertised WAV, lossless H.264 MP4 and PNG, comparing all samples,
frames and pixels with their original fixtures. The unselected file stays out of the catalog;
after stop, fresh discovery and playback both fail. This is same-host loopback evidence,
not real multicast or TV/mobile qualification. FFmpeg with libx264rgb is a verification
dependency, not a Happy runtime dependency.

No actual LAN multicast membership/send, real TV/phone/control-point playback,
real network-interface replacement, non-Linux runtime or broad OS qualification
was performed. Multicast mechanism code is tested only through safe loopback
packet-info/source-interface sockets and intent-denial tests; it is not wire evidence
for a real multicast route. IPv6 SSDP, TLS UPnP/SSDP, optional mutating actions,
dynamic library updates, operator-defined nested folders, playlists, thumbnails and DLNA
profile/certification are unsupported. HTTPS is rejected rather than downgraded. The stock-player
test proves only the actual named formats and client used. These remaining qualifications
prevent claiming the whole M21 complete.
