# M06 typed built-in scheduler — first usable slice

Baseline ee8cf25. Parent authorized ongoing Happy development, local synthetic validation and routine implementation choices without repeated design approval. No actual user timers/services/credentials/network/security changes; no arbitrary shell, outside actions, upload/push/publication or old-service operation. M08/M02/M05 remain partial; Windows access-log custody stays blocked and OS/platform risks remain.

## Scope and choices

Actual first task: `service_status`, a read-only snapshot of Happy's known runtime state for one named service, NOT network health/probing or a mock. No fixture task type is accepted by product APIs. Cron expressions, events, mutating module tasks, retries/backoff and arbitrary executables remain planned, explicitly unavailable. Choose a lightweight embedded Go worker and bounded private atomic JSON beside state.json (same volume), rather than OS cron or a new dependency/database. A shared private-snapshot helper may be extracted from the existing access log writer without changing its behavior.

Default every new task disabled. Maximum32 tasks,128 recent runs,64 mutation receipts; store2MiB cap. Configurable interval10–86400seconds, or daily HH:MM in an explicit IANA timezone (embedded tzdata, `Local` forbidden). Interval anchored in UTC when approved. Daily spring-forward nonexistent times skip that date; fall-back duplicate wall time runs only earliest occurrence once/date. Never use host local timezone implicitly. Next trigger is advisory during preview; interval starts relative to successful approval commit.

Missed trigger grace5seconds; beyond it skip and record one aggregate missed occurrence, never storm-replay. Startup skips every already-past trigger and marks interrupted running records unknown, never replays. Durable next occurrence + running intent must be committed before dispatch. Per-task overlap prohibited and global concurrency4; overlaps/capacity skips recorded without retries. Fixed5second task timeout, cooperative cancellation. Disable/reconfigure cancels owned active run; completion under an older job revision cannot publish stale results. Close cancels/joins owned worker outside gateway lock.

## Authority and storage

Config needs an enrolled unrestricted live owner, exact subject/session/identity/config/store versions and2minute approval expiry. Bootstrap can read but cannot grant durable schedules. Enabled tasks carry explicit narrow read-only grant: actor ID/identity epoch/auth version, named service and expiry (`until`, at most7days). Recheck durable identity role/scope/credential generation at dispatch and completion; suspended invalid grants cannot resume without a new approval. Disabling can always be approved even if expiry is past. No dangerous action bypasses single-operation approval: no such task type is available.

Owner views all; scoped readers only see jobs/runs for their allowed service names. Public projections omit private grant identity/credential generation and receipt binding. Run output allowlist is runtime enum/configVersion/observedAt, never URLs/headers/credentials/raw errors. Historical records do not authorize execution. Atomic file corruption/external changes/unsafe custody/uncertain persistence fence scheduling and config writes, preserve evidence. Runtime status remains visible for diagnosis; no reset/delete endpoint. Policy receipt subject binding survives sessions for read-only checking; approval remains session-bound and nonrestorable. Client unknown evidence bounded RAM per owner, never browser persistent storage. Unsupported filesystem custody keeps scheduler blocked.

## API contract

`GET /api/schedules` -> `{version,status:"ready"|"blocked",items:[{spec,revision,nextAt?,condition:"disabled"|"scheduled"|"running"|"blocked",code?}],runs:[{id,name,service,dueAt,startedAt?,finishedAt?,status:"running"|"succeeded"|"skipped"|"cancelled"|"unknown"|"blocked",code?,result?:{runtime,configVersion,observedAt}}]}`.

`ScheduleSpec = {name,type:"service_status",service,enabled,timing:{mode:"interval"|"daily",zone,everySeconds?,at?},until}`. Use no irrelevant timing field; interval zone still explicit (display only, arithmetic UTC). Name/service same existing48ASCII identifier rules; until RFC3339 normalizedUTC.

`POST /api/schedules/preview {version,spec}` -> `{id,version,configVersion,before:Spec|null,after:Spec,expires,nextAt?}`.
`POST /api/schedules/execute {planId,key,confirm:true}` -> `{id,planId,status:"succeeded"|"unknown",version}`.
`POST /api/schedules/cancel {planId}` -> `{ok:true}`.
`POST /api/schedules/receipt {planId,key}` -> same receipt or `schedule_receipt_missing`.

State adds `canManageSchedules` only enrolled unrestricted owner with writable state. Errors invalid_schedule/schedule_blocked/schedule_busy/schedule_identity_required and existing forbidden/approval_binding/config_conflict/plan_expired/invalid_key. Generic transport unknowns preserve original evidence, never auto-execute again.

## UI and acceptance

Real navigation M06 becomes partial, six locales/four shared themes, single canonical native inputs/select/datetime and ApprovalReview. List tasks, select/copy new, create/edit disabled default, explicit grant expiry/timing/DST/missed/overlap/readonly descriptions, before/after preview/cancel/execute, durable next time and latest bounded run outcomes. Unknown receipt and same-owner relogin checking never restore execution authority. Viewer sees scoped records and no editor. Error/empty/loading/focus/narrow/long text validated in actual browser with synthetic existing identity and service. Tests use pure clock calculations or owned fixture jobs; product has no test endpoints or simulated success.

No final M06/full product claim; high-throughput/endurance, full raw-log archives, all platforms/remote CI/manual credentials remain qualifications.
