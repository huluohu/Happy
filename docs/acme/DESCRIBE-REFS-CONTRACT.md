# DescribeRefs：本批最小冻结合同

只做原生元数据读取与 OpenACMEInstallation 兼容；不含 purpose writer/signer、网络、Store 修复或执行。依据 a3473 设计与待独审 Store 固定 f6；须以其最终修复冻结版为实施基线，不并行改其修复。

## API（命名可等价，权限/字段不可省）

`DescribeRefs(ctx, nativeBinding, installationID, accountRef, leafRefs) -> Description | error`

- nativeBinding 是实际 `ACMEVaultBinding{Owner, Epoch}`，不是 formal Book epoch/version。
- accountRef 是完整 `ACMEVaultRef`，purpose=account；leafRefs 长度1..8、完整tuple、purpose=leaf、ID不重复。
- 所有 VaultID 必须等于实际已认证 header.ID，所有 Ref 的 ID/Purpose/SPKI/Revision 必须逐字段匹配当前存储记录。Ref.Revision 不必等于更晚的 header.Revision。
- installationID 非空、语法有界。**已 enrolled 时，必须精确等于认证 header.RecoveryInstallation，且 native配置 c.ID 必须用它调用；同 owner/epoch 也不能换一个安装ID。** 不自动映射、归一或认领。旧 unenrolled 可作原有 preview-only 配置，输出 RecoveryInstallation 为空，不能称已绑定/已恢复 Store。

Description 仅含实际 VaultID、NativeBinding、KeySnapshotRevision、RecoveryInstallation、LockState，以及 Account/Leaves 的 `{exact Ref, copied canonical public SPKI DER}`。DER 的SHA256必须等于对应Ref.SPKI。LockState 只允许 `key_only` / `enrolled` / `restart_locked`，仅在全部认证/元数据检查成功后返回。所有状态均是 description-only，绝不授予执行/写/签名资格。

不返回 crypto.Signer、crypto.PublicKey 接口对象、PKCS8、master/派生密钥、Store/CAS句柄、路径、nonce或解锁方法。输出DER/数组必须全新复制；无可变内部指针别名。描述对象的普通Format/JSON应保守脱敏，不能直接变成浏览器原生私有投影。

## 生命周期与故障表

- 纯 valid legacy：允许描述，旧普通API原规则不变。
- 已enrolled、认证完整：允许描述；即使同进程或restart_locked，**普通Stage/Lease/Sign、旧已发Signer、CAS的现有锁闭规则全部不变**。不得设置recoveryActive=true。
- closed/revoked：返回错误、零Description。fenced/unknown同样拒绝，不能伪装成可描述的restart_locked。
- key/history pending、单/双缺失、MAC/ciphertext/ref/master不匹配、迟到custody变化：拒绝，按原store规则fence，绝不返回缓存公钥或“空store”；故障仍为unavailable/unknown，不能被metadata成功掩盖。
- ctx取消：入口、取得锁后、最后发布前复核；不产生迟到Description。

操作先取共享vault生命周期lease，再数据mutex；读取/解密仅在vault内部完成。先/后校验custody与key/history一致性，在返回前作有限ACK观察；校验本次读取文件身份/权限/链接/ACL，拒绝初次读取后同字节换inode等迟到变化。Close/Revoke加入并等待该lease；关闭后不发布。不得在持有vault mutex时调用Gateway/Authority/网络回调。

所有PKCS8及解密中间buffer按已有clear规范清除；临时私钥对象不缓存/返回，可清理的标量及时清理。不声称Go GC/内存取证级别擦除。不能靠普通Lease().Public()来实现本API。

## 仅改管理兼容点

OpenACMEInstallation 以 `c.Binding,c.ID,c.Account,c.Leaves` 调用描述API，核全部公钥/ref绑定后捕获不可变元数据；enrolled且c.ID错必须拒绝。原formal owner、issued session、c.IdentityEpoch、全source digest、Host:port/SAN、配置/book/version/expiry/digest等全部保留。Gateway.mu下不加磁盘I/O；status/preview仍是捕获快照+known in-process closure，执行永false，不宣称fresh custody。

## TDD与可复用测试

1. 复用 `acmeVaultFixture`、Create/Stage、`TestACMERecoveryStoreEnrollmentCASAndRestartLock`：legacy/enrolled/真实Close→Open均能描述原公钥；普通Lease/Sign/Stage及重开CAS仍原样拒绝。比较vault+history二对文件字节、revision与fault写/签名计数，描述零写零签。
2. 复用 `TestIndependentACMEVaultRefTupleAndPublicFormatting`：逐字段wrong owner/epoch/VaultID/installation/ref ID/purpose/SPKI/revision；有效DER可ParsePKIXPublicKey且hash匹配，调用方篡改DER/Leaves不改变下一次结果；无私钥/路径/Signer/Store投影。
3. 复用 `TestACMERecoveryStoreEnrollmentCannotBeRemovedByHistoryLoss`、`TestACMERecoveryStoreFaultsFenceAndRestartReadonly`、`TestACMERecoveryStoreAuthenticatedCorruptionRejected`：单/双缺失、pending/tamper/unknown/fence不得用metadata绕过。
4. 复用 `TestIndependentACMEVaultLateObjectCustodyBeforeAcknowledgement`、`TestACMEVaultAtomicAcknowledgementRejectsSameBytesNewInode`、`TestIndependentACMEVaultStoreLinksAndFIFOFailClosed`：读完后/发布前替换、chmod、symlink/hardlink、root/master变化不得迟到返回。
5. 复用 `TestIndependentACMEVaultCloseJoinsStageAndWithholdsRef`、`TestIndependentACMEVaultCloseJoinsBothWaitersAndWithholdsSignature`、`TestACMERecoveryStoreCloseRevokeJoinsCAS` 的barrier：Close/Revoke/ctx覆盖描述lease，不返回迟到公钥快照；不解除既有锁闭。
6. 原 `TestACMEManagement*` + HTTP `TestACMEHTTP*`/独审fa9全部保留。新增 enrolled正确c.ID成功preview、同vault同owner错c.ID拒绝；状态/preview永非execute，无Stage/Sign/CAS/网络副作用。

这些是测试设计与复用入口，不是已执行结果。本批到纯metadata兼容即冻结独审；purpose writer与完整原订单read操作另批。
