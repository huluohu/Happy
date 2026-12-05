# 证书续签建议 / Certificate renewal reminder

证书页检查 PEM、DER 或读取证书库记录后，若首张证书是已生效的非自颁 TLS 服务端证书，详情显示建议开始续签的时间和状态：窗口未开始、已进入窗口、证书已过期。根证书、中间证书、客户端专用证书、未生效证书和无有效时段的证书不显示此提示。

建议使用叶证书实际的 `NotBefore`、`NotAfter` 计算，窗口从有效期最后三分之一开始，精确到秒（向上取整）。例如，64 天证书在签发有效期开始后 42 天 16 小时进入窗口，不假设所有证书有效期都是 90 天。显示时间采用界面所在设备的时区，响应中的 `startsAt` 为 UTC。

此功能只读、不发网络请求、不更新证书库，不表明证书已部署或受信任。它不读取 CA 的 ACME Renewal Information，不注册后台任务，不请求新证书，也不会替换在线证书。证书实际部署和 ACME 自动续签仍需独立实现与验收。

The window is a local estimate, not CA advice or proof of active deployment. No renewal or configuration happens when the report is read.
