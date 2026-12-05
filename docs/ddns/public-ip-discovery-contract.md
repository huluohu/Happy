# 固定公网地址发现合同候选 v1（待内审，不是实现）

只读核验日期2026-11-18。没有请求发现API、安装软件或改系统网络。正式来源：
- [IANA IPv4 Special-Purpose](https://www.iana.org/assignments/iana-ipv4-special-registry/)（页面Last Updated 2025-10-09）
- [IANA IPv6 Special-Purpose](https://www.iana.org/assignments/iana-ipv6-special-registry/)（同日）
- [ipify官方用法](https://www.ipify.org/) IPv4/IPv6 JSON。

## 产品地址策略，不能冒充IANA精确可路由分类

IANA的Globally Reachable字段不保证某台机器端到端可达；部分special-purpose记录标True。首批为了只发布普通主机出口，**保守拒绝全部special-purpose，包含可全球转发的特殊anycast/过渡段**。这是Happy的更严格产品选择，不声称它们都“不可路由”。不随运行时下载注册表；后续变化需版本化规则/测试审查。

先严格netip解析，原文本必须等于规范String，拒zone/空白/IPv4-mapped/错family。IPv4只接受未命中下表的普通unicast；IPv6先匹配下面冻结的RIR ALLOCATED allowlist，再减特殊段。因此RFC1918/CGNAT/documentation不因IsGlobalUnicast==true而漏过。

### IPv4固定拒绝前缀（上层已覆盖的子条目不重复）

`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.31.196.0/24`, `192.52.193.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `192.175.48.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `240.0.0.0/4`。

另按unicast语义拒`224.0.0.0/4`组播。255.255.255.255被240/4覆盖。192.0.0.9/.10虽注册表标global也拒，不能用最长前缀例外重新允许。192.88.99整个废弃父段保守拒绝，不仅拒仍列出的.2子项。

### IPv6固定集合

仅2000::/3不充分，会放过3000::1、3ffe::1等reserved。按[IPv6 Global Unicast官方表](https://www.iana.org/assignments/ipv6-unicast-address-assignments/)（Last Updated2025-10-10），冻结下列RIR ALLOCATED前缀；未列出即拒绝，完整机器可读源在ADDRESS-RULES.json：

`2001:200::/23`, `2001:400::/23`, `2001:600::/23`, `2001:800::/22`, `2001:c00::/23`, `2001:e00::/23`, `2001:1200::/23`, `2001:1400::/22`, `2001:1800::/23`, `2001:1a00::/23`, `2001:1c00::/22`, `2001:2000::/19`, `2001:4000::/23`, `2001:4200::/23`, `2001:4400::/23`, `2001:4600::/23`, `2001:4800::/23`, `2001:4a00::/23`, `2001:4c00::/23`, `2001:5000::/20`, `2001:8000::/19`, `2001:a000::/20`, `2001:b000::/20`, `2003::/18`, `2400::/12`, `2410::/12`, `2600::/12`, `2610::/23`, `2620::/23`, `2630::/12`, `2800::/12`, `2a00::/12`, `2a10::/12`, `2c00::/12`。

随后拒`2001::/23`, `2001:db8::/32`, `2002::/16`, `2620:4f:8000::/48`, `3fff::/20`。2001::/23覆盖其中全部协议指派/特殊anycast/ORCHID/DETs子段，不开例外。

allowlist外一律拒，因而包括unspecified/loopback/mapped、NAT64 `64:ff9b::/96`与`64:ff9b:1::/48`、discard `100::/64`、新dummy `100:0:0:1::/64`、SRv6 `5f00::/16`、ULA、link-local、multicast；也保守拒未来2000/3外可用分配，须产品更新后支持。不能称“自动支持未来所有公网IPv6”。

## 固定wire

- IPv4：GET `https://api.ipify.org/?format=json`，逻辑Host/SNI `api.ipify.org`；IPv6对应 `api6.ipify.org`。官方JSON例是单键ip。不用api64、不JSONP、不credential、不cookie、不任意endpoint。
- 原点固定，生产DNS只为固定host；2s整个调用（含DNS/TLS/body），head≤4KiB/body≤1024B，HTTP200、application/json（允许正常charset参数）、禁止非identity压缩/重定向。HTTP client不自动retry；每次调用单GET；预取消/nilctx拒绝无I/O。
- 私有transport：Proxy:nil、系统TLS验证/TLS≥1.2、Header不含Authorization/Provider token，错误固定`discovery_invalid|discovery_unavailable`，不返回远端body/内部URL/path。Close先deny/cancel→锁外join，不只CloseIdle。
- 输出仅family/canonical address；时间戳由调用方可信clock记录，不信回包时间。JSON严格单对象单字段，不接受duplicate/unknown/null/非string、尾随文档或无效UTF/转义。地址本身还经过上述pure规则。
- 固定host并不等于任意DNS回答安全。候选生产dial先解析该固定host，逐个拒私网/特殊地址、在2s原deadline内拨已核验literal IP，保留固定SNI并避免二次DNS。IPv4和IPv6端点分别限定tcp4/tcp6；无合法地址就failclosed。不需要安装resolver或改DNS。该部分需独立owned resolver/dial反例，生产不导出注入接口。
- 测试仅专用tag让固定逻辑host拨owned loopback并信私有CA；默认build无该constructor，外部无tag编译负例。源返回的8.8.8.8等只作为合成字符串，测试绝不拨那个地址。

## 具体验收向量

另附ADDRESS-VECTORS.json，是候选合同数据，尚未执行产品validator。每个CIDR必须补first/last/相邻外点边界，并以标准库解析核对前缀属于性；不把现有Go IsGlobalUnicast当oracle。显式全special拒绝意味着无需例外优先级。

协议负例：IPv4端点返回IPv6/反向、IPv6无网络不得fallbackIPv4；同字段二次覆盖、大小写IP非canonical、mappedIPv6、空格/zone、未知字段、null、trailing、1025B、错误MIME/status/redirect、错误CA/SAN、body中secret不入错误、取消deadline且无成功输出。两次独立调用不重用旧IP作失败fallback。没有真实公网API观察资格。

## 冻结修订：单GET和严格Unicode

生产transport固定DisableKeepAlives:true；强制HTTP/1.1（禁止HTTP2协商/复用），每个request Close=true，禁止redirect，不能复用idle连接触发net/http GET自动重试。生命周期允许多次显式调用，但每个调用独立一次HTTP request；DNS尝试多个已验证literal连接不算发送多个GET。ownedTLS将计数完整请求，失败/关闭/取消不得自动再发。

解码前先utf8.Valid(raw)与已有internal/jsonbound.ValidUnicodeEscapes(raw)，再token级闭合对象/重复字段检查和单string ip；不得仅json.Unmarshal，因为默认会替换非法UTF或孤立surrogate。明确负例原始0xff、\ud800、\udc00、错配surrogate、duplicate ip；拒绝后无结果、无日志body。

此候选纯包不依赖core，不存token，不自动调用，不新增配置/schema/grant/runtime。用户未同意IP发现时上层不调用。最终构建/test contract不继承自动策略授权。
