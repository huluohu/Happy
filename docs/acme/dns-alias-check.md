# 检查 DNS-01 别名（自有本机 DNS）

在你控制的本机权威 DNS 上，检查指定域名的 ACME 挑战别名是否与批准值一致：

```sh
happy acme-dns-alias-check --name='*.app.example.test' \
  --alias=_acme-challenge.auth.example.test --server=127.0.0.1:15353
```

也可用普通域名或 `[::1]:端口`。用小写域名且不加结尾圆点。命令只向该回环端口发一次 DNS 查询，核对唯一的本机权威 CNAME，不跟随别名、不使用系统解析器、不写任何记录，也不联系 CA。别名不符、回复截断或无权威应答就失败。通过只代表本机观察一致，不代表公网传播、DNSSEC、TXT 写入、通配符签发或续签通过。
