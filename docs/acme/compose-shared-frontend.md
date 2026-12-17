# 双站 HTTPS 续签：隔离 Compose 部署

适用于 Linux Docker Engine 28+、Compose 和 Python 3.8+。复用[已批准的双站规则和续签资料](../native-shared-frontend-acme.md)。不改默认安装，不发布管理、站点或挑战端口；仅供同一隔离网络空间里的自有 CA、固定上游和客户端使用。

## 准备

- 将现有数据、审批、证书输入、保险库和记录放在一个专用绝对路径下。容器内外使用**相同路径**，保留既有审批引用。不挂载家目录，也不在环境变量或 Compose 中填写密钥。停止使用同一数据或资料的其他 Happy 实例。
- 专用根、数据目录为 `10001:10001`、0700；私有文件为 0600，不用符号链接。在根下新建同属主属组的 0600 文件 `.happy-acme-root`，只写一行 `happy-private-acme-v1`。标记不授予续签权限。
- 使用你控制的、无外网且不发布端口的网络空间；可用以下独立 Compose（从仓库根目录运行；已有部署保持原工作目录及项目名）。镜像须已在本机、已核验且提供 `/bin/busybox`。

```sh
docker compose --project-directory "$PWD" -f docker/standalone/acme/namespace.yml up -d
```

将持有者镜像 ID 放入 `HAPPY_ACME_NAMESPACE_IMAGE`。操作者可给自有 CA、上游和验证客户端设置 `--network container:happy-acme-loopback`；Happy 不会接管它们。

## 启动并核对

```bash
opt=(--image "$HAPPY_IMAGE_ID" --namespace happy-acme-loopback \
     --root /srv/happy/acme --data /srv/happy/acme/data \
     --profile /srv/happy/acme/shared-front.json --listen 127.0.0.1:16666)
python3 scripts/acme-frontend-compose.py check "${opt[@]}"
python3 scripts/acme-frontend-compose.py up "${opt[@]}"
python3 scripts/acme-frontend-compose.py ps "${opt[@]}"
```

`HAPPY_IMAGE_ID` 是已核验的本地 `sha256:…`。检查和启动不会放宽审批，也不代表已续签。用同一网络空间内信任自有 CA 的客户端，分别对两个精确域名发起**新的** TLS 连接。确认完成后仅获批准站点换证，另一站仍呈现原证书并返回原上游内容。

订单回执不明时，不重试。沿用原参数和批准文件检查保存的结果。查询只读取本地记录，不加入前端网络空间，也不要求网络空间持有者仍在运行：

```bash
python3 scripts/acme-frontend-compose.py outcome "${opt[@]}" --policy /srv/happy/acme/a-renewal.json
python3 scripts/acme-frontend-compose.py down "${opt[@]}"
```

如果前端配置或服务数据已移走，仍可用原专用根和原批准策略离线查回执：

```bash
python3 scripts/acme-frontend-compose.py outcome --image "${HAPPY_IMAGE_ID:?}" \
  --root /srv/happy/acme --policy /srv/happy/acme/a-renewal.json
```

仅 `outcome` 允许同时省略 `--namespace`、`--data`、`--profile`、`--listen`。
如原来指定了 `--project`，沿用原值。根目录、标记、策略及其引用的私有记录仍须有效。
查询容器禁用网络并只读挂载原根，既不会重启站点，也不证明在线证书已经切换。

`down` 保留目录和续签记录。先停 Happy，再停网络空间。另一个部署要用独立资料、网络空间和 `--project happy-acme-…`。不支持公网 CA、宿主机端口发布或生产 NAS 验收。
