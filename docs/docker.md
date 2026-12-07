# 大喜 · Docker 安装指南

适用于 **Linux、Docker Engine 28.0+、Compose v2**。准备完整源码；首次构建需要联网下载依赖。

![Docker 安装三步：构建并启动、登记管理员、打开管理台](images/guides/docker-start.svg)

## 1. 构建并启动

在含 `docker-compose.yml` 的目录运行：

```sh
docker compose build
docker compose up -d --wait
```

## 首次管理员初始化

**仅用于全新安装**，没有默认密码。先在本机准备一份符合[格式要求](password-policy.md#format-and-provenance)的 `password-policy.json`，然后运行：

```sh
docker compose stop happy
docker compose run --rm --no-deps -T --entrypoint /bin/sh happy \
  -c "$(cat docker/receive-private-file.sh)" -- password-policy.json < ./password-policy.json
docker compose run --rm --no-deps -it happy \
  -data /var/lib/happy -identity-action initialize-interactive \
  -password-policy /var/lib/happy/password-policy.json
```

按提示输入用户名、显示名和密码，再输入屏幕上的完整确认编号。登记成功后，运行 `docker compose up -d --wait`。

## 3. 打开管理台

在 Docker 主机打开 <http://127.0.0.1:16666>，用刚设置的账号登录。远程管理用已有的 SSH 隧道，例如 `ssh -N -L 16666:127.0.0.1:16666 user@host`；不要把管理端直接暴露到公网。

## 日常维护

| 要做什么 | 怎么做 |
| --- | --- |
| 看状态或日志 | `docker compose ps` · `docker compose logs --tail=100 happy` |
| 备份后继续运行 | `sh docker/cold-backup.sh --resume-after-backup` |
| 升级或恢复 | 升级前保留旧镜像和备份；[恢复到独立数据卷](docker-cold-restore-stage.md)，先确认能登录、文件和设置都在，再切换。不要用 `down -v` 删除数据卷。 |


从新目录升级时，不要直接执行 `docker compose up`，否则目录名可能被当成新项目名。用
现有容器的完整 ID 和已下载或构建的本地镜像 ID 先预检：

```sh
python3 docker/upgrade-local.py --source-container <原容器完整ID> --image sha256:<新镜像ID>
```

不指定 `--project` 时，从原容器识别项目名、管理端口和数据卷。核对预检输出后，同一命令
加 `--apply` 才会停机备份并升级。恢复或核对已启动的新容器时，按预检记录显式指定原项目名和端口。

已有可信的离线镜像？先读[本地镜像安装助手](../docker/install-local.py)的 `--help`；不要用源码构建流程替换现有部署。NAS、OpenWrt 和 Docker Desktop 不在本指南的验收范围内。[查看管理台实拍](../README.md)
