# 大喜 · Docker 安装指南

适用于 **Linux、Docker Engine 28.0+、Compose v2.24.4 或更新版本**。以下是联网从源码全新安装（默认单卷）。已有[预构建镜像归档](docker-prebuilt.md)或[旧实例](docker-advanced.md)？请走对应流程，不要执行下方构建。

![Docker 安装三步：构建并启动、登记管理员、打开管理台](images/guides/docker-start.svg)

## 1. 构建并启动

需要独立文件盘？请先看[双挂载安装](docker-advanced.md#独立文件目录可选仍用这份-compose)。否则在完整源码的 `docker-compose.yml` 所在目录运行：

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
| 升级或恢复 | [升级前](docker-advanced.md)保留旧镜像和备份；[恢复到独立数据卷](docker-cold-restore-stage.md)，先确认能登录、文件和设置都在，再切换。不要用 `down -v` 删除数据卷。 |
## 独立文件目录（可选，仍用这份 Compose）
[配置独立文件盘和私有 HTTPS](docker-advanced.md#独立文件目录可选仍用这份-compose)。账号、设置留在应用卷，用户文件单独挂载。
