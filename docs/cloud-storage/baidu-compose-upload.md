# 百度网盘：Docker Compose 手动上传

默认仍是[只读](baidu-native-profile.md#linux-容器只读回调实验入口)。这个单独选项只接受原先的账号数据卷和上传记录目录，只能手动上传缺失文件：同名不覆盖，不另起名字，不启用定时写入或双向补齐。

## 从已运行的只读实例启用

1. 确认当前 Compose 项目、原数据卷和授权目录都正确。在原项目运行以下命令取得数据卷指纹，不要为备份副本重新生成：

   ```sh
   docker compose --project-directory "$PWD" -f docker/compose/source.yml -f docker/compose/compat/baidu-local-relay.yml \
     exec -T happy /usr/local/bin/happy baidu-compose-data-fingerprint /var/lib/happy
   ```

2. 按[原生版的上传记录说明](baidu-native-profile.md#可选启用上传)保管一份独立、由服务 UID 独占的记录目录。用主机上的同版二进制取得记录指纹。在私有 `baidu.json` 设置 `uploadJournalDirectory` 为 `/run/happy-baidu-journal`，并填写现有的 `uploadJournalIdentity` 和 `uploadJournalFingerprint`。设置 `HAPPY_BAIDU_JOURNAL_DIR` 为主机上的原记录目录路径，`HAPPY_BAIDU_DATA_FINGERPRINT` 为第 1 步的输出。
3. 用同一项目名、原 `happy_data` 和本机回调助手，把只读覆盖文件换成手动上传覆盖文件：

   ```sh
   docker compose --project-directory "$PWD" -f docker/compose/source.yml -f docker/compose/compat/baidu-manual-upload.yml up -d --wait
   ```

重新授权后，选文件、预览目标路径，再确认。**若结果未确认，先用「核对网盘上的同名文件」比对；不要重传或清空记录。** 恢复到另一数据卷时，移除配置中的三个写入字段，再用只读覆盖文件启动。不要用新指纹让备份副本接管旧记录。

实测范围：隔离 Linux x86-64、Docker Engine 28.5.2、Compose 2.40.3、自建网盘。文件最终写入但回执丢失后，重启并重新授权不会再次写入同名文件；仍可确认上传另一个新文件。未连接百度正式服务，未验收 NAS 或 Docker Desktop。
