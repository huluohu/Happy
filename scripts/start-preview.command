#!/bin/sh
# Local, disposable preview. Never installed as a service.
set -eu
cd "$(dirname "$0")"
printf '%s\n' 'Happy / 大喜 · 本机临时预览（开发候选）' '仅监听 127.0.0.1:16666。将创建临时数据，停止后清理。' '临时管理员在设置页创建，随数据一起删除。' '输入 START 启动；其他输入退出：'
IFS= read -r task_preview_confirmation || exit 0
[ "$task_preview_confirmation" = START ] || exit 0
task_preview_data=$(mktemp -d "${TMPDIR:-/tmp}/happy-preview.XXXXXX")
chmod 700 "$task_preview_data"
task_preview_pid=''
cleanup_preview() {
  trap - EXIT INT TERM
  if [ -n "$task_preview_pid" ]; then
    kill -TERM "$task_preview_pid" 2>/dev/null || true
    wait "$task_preview_pid" 2>/dev/null || true
  fi
  case "$task_preview_data" in */happy-preview.??????) rm -rf -- "$task_preview_data";; esac
}
trap cleanup_preview EXIT
trap 'exit 0' INT TERM
./happy -listen 127.0.0.1:16666 -data "$task_preview_data" &
task_preview_pid=$!
task_preview_wait=0
while [ ! -s "$task_preview_data/state.json" ]; do
  if ! kill -0 "$task_preview_pid" 2>/dev/null; then
    printf '%s\n' '未能启动；若端口已占用，请先退出已有预览。未更改系统网络。'
    exit 1
  fi
  task_preview_wait=$((task_preview_wait + 1))
  [ "$task_preview_wait" -lt 100 ] || { printf '%s\n' '启动超时，请保留错误信息。'; exit 1; }
  sleep 0.1
done
printf '\n%s\n' '在本机浏览器打开：http://127.0.0.1:16666' '在设置页创建临时管理员，即可体验；这些凭据只存在于本机临时数据里。'
printf '\n%s\n' '体验结束在此终端按 Ctrl+C；临时数据会清理。'
task_preview_status=0
wait "$task_preview_pid" || task_preview_status=$?
task_preview_pid=''
exit "$task_preview_status"
