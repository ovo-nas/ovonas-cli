# ovonas-cli

ovoNAS 统一 CLI：ovocli，只通过 Core 的 /api/v1 访问业务。

本仓库是 [ovoNAS](https://github.com/ovo-nas/ovonas) 多仓库布局中的一个部件，可独立构建、测试与发版。

## 构建

内部依赖以并列目录的 `path` 形式声明，因此本地需要把依赖仓库检出到同级目录：

```text
work/
├── ovonas-cli/
- `../ovonas-common/`
```

```bash
cargo fmt -p ovonas-cli -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## 命令

```text
ovocli status | system | doctor | deps | services | users
ovocli tasks [ID] | tasks list | tasks show <ID> | tasks wait <ID> [--timeout 300]
ovocli storage devices | storage pools | storage pool <UUID>
ovocli storage plan --name N --fs <ext4|btrfs> --device <STABLE_ID>... --mount /path \
                  [--data-profile P] [--metadata-profile P]
ovocli storage create|import (--plan-file FILE|- | --name N --fs F --device D... --mount P) \
                  [--user NAME] [--yes] [--wait] [--timeout SECS]
ovocli storage mount|unmount|scrub <UUID> [--user NAME] [--wait] [--timeout SECS]
ovocli storage destroy <UUID> --confirm <POOL_NAME> [--user NAME] [--wait]
ovocli storage forget <UUID> [--user NAME]
ovocli storage wipe <STABLE_ID> [--level signatures|full-zero] [--confirm <STABLE_ID>] [--wait]
ovocli files ls|mkdir|rm|download|upload <pool> <path> [-o FILE] [-f FILE]
ovocli apps list | apps search <q> | apps install|remove|update <id>
ovocli audit --limit N
ovocli login --user <name> [--cookie-file PATH]
ovocli reauth <op> <target> [--plan JSON] [--user NAME]
```

- 默认人类可读输出；`--json` 只向 stdout 输出一个 JSON 文档，提示与错误走 stderr。
- 退出码：`0` 成功、`1` 一般错误、`2` 参数错误、`3` 网络不可达、`4` 未认证、
  `5` 无权限、`6` 资源不存在、`7` 冲突、`8` 服务端错误、`9` 需要重新认证。
- 高危操作（`files rm`、`apps install/remove/update`、存储创建/导入/挂载/卸载/
  检查/销毁/删除记录/清空）每次都提示 sudo 密码，通过 `POST /api/v1/auth/reauth`
  取得一次性票据并放进 `X-Ovonas-Ticket`（存储创建/清空同时按契约放进请求体）；
  票据只存在于当前进程，不落盘。`--user` 缺省时提示输入宿主机用户名
  （`$SUDO_USER` 可用时直接采用）。
- 会话默认不保存；只有显式 `--cookie-file` 时才写入 0600 文件（明文，仅开发用途）。
- 计划中的接口尚未实现时 Core 返回 404，CLI 会明确提示「后端未实现」并保持退出码 `6`，
  不会打印伪造数据。
- `storage plan` 有阻塞项（blockers）时退出码为 `7`；`--json` 仍先输出完整计划文档。
- 设备授权目标只接受稳定标识（`/dev/disk/by-id/...`），本地先拒绝 `/dev/sdX`。
- `--wait` 与 `tasks wait` 以 1 秒固定间隔轮询，直到 succeeded/failed/cancelled/
  interrupted；失败任务的退出码按错误码映射（冲突 7、受保护 5、不存在 6……），
  `--json` 输出服务端返回的最终任务对象原文。

## 版本

当前 `0.1.0`，对应 ovoNAS P0 骨架。内部依赖按 Git tag `v0.1.0` 对齐；
跨仓库改动请先发依赖仓库的新 tag，再更新本仓库的 `path`/`tag`。

## 许可

AGPL-3.0-or-later，见 [LICENSE](LICENSE)。
