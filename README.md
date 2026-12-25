# ovonas-cli

ovoNAS 统一命令行客户端 `ovocli`：只通过 Core 的 `/api/v1` 访问业务，不直接连接 Helper 或访问用户数据。

## 配置与认证

- 默认连接 `https://127.0.0.1:8443`；本地 `make dev-ui` 的 HTTP 实例使用 `--server http://127.0.0.1:8443`。
- 登录：`ovocli login --user <name>`，会话默认只在内存中；显式 `--cookie-file` 才写入 0600 文件（仅开发用途）。
- 高危操作需要输入当前会话用户的 Linux 密码，通过 `POST /api/v1/auth/reauth` 获取一次性票据；票据不落盘。旧 `--user` 参数仅为兼容保留，Core 固定校验当前会话用户。普通 `files rm` 只移入回收站，无需二次认证；`files purge` 永久删除仍需要票据。
- 输出默认人类可读；`--json` 向 stdout 输出单个 JSON，提示/错误走 stderr。
- 退出码：0 成功、1 一般错误、2 参数错误、3 网络不可达、4 未认证、5 无权限、6 不存在/未实现、7 冲突、8 服务端错误、9 需要重新认证。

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
ovocli files purge <pool> <path> [--user NAME]
ovocli shares list | shares create <name> --protocol <smb|webdav|ftp|nfs> --pool <UUID> [--nfs-clients CIDR]
ovocli apps list | apps search <q> | apps install|remove|update <id>
ovocli audit --limit N
ovocli login --user <name> [--cookie-file PATH]
ovocli reauth <op> <target> [--plan JSON] [--user NAME]
```

## 说明

- 设备授权只接受稳定标识（`/dev/disk/by-id/...` 等），本地拒绝 `/dev/sdX`。
- `storage plan` 有阻塞项退出码 7；`--wait`/`tasks wait` 每隔约 1 秒轮询直到终态。
- Demo 阶段部分接口（应用部署、运行时自动安装）会返回明确错误码，CLI 如实显示不伪造结果。
- 计划中的接口尚未实现时 CLI 提示「后端未实现」并保持退出码 6。

## 构建

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## 版本与许可

当前 `0.1.0`（Demo 基线）。AGPL-3.0-or-later，见 [LICENSE](LICENSE)。
