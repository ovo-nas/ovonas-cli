//! `ovocli` 子命令实现。
//!
//! 所有命令只经过 Core HTTP API，不直接访问 Helper、设备或配置文件。

pub mod login;
pub mod reauth;
pub mod status;
pub mod system;
pub mod tasks;
