//! Code that the engine, the guest agent and the Windows app share. It may
//! use `std` (`kiri-proto` may not) but, except in its tests, no other crate.

pub mod b64;
pub mod cgroup;
pub mod dial;
pub mod frame;
#[cfg(unix)]
pub mod held;
pub mod host;
#[cfg(unix)]
pub mod localtime;
pub mod mounts;
#[cfg(unix)]
pub mod netlink;
pub mod path;
pub mod selinux;
#[cfg(unix)]
pub mod smallfile;
pub mod sh;
