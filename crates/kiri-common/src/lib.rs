//! Code that the engine, the guest agent and the Windows app share. It may
//! use `std` (`kiri-proto` may not) but no other crate.

pub mod b64;
pub mod cgroup;
pub mod dns;
pub mod frame;
pub mod host;
#[cfg(unix)]
pub mod localtime;
pub mod mounts;
pub mod path;
pub mod proc;
pub mod selinux;
#[cfg(unix)]
pub mod smallfile;
pub mod sh;
pub mod url;
