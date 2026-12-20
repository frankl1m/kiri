//! Code that the engine, the guest agent and the Windows app share. It may
//! use `std` (`kiri-proto` may not) but no other crate.

pub mod frame;
#[cfg(unix)]
pub mod localtime;
pub mod mounts;
pub mod selinux;
