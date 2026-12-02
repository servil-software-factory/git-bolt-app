//! `git-bolt-app` — GitHub App enforcing `git-bolt` BLAKE3 commitments on every commit in a PR.

#![forbid(unsafe_code)]

pub mod github;
pub mod merge;
pub mod tempdir;
pub mod verify;
pub mod webhook;
