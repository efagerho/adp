//! ADP version 1 over UDP. The client and server share the same record layer.
mod client;
mod crypto;
mod handshake;
mod server;
mod session;
mod wire;

#[cfg(test)]
mod tests;

pub use client::Client;
pub use crypto::{Identity, PublicKey};
pub use server::Server;
pub use session::Session;
pub use wire::{AppId, SessionId};
