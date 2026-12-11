//! What an API scan exports: the API bundle (`api.json`), the tools an agent
//! calls its endpoints through, and the two runners that send them,
//! `rever mcp serve` and `rever api call`. [`folder`] writes the bundle to a folder
//! beside its curl script and its MCP client entry, and [`cli`] writes it from the
//! terminal out of a saved capture ([`capture`]).

pub mod bundle;
pub mod call;
pub mod capture;
pub mod cli;
pub mod folder;
pub mod mcp;
pub mod send;

#[cfg(test)]
mod test_support;
