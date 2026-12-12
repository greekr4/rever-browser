//! What an API scan exports: the API bundle (`api.json`), the tools an agent
//! calls its endpoints through, and the two runners that send them,
//! `rever mcp serve` and `rever api call`. [`folder`] writes the bundle to a folder
//! beside its curl script and its MCP client entry. [`capture`] reads a saved capture
//! (a site file of the Client tab or a HAR file) the way the Client tab does. [`cli`]
//! writes a bundle from the terminal out of such a capture.

pub mod bundle;
pub mod call;
pub mod capture;
pub mod cli;
pub mod folder;
pub mod mcp;
pub mod send;

#[cfg(test)]
mod test_support;
