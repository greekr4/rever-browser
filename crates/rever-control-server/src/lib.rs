//! Serves the registered tools over a local Unix socket.

pub mod server;

pub use rever_control::write_private_file;
pub use rever_control::{ToolProfileState, paging, tool_profile, tool_profile_state, validation};
pub use server::{
    PageEvents, ServerOptions, ToolServer, as_tool_call, in_tool_call, start, start_with,
};
