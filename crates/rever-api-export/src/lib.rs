//! Export a captured API to a CLI bundle, list its commands, run them, check that they
//! still answer as before and compare an export with another or with an OpenAPI file.

pub mod bundle;
pub mod call;
pub mod capture;
pub mod check;
pub mod cli;
pub mod diff;
pub mod folder;
pub mod openapi;
pub mod pick;
pub mod send;
pub mod undocumented;

#[cfg(test)]
mod old_files;
#[cfg(test)]
mod test_support;
