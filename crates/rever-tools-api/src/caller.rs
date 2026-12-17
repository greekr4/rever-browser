//! Who made the running tool call. The control server marks calls from
//! processes outside the app; a tool that hands out secrets masks them then.

tokio::task_local! {
    static EXTERNAL: bool;
}

/// Run `call` as a call from outside the app.
pub async fn as_external<T>(call: impl Future<Output = T>) -> T {
    EXTERNAL.scope(true, call).await
}

/// Whether the running tool call came from outside the app. The app's own
/// agents and in-process callers (macros, workflows) read false.
pub fn is_external() -> bool {
    EXTERNAL.try_with(|external| *external).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_a_marked_call_is_external() {
        assert!(!is_external());
        assert!(as_external(async { is_external() }).await);
        assert!(!is_external());
    }
}
