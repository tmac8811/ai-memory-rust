pub mod hermes_input;
pub mod policy_server;

pub fn build_id() -> &'static str {
    option_env!("BUILD_ID")
        .or(option_env!("GIT_COMMIT"))
        .unwrap_or(concat!(env!("CARGO_PKG_VERSION"), "-dev"))
}
