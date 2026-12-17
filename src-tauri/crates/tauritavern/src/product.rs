use tt_domain::models::update::UpdateChannel;

pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");
pub(crate) const USER_AGENT: &str = concat!("TauriTavernSIWC/", env!("CARGO_PKG_VERSION"));
/// How the AI Horde identifies a client: `name:version:contact`.
pub(crate) const HORDE_CLIENT_AGENT: &str = concat!(
    "TauriTavernSIWC:",
    env!("CARGO_PKG_VERSION"),
    ":TauriTavernSIWC"
);
pub(crate) const GIT_REVISION: &str = env!("TAURITAVERN_GIT_REVISION");
pub(crate) const GIT_BRANCH: &str = env!("TAURITAVERN_GIT_BRANCH");

pub(crate) fn optional_build_value(value: &str) -> Option<&str> {
    let value = value.trim();
    (!value.is_empty()).then_some(value)
}

pub(crate) fn default_update_channel() -> UpdateChannel {
    infer_update_channel(optional_build_value(GIT_BRANCH))
}

fn infer_update_channel(branch: Option<&str>) -> UpdateChannel {
    match branch {
        Some("main") | None => UpdateChannel::Stable,
        Some(_) => UpdateChannel::Canary,
    }
}

pub(crate) fn release_repository() -> Option<&'static str> {
    option_env!("TAURITAVERNSIWC_RELEASE_REPOSITORY").filter(|slug| {
        slug.split('/').count() == 2
            && slug.split('/').all(|part| {
                !matches!(part, "" | "." | "..")
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            })
    })
}
