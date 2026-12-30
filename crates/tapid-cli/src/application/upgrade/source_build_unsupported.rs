//! Building from source is offered on macOS only; other platforms keep the plain
//! "no binary for this platform" message.
use tapid_release_client::Fetcher;

// The unix build constructs every variant; the shared failure mapping still matches them here.
#[allow(dead_code)]
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum SourceBuildError {
    CommandLineToolsMissing,
    NotPublished { version: String },
    Failed(String),
}

#[derive(Clone)]
pub(crate) struct HostEnvironment;

impl HostEnvironment {
    pub(crate) fn from_process() -> Self {
        Self
    }
}

pub(crate) struct SourceBuild {
    pub(crate) archive: Vec<u8>,
    pub(crate) toolchain: String,
    pub(crate) installed_toolchain: bool,
    pub(crate) seconds: u64,
}

pub(crate) fn supported_target(_: &str) -> bool {
    false
}

pub(crate) fn build<F: Fetcher>(
    _: &mut F,
    _: &HostEnvironment,
    _: &str,
    _: &str,
    _: &mut dyn FnMut(&str),
) -> Result<SourceBuild, SourceBuildError> {
    Err(SourceBuildError::Failed(
        "building from source is supported on macOS only".into(),
    ))
}
