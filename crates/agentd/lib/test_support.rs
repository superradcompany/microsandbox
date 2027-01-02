//! Helpers shared by unit tests.

use std::process::Command;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const ISOLATED_TEST_ENV: &str = "MSB_TEST_ISOLATED";
const ISOLATED_TEST_SENTINEL: &str = "isolated test completed";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Makes every new descriptor in the process fail with `EMFILE` until dropped.
pub(crate) struct ExhaustedDescriptors(libc::rlimit);

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ExhaustedDescriptors {
    /// Call only from [`run_isolated`], since the limit applies to the whole process.
    pub(crate) fn new() -> Self {
        let mut previous = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut previous) },
            0
        );
        let exhausted = libc::rlimit {
            rlim_cur: 0,
            ..previous
        };
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &exhausted) },
            0
        );
        Self(previous)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for ExhaustedDescriptors {
    fn drop(&mut self) {
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &self.0) };
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Runs `scenario` in a separate process that executes only the test called `test_name`, so that
/// process-wide changes cannot affect tests running in parallel.
pub(crate) fn run_isolated(test_name: &str, scenario: impl Future<Output = ()>) {
    if std::env::var_os(ISOLATED_TEST_ENV).is_some() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(scenario);
        println!("{ISOLATED_TEST_SENTINEL}");
        return;
    }

    // Another test's process manager may reap the helper first and take its exit status, so the
    // sentinel in the log reports success instead.
    let log = tempfile::NamedTempFile::new().unwrap();
    let stdout = log.reopen().unwrap();
    let stderr = stdout.try_clone().unwrap();
    let mut helper = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .env(ISOLATED_TEST_ENV, "1")
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .unwrap();
    match helper.wait() {
        Ok(_) => {}
        Err(error) if error.raw_os_error() == Some(libc::ECHILD) => {}
        Err(error) => panic!("wait for isolated test: {error}"),
    }
    let output = std::fs::read_to_string(log.path()).unwrap();
    assert!(
        output.contains(ISOLATED_TEST_SENTINEL),
        "isolated test failed:\n{output}"
    );
}
