//! A create or start that waits for a machine longer than the launch sign-in lasts.
use super::*;

const LAUNCH_WAIT: Duration = Duration::from_secs(4);
const SIGN_IN_LIFETIME: Duration = Duration::from_secs(2);

/// Make a lifecycle step take as long as a new node, past the sign-in's end.
fn take_long(fixture: &Fixture, step: &str) -> anyhow::Result<()> {
    let path = fixture.files.path().join("lifecycle");
    let wait = format!("{step}) sleep {}; ", LAUNCH_WAIT.as_secs());
    let script = fs::read_to_string(&path)?.replace(&format!("{step}) "), &wait);
    anyhow::ensure!(script.contains(&wait), "fixture has no such step");
    executable(&path, &script)?;
    Ok(())
}

fn expire_launch_sign_in(fixture: &Fixture) {
    *fixture
        .state
        .initial_expires
        .lock()
        .expect("fixture expiry") = Some(std::time::Instant::now() + SIGN_IN_LIFETIME);
}

fn driver(fixture: &Fixture) -> anyhow::Result<Driver> {
    Ok(Driver::new(fixture.runtime.config.clone())?.with_launch_renewal(Duration::from_secs(1)))
}

async fn create(driver: &Driver, fixture: &Fixture) -> anyhow::Result<()> {
    driver
        .create_sandbox(Request::new(c::CreateSandboxRequest {
            sandbox: Some(fixture.intent()?),
        }))
        .await?;
    Ok(())
}

async fn close(driver: Driver, fixture: Fixture) {
    driver.close().await;
    fixture.close().await;
}

#[tokio::test]
async fn a_first_start_that_outlasts_its_sign_in_becomes_ready() -> anyhow::Result<()> {
    let fixture = Fixture::new(vec!["fixture-main".into()]).await?;
    take_long(&fixture, "create|start")?;
    let driver = driver(&fixture)?;
    expire_launch_sign_in(&fixture);
    create(&driver, &fixture).await?;
    driver_ready(&driver).await?;
    let renewed_with = fixture
        .state
        .refreshed_with
        .lock()
        .expect("fixture renewals")
        .clone();
    assert!(
        renewed_with.len() > 2,
        "the wait spans more than one renewal: {renewed_with:?}"
    );
    close(driver, fixture).await;
    Ok(())
}

/// Start a stopped sandbox while `step` takes longer than the sign-in lasts.
async fn restart_with_slow(step: &str) -> anyhow::Result<()> {
    let fixture = Fixture::new(vec!["fixture-main".into()]).await?;
    let driver = driver(&fixture)?;
    create(&driver, &fixture).await?;
    driver_ready(&driver).await?;
    driver
        .stop_sandbox(Request::new(c::StopSandboxRequest {
            sandbox_id: "fixture-id".into(),
            ..Default::default()
        }))
        .await?;
    take_long(&fixture, step)?;
    expire_launch_sign_in(&fixture);
    driver
        .start_sandbox(Request::new(c::StartSandboxRequest {
            sandbox_id: "fixture-id".into(),
            launch_authentication: fixture.authentication()?,
            ..Default::default()
        }))
        .await?;
    driver_ready(&driver).await?;
    close(driver, fixture).await;
    Ok(())
}

#[tokio::test]
async fn a_restart_that_outlasts_its_sign_in_becomes_ready() -> anyhow::Result<()> {
    restart_with_slow("create|start").await
}

#[tokio::test]
async fn a_slow_stop_before_a_restart_does_not_use_up_the_sign_in() -> anyhow::Result<()> {
    restart_with_slow("stop").await
}

#[tokio::test]
async fn a_renewal_whose_answer_is_lost_continues_with_the_replaced_sign_in() -> anyhow::Result<()>
{
    let fixture = Fixture::new(vec!["fixture-main".into()]).await?;
    take_long(&fixture, "create|start")?;
    fixture
        .state
        .refresh_answers_lost
        .store(1, Ordering::SeqCst);
    let driver = driver(&fixture)?;
    expire_launch_sign_in(&fixture);
    create(&driver, &fixture).await?;
    driver_ready(&driver).await?;
    close(driver, fixture).await;
    Ok(())
}
