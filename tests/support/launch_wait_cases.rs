//! A create or start that waits for a machine longer than the launch sign-in lasts,
//! or that the gateway repeats with a sign-in that is already partly used up.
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

/// The launch authentication the gateway repeats for the same start after it was
/// away: a new sign-in with the time of the last renewal, so only `left` remains.
fn repeated(
    fixture: &Fixture,
    left: Duration,
    generation: Option<&str>,
) -> anyhow::Result<Vec<u8>> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    let mut authentication: serde_json::Value = serde_json::from_slice(&fixture.authentication()?)?;
    let supervisor = &mut authentication["supervisor"];
    supervisor["gateway_token"] = serde_json::json!("repeated-start-credential");
    supervisor["gateway_expires_at"] = serde_json::json!((now + left).as_secs());
    if let Some(generation) = generation {
        supervisor["runtime_generation"] = serde_json::json!(generation);
    }
    *fixture
        .state
        .initial_expires
        .lock()
        .expect("fixture expiry") = Some(std::time::Instant::now() + left);
    Ok(serde_json::to_vec(&authentication)?)
}

/// The launch authentication of a new start.
fn fresh(fixture: &Fixture) -> anyhow::Result<Vec<u8>> {
    let mut authentication: serde_json::Value = serde_json::from_slice(&fixture.authentication()?)?;
    authentication["supervisor"]["gateway_token"] = serde_json::json!("fresh-start-credential");
    Ok(serde_json::to_vec(&authentication)?)
}

/// A stopped sandbox whose lifecycle steps are recorded from here on. Its driver
/// renews at the interval it uses in production.
async fn stopped_sandbox() -> anyhow::Result<(Fixture, Driver)> {
    let fixture = Fixture::new(vec!["fixture-main".into()]).await?;
    let driver = Driver::new(fixture.runtime.config.clone())?;
    create(&driver, &fixture).await?;
    driver_ready(&driver).await?;
    driver
        .stop_sandbox(Request::new(c::StopSandboxRequest {
            sandbox_id: "fixture-id".into(),
            ..Default::default()
        }))
        .await?;
    let path = fixture.files.path().join("lifecycle");
    let record = format!(
        "#!/bin/sh\necho \"$1\" >> '{}'\n",
        fixture.files.path().join("steps").display()
    );
    let script = fs::read_to_string(&path)?.replacen("#!/bin/sh\n", &record, 1);
    executable(&path, &script)?;
    Ok((fixture, driver))
}

fn steps(fixture: &Fixture) -> String {
    fs::read_to_string(fixture.files.path().join("steps")).unwrap_or_default()
}

async fn start(driver: &Driver, launch_authentication: Vec<u8>) -> Result<(), tonic::Status> {
    driver
        .start_sandbox(Request::new(c::StartSandboxRequest {
            sandbox_id: "fixture-id".into(),
            launch_authentication,
            ..Default::default()
        }))
        .await
        .map(drop)
}

/// The start is refused before anything of the sandbox was touched, and a new start
/// with a sign-in of its own then works.
async fn refused_then_started_anew(
    fixture: Fixture,
    driver: Driver,
    authentication: Vec<u8>,
) -> anyhow::Result<()> {
    let refusal = start(&driver, authentication)
        .await
        .expect_err("a start without a valid sign-in");
    assert_eq!(refusal.code(), tonic::Code::FailedPrecondition);
    assert_eq!(steps(&fixture), "", "no machine step ran");
    fixture.state.deleted.store(false, Ordering::SeqCst);
    start(&driver, fresh(&fixture)?).await?;
    driver_ready(&driver).await?;
    close(driver, fixture).await;
    Ok(())
}

#[tokio::test]
async fn a_repeated_start_with_a_nearly_used_up_sign_in_becomes_ready() -> anyhow::Result<()> {
    let (fixture, driver) = stopped_sandbox().await?;
    take_long(&fixture, "create|start")?;
    let authentication = repeated(&fixture, SIGN_IN_LIFETIME, None)?;
    start(&driver, authentication).await?;
    driver_ready(&driver).await?;
    close(driver, fixture).await;
    Ok(())
}

#[tokio::test]
async fn a_repeated_start_with_an_expired_sign_in_is_refused_untouched() -> anyhow::Result<()> {
    let (fixture, driver) = stopped_sandbox().await?;
    let authentication = repeated(&fixture, Duration::ZERO, None)?;
    refused_then_started_anew(fixture, driver, authentication).await
}

#[tokio::test]
async fn a_repeated_start_of_a_deleted_sandbox_gets_no_sign_in() -> anyhow::Result<()> {
    let (fixture, driver) = stopped_sandbox().await?;
    let authentication = repeated(&fixture, SIGN_IN_LIFETIME, None)?;
    fixture.state.deleted.store(true, Ordering::SeqCst);
    refused_then_started_anew(fixture, driver, authentication).await
}

#[tokio::test]
async fn a_repeated_start_never_takes_a_sign_in_of_another_sandbox() -> anyhow::Result<()> {
    let (fixture, driver) = stopped_sandbox().await?;
    // The fixture gateway answers for its own session, not for this start's.
    let authentication = repeated(&fixture, SIGN_IN_LIFETIME, Some("this-start"))?;
    refused_then_started_anew(fixture, driver, authentication).await
}

/// The reason the driver gives for a sandbox that is not ready, and whether it calls
/// the sandbox stopped.
async fn not_ready(driver: &Driver) -> anyhow::Result<(String, bool)> {
    let list = driver
        .list_sandboxes(Request::new(c::ListSandboxesRequest::default()))
        .await?
        .into_inner();
    let conditions = &list.sandboxes[0]
        .status
        .as_ref()
        .expect("status")
        .conditions;
    let ready = conditions.iter().find(|c| c.r#type == "Ready");
    let stopped = conditions
        .iter()
        .any(|c| c.r#type == "Suspended" && c.status == "True");
    Ok((ready.expect("readiness").reason.clone(), stopped))
}

/// The gateway only lets a failed sandbox be stopped, and only a start after a stop
/// brings another sign-in. The driver restarted too, so it holds no old supervisor.
#[tokio::test]
async fn a_refused_start_after_a_driver_restart_can_be_stopped_and_started() -> anyhow::Result<()> {
    let fixture = Fixture::new(vec!["fixture-main".into()]).await?;
    let mut config = (*fixture.runtime.config).clone();
    config.recovery_dir = Some(fixture.files.path().join("registry"));
    let config = std::sync::Arc::new(config);
    let first = Driver::new(config.clone())?;
    create(&first, &fixture).await?;
    driver_ready(&first).await?;
    first.close().await;
    let driver = Driver::new(config)?;
    driver.recover().await?;
    assert_eq!(
        not_ready(&driver).await?,
        ("FreshStartRequired".into(), true)
    );

    let refusal = start(&driver, repeated(&fixture, Duration::ZERO, None)?).await;
    assert_eq!(
        refusal.expect_err("an expired sign-in").code(),
        tonic::Code::FailedPrecondition
    );
    assert_eq!(not_ready(&driver).await?, ("RuntimeError".into(), false));
    driver
        .stop_sandbox(Request::new(c::StopSandboxRequest {
            sandbox_id: "fixture-id".into(),
            ..Default::default()
        }))
        .await?;
    assert_eq!(
        not_ready(&driver).await?,
        ("FreshStartRequired".into(), true)
    );
    start(&driver, fresh(&fixture)?).await?;
    driver_ready(&driver).await?;
    close(driver, fixture).await;
    Ok(())
}

/// The gateway still writes the end of the start when the supervisor first reports.
#[tokio::test]
async fn a_first_report_that_meets_another_write_is_repeated() -> anyhow::Result<()> {
    let fixture = Fixture::new(vec!["fixture-main".into()]).await?;
    let driver = driver(&fixture)?;
    fixture.state.reports_aborted.store(1, Ordering::SeqCst);
    create(&driver, &fixture).await?;
    driver_ready(&driver).await?;
    close(driver, fixture).await;
    Ok(())
}

/// The gateway restarts during the start and is still away when the machine is ready.
#[tokio::test]
async fn a_machine_ready_while_the_gateway_is_away_waits_for_it() -> anyhow::Result<()> {
    let (mut fixture, driver) = stopped_sandbox().await?;
    take_long(&fixture, "create|start")?;
    let launch = tokio::spawn({
        let (driver, authentication) = (driver.clone(), fixture.authentication()?);
        async move { start(&driver, authentication).await }
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    fixture.stop_gateway().await;
    launch.await??;
    tokio::time::sleep(Duration::from_secs(1)).await;
    fixture.return_gateway().await?;
    driver_ready(&driver).await?;
    close(driver, fixture).await;
    Ok(())
}

#[tokio::test]
async fn a_sandbox_deleted_during_a_slow_create_never_becomes_ready() -> anyhow::Result<()> {
    let fixture = Fixture::new(vec!["fixture-main".into()]).await?;
    take_long(&fixture, "create|start")?;
    let driver = driver(&fixture)?;
    fixture.state.deleted.store(true, Ordering::SeqCst);
    create(&driver, &fixture).await?;
    assert!(driver_ready(&driver).await.is_err());
    assert!(fixture.files.path().join("stopped").exists());
    assert_eq!(
        fixture.state.refresh_calls.load(Ordering::SeqCst),
        0,
        "the gateway renewed nothing"
    );
    driver
        .delete_sandbox(Request::new(c::DeleteSandboxRequest {
            sandbox_id: "fixture-id".into(),
            ..Default::default()
        }))
        .await?;
    close(driver, fixture).await;
    Ok(())
}
