use super::*;
use tokio::time::sleep;

const EVERY: Duration = LAUNCH_RENEWAL_INTERVAL;

/// Answers `outcomes` in turn, each after `takes`, then always renews.
struct Gateway {
    began: Instant,
    takes: Duration,
    outcomes: Vec<Renewal>,
    /// The second each renewal began.
    asked: Vec<u64>,
}

impl Renew for Gateway {
    async fn renew(&mut self) -> Renewal {
        let outcome = self.outcomes.get(self.asked.len()).copied();
        self.asked.push(self.began.elapsed().as_secs());
        sleep(self.takes).await;
        outcome.unwrap_or(Renewal::Renewed)
    }
}

/// Run a launch of `launch_secs`; returns when each renewal began and when it all ended.
async fn run(launch_secs: u64, renewal_secs: u64, outcomes: &[Renewal]) -> (Vec<u64>, u64) {
    let began = Instant::now();
    let mut gateway = Gateway {
        began,
        takes: Duration::from_secs(renewal_secs),
        outcomes: outcomes.to_vec(),
        asked: Vec::new(),
    };
    let launch = async {
        sleep(Duration::from_secs(launch_secs)).await;
        "guest"
    };
    assert_eq!(repeat_while(EVERY, launch, &mut gateway).await, "guest");
    (gateway.asked, began.elapsed().as_secs())
}

#[tokio::test(start_paused = true)]
async fn an_ordinary_start_makes_no_extra_renewal() {
    assert_eq!(run(60, 0, &[]).await, (vec![], 60));
}

#[tokio::test(start_paused = true)]
async fn a_ten_minute_wait_never_leaves_a_sign_in_older_than_its_lifetime() {
    assert_eq!(run(599, 0, &[]).await, (vec![120, 240, 360, 480], 599));
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_renewal_is_repeated_while_the_gateway_still_replays_it() {
    let (calls, _) = run(200, 0, &[Renewal::Unanswered, Renewal::Unanswered]).await;
    assert_eq!(calls, [120, 125, 130]);
}

#[tokio::test(start_paused = true)]
async fn a_refusal_ends_the_renewals_and_not_the_launch() {
    assert_eq!(run(599, 0, &[Renewal::Refused]).await, (vec![120], 599));
}

#[tokio::test(start_paused = true)]
async fn a_launch_that_ends_during_a_renewal_waits_for_the_answer() {
    assert_eq!(run(121, 5, &[]).await, (vec![120], 125));
}

#[tokio::test(start_paused = true)]
async fn a_launch_that_ends_after_an_unanswered_renewal_asks_once_more() {
    assert_eq!(
        run(122, 0, &[Renewal::Unanswered]).await,
        (vec![120, 122], 122)
    );
}

#[tokio::test(start_paused = true)]
async fn the_launch_keeps_running_during_a_slow_renewal() {
    let began = Instant::now();
    let mut gateway = Gateway {
        began,
        takes: Duration::from_secs(8),
        outcomes: Vec::new(),
        asked: Vec::new(),
    };
    let launch = async {
        sleep(Duration::from_secs(123)).await;
        began.elapsed().as_secs()
    };
    // The renewal runs from 120 to 128 s; the launch still takes its step at 123 s.
    assert_eq!(repeat_while(EVERY, launch, &mut gateway).await, 123);
}

#[test]
fn only_the_gateways_own_decision_is_a_refusal() {
    let refusal = |status: tonic::Status| is_refusal(&anyhow::Error::from(status));
    assert!(refusal(tonic::Status::unauthenticated("expired")));
    assert!(refusal(tonic::Status::failed_precondition("deleting")));
    assert!(!refusal(tonic::Status::unavailable("restarting")));
    assert!(!refusal(tonic::Status::aborted("try again")));
    assert!(!is_refusal(&anyhow::anyhow!("no connection")));
}
