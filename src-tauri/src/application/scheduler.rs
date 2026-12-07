use std::time::Duration;

use tauri::{AppHandle, Manager};
use time::OffsetDateTime;
use tokio::time::{interval, MissedTickBehavior};

use crate::{
    commands::{begin_cisa_refresh, begin_nvd_refresh, CatalogState},
    contracts::CommandErrorCode,
    domain::FeedSource,
};

const TICK: Duration = Duration::from_secs(30);

pub(crate) async fn run(app: AppHandle) {
    let mut timer = interval(TICK);
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        timer.tick().await;
        if let Err(error) = tick(&app).await {
            eprintln!("update scheduler: {error:?}");
        }
    }
}

async fn tick(app: &AppHandle) -> Result<(), CommandErrorCode> {
    let state = app.state::<CatalogState>();
    let schedules = state.schedules();
    let due =
        tauri::async_runtime::spawn_blocking(move || schedules.due(OffsetDateTime::now_utc()))
            .await
            .map_err(|_| CommandErrorCode::Unavailable)??;

    for source in due {
        let result = match source {
            FeedSource::Cisa => begin_cisa_refresh(app.clone()).await,
            FeedSource::Nvd => begin_nvd_refresh(app.clone()).await,
        };
        match result {
            Ok(_) => {
                let schedules = state.schedules();
                tauri::async_runtime::spawn_blocking(move || {
                    schedules.started(source, OffsetDateTime::now_utc())
                })
                .await
                .map_err(|_| CommandErrorCode::Unavailable)??;
            }
            Err(error) if error.code == CommandErrorCode::Busy => {}
            Err(error) if error.code == CommandErrorCode::NetworkDisabled => break,
            Err(error) => return Err(error.code),
        }
    }
    Ok(())
}
