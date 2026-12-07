use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use tauri::{Manager, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;
use tokio::sync::{oneshot, watch, OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

use crate::{
    application::{
        feed_jobs::{check_network, FeedJobs},
        local_import::LocalImports,
        Catalog,
    },
    contracts::{
        ApplyImportRequest, CatalogDetailDto, CatalogDetailRequest, CatalogPageDto,
        CatalogQueryRequest, CisaSummaryDto, CommandError, CommandErrorCode, FeedJobDto, FeedPhase,
        ImportStatus, ListDemoCatalogRequest, ListDemoCatalogResponse, NvdHistoryDto,
        NvdSummaryDto, SetUpdateScheduleRequest, UpdateSchedulesDto,
    },
    domain::{valid_catalog_id, DemoLimit, LocalImportSource},
    infrastructure::{
        cisa::Snapshot,
        feed_http::{FeedEndpoint, FeedHttp, FeedResponse},
        local_import::ImportRecords,
        network_settings::NetworkSettings,
        nvd::{Batch, Window},
        nvd_credentials,
        update_schedules::UpdateSchedules,
    },
};

pub(crate) struct CatalogState {
    catalog: Arc<Mutex<Catalog>>,
    slots: Arc<Semaphore>,
    imports: Arc<LocalImports>,
    settings: Arc<NetworkSettings>,
    cisa: Arc<FeedJobs>,
    nvd: Arc<FeedJobs>,
    nvd_history: Arc<FeedJobs>,
    schedules: Arc<UpdateSchedules>,
    http: FeedHttp,
}

impl CatalogState {
    pub fn new(path: PathBuf) -> Result<Self, CommandErrorCode> {
        let schedule_path = path.with_file_name("update-schedules.json");
        Ok(Self {
            settings: Arc::new(NetworkSettings::new(
                path.with_file_name("network-settings.json"),
            )),
            catalog: Arc::new(Mutex::new(Catalog::new(path))),
            slots: Arc::new(Semaphore::new(1)),
            imports: Arc::default(),
            cisa: Arc::default(),
            nvd: Arc::default(),
            nvd_history: Arc::default(),
            schedules: Arc::new(UpdateSchedules::new(schedule_path)),
            http: FeedHttp::new()?,
        })
    }

    pub(crate) fn schedules(&self) -> Arc<UpdateSchedules> {
        Arc::clone(&self.schedules)
    }
}

#[tauri::command]
pub(crate) async fn get_network_enabled(
    state: State<'_, CatalogState>,
) -> Result<bool, CommandError> {
    let receiver = network_policy(&state).await?;
    let enabled = *receiver.borrow();
    Ok(enabled)
}

#[tauri::command]
pub(crate) async fn set_network_enabled(
    state: State<'_, CatalogState>,
    enabled: bool,
) -> Result<bool, CommandError> {
    let settings = Arc::clone(&state.settings);
    Ok(
        tauri::async_runtime::spawn_blocking(move || settings.set(enabled))
            .await
            .map_err(|_| CommandErrorCode::Unavailable)??,
    )
}

#[tauri::command]
pub(crate) async fn get_update_schedules(
    state: State<'_, CatalogState>,
) -> Result<UpdateSchedulesDto, CommandError> {
    let schedules = state.schedules();
    Ok(
        tauri::async_runtime::spawn_blocking(move || schedules.get())
            .await
            .map_err(|_| CommandErrorCode::Unavailable)??,
    )
}

#[tauri::command]
pub(crate) async fn set_update_schedule(
    state: State<'_, CatalogState>,
    request: SetUpdateScheduleRequest,
) -> Result<UpdateSchedulesDto, CommandError> {
    let schedules = state.schedules();
    Ok(tauri::async_runtime::spawn_blocking(move || {
        schedules.set(
            request.source,
            request.enabled,
            request.interval_hours,
            time::OffsetDateTime::now_utc(),
        )
    })
    .await
    .map_err(|_| CommandErrorCode::Unavailable)??)
}

async fn network_policy(state: &CatalogState) -> Result<watch::Receiver<bool>, CommandErrorCode> {
    let settings = Arc::clone(&state.settings);
    tauri::async_runtime::spawn_blocking(move || settings.watch())
        .await
        .map_err(|_| CommandErrorCode::Unavailable)?
}

#[tauri::command]
pub(crate) async fn get_cisa_summary(
    state: State<'_, CatalogState>,
) -> Result<Option<CisaSummaryDto>, CommandError> {
    with_import_catalog(&state, Catalog::cisa_summary)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(crate) fn get_cisa_job(
    state: State<'_, CatalogState>,
) -> Result<Option<FeedJobDto>, CommandError> {
    Ok(state.cisa.current()?)
}

#[tauri::command]
pub(crate) fn cancel_cisa_job(
    state: State<'_, CatalogState>,
    job_id: u32,
) -> Result<(), CommandError> {
    Ok(state.cisa.cancel(job_id)?)
}

#[tauri::command]
pub(crate) async fn start_cisa_refresh(app: tauri::AppHandle) -> Result<FeedJobDto, CommandError> {
    begin_cisa_refresh(app).await
}

pub(crate) async fn begin_cisa_refresh(app: tauri::AppHandle) -> Result<FeedJobDto, CommandError> {
    let state = app.state::<CatalogState>();
    let enabled = network_policy(&state).await?;
    check_network(&enabled)?;
    let (status, cancel) = state.cisa.start()?;
    let id = status.job_id;
    let task_app = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = task_app.state::<CatalogState>();
        let result = refresh_cisa(&state, id, enabled, cancel).await;
        let _ = state.cisa.finish(id, result);
    });
    Ok(status)
}

#[tauri::command]
pub(crate) async fn get_nvd_summary(
    state: State<'_, CatalogState>,
) -> Result<Option<NvdSummaryDto>, CommandError> {
    with_import_catalog(&state, Catalog::nvd_summary)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(crate) async fn get_nvd_history(
    state: State<'_, CatalogState>,
) -> Result<Option<NvdHistoryDto>, CommandError> {
    with_import_catalog(&state, Catalog::nvd_history_summary)
        .await
        .map_err(Into::into)
}

#[tauri::command]
pub(crate) fn get_nvd_history_job(
    state: State<'_, CatalogState>,
) -> Result<Option<FeedJobDto>, CommandError> {
    Ok(state.nvd_history.current()?)
}

#[tauri::command]
pub(crate) fn cancel_nvd_history_job(
    state: State<'_, CatalogState>,
    job_id: u32,
) -> Result<(), CommandError> {
    Ok(state.nvd_history.cancel(job_id)?)
}

#[tauri::command]
pub(crate) async fn start_nvd_history(app: tauri::AppHandle) -> Result<FeedJobDto, CommandError> {
    begin_nvd_history(app).await
}

#[tauri::command]
pub(crate) async fn get_nvd_key_status() -> Result<bool, CommandError> {
    Ok(
        tauri::async_runtime::spawn_blocking(|| nvd_credentials::read().map(|key| key.is_some()))
            .await
            .map_err(|_| CommandErrorCode::NvdCredentialUnavailable)??,
    )
}

#[tauri::command]
pub(crate) async fn set_nvd_key(api_key: String) -> Result<bool, CommandError> {
    update_nvd_key(Some(Zeroizing::new(api_key))).await
}

#[tauri::command]
pub(crate) async fn clear_nvd_key() -> Result<bool, CommandError> {
    update_nvd_key(None).await
}

async fn update_nvd_key(key: Option<Zeroizing<String>>) -> Result<bool, CommandError> {
    Ok(
        tauri::async_runtime::spawn_blocking(move || nvd_credentials::set(key))
            .await
            .map_err(|_| CommandErrorCode::NvdCredentialUnavailable)??,
    )
}

#[tauri::command]
pub(crate) fn get_nvd_job(
    state: State<'_, CatalogState>,
) -> Result<Option<FeedJobDto>, CommandError> {
    Ok(state.nvd.current()?)
}

#[tauri::command]
pub(crate) fn cancel_nvd_job(
    state: State<'_, CatalogState>,
    job_id: u32,
) -> Result<(), CommandError> {
    Ok(state.nvd.cancel(job_id)?)
}

#[tauri::command]
pub(crate) async fn start_nvd_refresh(app: tauri::AppHandle) -> Result<FeedJobDto, CommandError> {
    begin_nvd_refresh(app).await
}

pub(crate) async fn begin_nvd_refresh(app: tauri::AppHandle) -> Result<FeedJobDto, CommandError> {
    let state = app.state::<CatalogState>();
    let enabled = network_policy(&state).await?;
    check_network(&enabled)?;
    if state.nvd_history.is_active()? {
        return Err(CommandErrorCode::Busy.into());
    }
    let (status, cancel) = state.nvd.start()?;
    let id = status.job_id;
    let task_app = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = task_app.state::<CatalogState>();
        let result = refresh_nvd(&state, id, enabled, cancel).await;
        let _ = state.nvd.finish(id, result);
    });
    Ok(status)
}

pub(crate) async fn begin_nvd_history(app: tauri::AppHandle) -> Result<FeedJobDto, CommandError> {
    let state = app.state::<CatalogState>();
    let enabled = network_policy(&state).await?;
    check_network(&enabled)?;
    if state.nvd.is_active()? {
        return Err(CommandErrorCode::Busy.into());
    }
    let (status, cancel) = state.nvd_history.start()?;
    let id = status.job_id;
    let task_app = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = task_app.state::<CatalogState>();
        let result = refresh_nvd_history(&state, id, enabled, cancel).await;
        let _ = state.nvd_history.finish(id, result);
    });
    Ok(status)
}

async fn refresh_nvd(
    state: &CatalogState,
    id: u32,
    enabled: watch::Receiver<bool>,
    cancel: watch::Receiver<bool>,
) -> Result<(), CommandErrorCode> {
    use CommandErrorCode as Error;
    let previous = with_import_catalog(state, |catalog| {
        catalog
            .imported()
            .map_err(|_| Error::Unavailable)?
            .nvd_cursor()
    })
    .await?;
    let window = Window::new(previous.as_ref(), time::OffsetDateTime::now_utc())?;
    let batch = match download_nvd(
        state,
        id,
        window,
        &enabled,
        &cancel,
        Arc::clone(&state.nvd),
        true,
    )
    .await
    {
        Err(Error::ImportChanged) => {
            state.nvd.phase(id, FeedPhase::Downloading, None)?;
            download_nvd(
                state,
                id,
                window,
                &enabled,
                &cancel,
                Arc::clone(&state.nvd),
                true,
            )
            .await?
        }
        result => result?,
    };
    let total = Some(batch.count());
    state.nvd.phase(id, FeedPhase::Applying, total)?;
    let jobs = Arc::clone(&state.nvd);
    with_import_catalog(state, move |catalog| {
        check_network(&enabled)?;
        jobs.check(id)?;
        catalog
            .imported()
            .map_err(|_| Error::Unavailable)?
            .publish_nvd(
                previous.as_ref(),
                batch,
                || {
                    check_network(&enabled)?;
                    jobs.advance(id)
                },
                || {
                    check_network(&enabled)?;
                    jobs.phase(id, FeedPhase::Committing, total)
                },
            )
    })
    .await
}

async fn refresh_nvd_history(
    state: &CatalogState,
    id: u32,
    enabled: watch::Receiver<bool>,
    cancel: watch::Receiver<bool>,
) -> Result<(), CommandErrorCode> {
    use CommandErrorCode as Error;
    let mut cursor = with_import_catalog(state, |catalog| {
        catalog.ensure_nvd_history(time::OffsetDateTime::now_utc())
    })
    .await?;
    state
        .nvd_history
        .phase(id, FeedPhase::Downloading, Some(cursor.total_windows))?;
    state
        .nvd_history
        .downloaded(id, cursor.completed_windows, cursor.total_windows)?;

    while let Some(window) = Window::for_history(&cursor)? {
        check_network(&enabled)?;
        state.nvd_history.check(id)?;
        let batch = match download_nvd(
            state,
            id,
            window,
            &enabled,
            &cancel,
            Arc::clone(&state.nvd_history),
            false,
        )
        .await
        {
            Err(Error::ImportChanged) => {
                state
                    .nvd_history
                    .phase(id, FeedPhase::Downloading, Some(cursor.total_windows))?;
                state
                    .nvd_history
                    .downloaded(id, cursor.completed_windows, cursor.total_windows)?;
                download_nvd(
                    state,
                    id,
                    window,
                    &enabled,
                    &cancel,
                    Arc::clone(&state.nvd_history),
                    false,
                )
                .await?
            }
            result => result?,
        };
        let total = Some(cursor.total_windows);
        state.nvd_history.phase(id, FeedPhase::Applying, total)?;
        let jobs = Arc::clone(&state.nvd_history);
        let previous = cursor.clone();
        let policy = enabled.clone();
        cursor = with_import_catalog(state, move |catalog| {
            check_network(&policy)?;
            jobs.check(id)?;
            catalog.publish_nvd_history(
                &previous,
                batch,
                || {
                    check_network(&policy)?;
                    jobs.check(id)
                },
                || {
                    check_network(&policy)?;
                    jobs.phase(id, FeedPhase::Committing, total)
                },
            )
        })
        .await?;
        state
            .nvd_history
            .downloaded(id, cursor.completed_windows, cursor.total_windows)?;
    }
    Ok(())
}

async fn download_nvd(
    state: &CatalogState,
    id: u32,
    window: Window,
    enabled: &watch::Receiver<bool>,
    cancel: &watch::Receiver<bool>,
    jobs: Arc<FeedJobs>,
    record_progress: bool,
) -> Result<Batch, CommandErrorCode> {
    use CommandErrorCode as Error;
    let mut batch = Batch::new(window);
    while !batch.complete() {
        check_network(enabled)?;
        jobs.check(id)?;
        let key = tauri::async_runtime::spawn_blocking(nvd_credentials::read)
            .await
            .map_err(|_| Error::NvdCredentialUnavailable)??;
        let response = state
            .http
            .get(
                FeedEndpoint::Nvd {
                    window: &batch.window,
                    offset: batch.count(),
                    key: key.as_ref(),
                },
                None,
                enabled.clone(),
                cancel.clone(),
            )
            .await?;
        let FeedResponse::Snapshot { bytes, .. } = response else {
            return Err(Error::InvalidNvdFeed);
        };
        let parse_jobs = Arc::clone(&jobs);
        let policy = enabled.clone();
        let (staged, total) = tauri::async_runtime::spawn_blocking(move || {
            let total = batch.add_page(bytes, || {
                check_network(&policy)?;
                parse_jobs.check(id)
            })?;
            Ok::<_, Error>((batch, total))
        })
        .await
        .map_err(|_| Error::Unavailable)??;
        batch = staged;
        if record_progress {
            jobs.downloaded(id, batch.count(), total)?;
        }
    }
    Ok(batch)
}

async fn refresh_cisa(
    state: &CatalogState,
    id: u32,
    enabled: watch::Receiver<bool>,
    cancel: watch::Receiver<bool>,
) -> Result<(), CommandErrorCode> {
    use CommandErrorCode as Error;
    let previous = with_import_catalog(state, |catalog| {
        catalog
            .imported()
            .map_err(|_| Error::Unavailable)?
            .cisa_cursor()
    })
    .await?;
    let etag = previous.as_ref().and_then(|cursor| cursor.etag.as_deref());
    let response = state
        .http
        .get(FeedEndpoint::CisaKev, etag, enabled.clone(), cancel)
        .await?;
    let snapshot = match response {
        FeedResponse::NotModified => None,
        FeedResponse::Snapshot { etag, bytes } => {
            state.cisa.phase(id, FeedPhase::Validating, None)?;
            let jobs = Arc::clone(&state.cisa);
            let policy = enabled.clone();
            let snapshot = tauri::async_runtime::spawn_blocking(move || {
                Snapshot::parse(bytes, || {
                    check_network(&policy)?;
                    jobs.check(id)
                })
            })
            .await
            .map_err(|_| Error::Unavailable)??;
            Some((snapshot, etag))
        }
    };
    let total = snapshot.as_ref().map(|(snapshot, _)| snapshot.count());
    state.cisa.phase(id, FeedPhase::Applying, total)?;
    let jobs = Arc::clone(&state.cisa);
    with_import_catalog(state, move |catalog| {
        check_network(&enabled)?;
        jobs.check(id)?;
        catalog
            .imported()
            .map_err(|_| Error::Unavailable)?
            .publish_cisa(
                previous.as_ref(),
                snapshot,
                || {
                    check_network(&enabled)?;
                    jobs.advance(id)
                },
                || {
                    check_network(&enabled)?;
                    jobs.phase(id, FeedPhase::Committing, total)
                },
            )
    })
    .await
}

#[tauri::command]
pub(crate) async fn list_demo_catalog(
    request: ListDemoCatalogRequest,
    state: State<'_, CatalogState>,
) -> Result<ListDemoCatalogResponse, CommandError> {
    let limit = DemoLimit::new(request.limit).ok_or(CommandErrorCode::InvalidRequest)?;
    with_catalog(&state, move |catalog| {
        catalog
            .list(limit)
            .map_err(|_| CommandErrorCode::Unavailable)
    })
    .await
}

#[tauri::command]
pub(crate) async fn query_catalog(
    request: CatalogQueryRequest,
    state: State<'_, CatalogState>,
) -> Result<CatalogPageDto, CommandError> {
    let scope = request.scope.unwrap_or_default();
    let query = request.try_into()?;
    with_catalog(&state, move |catalog| {
        catalog
            .query(scope, query)
            .map_err(|_| CommandErrorCode::Unavailable)
    })
    .await
}

#[tauri::command]
pub(crate) async fn get_catalog_detail(
    request: CatalogDetailRequest,
    state: State<'_, CatalogState>,
) -> Result<CatalogDetailDto, CommandError> {
    let id = request.id;
    if !valid_catalog_id(&id) {
        return Err(CommandErrorCode::InvalidRequest.into());
    }
    with_catalog(&state, move |catalog| {
        catalog
            .detail(request.scope.unwrap_or_default(), &id)
            .map_err(|_| CommandErrorCode::Unavailable)?
            .ok_or(CommandErrorCode::NotFound)
    })
    .await
}

#[tauri::command]
pub(crate) async fn start_local_import(
    window: WebviewWindow,
    state: State<'_, CatalogState>,
    source: LocalImportSource,
) -> Result<ImportStatus, CommandError> {
    let status = state.imports.start(source)?;
    let id = status.job_id;
    let app = window.app_handle().clone();
    let (send, receive) = oneshot::channel();
    let dialog = window.dialog().file().set_parent(&window);
    let dialog = match source {
        LocalImportSource::Osv => dialog
            .set_title("Выбрать файл OSV")
            .add_filter("OSV JSON", &["json"]),
        LocalImportSource::Fstec => dialog
            .set_title("Выбрать файл БДУ ФСТЭК")
            .add_filter("БДУ ФСТЭК XML / XML.GZ", &["xml", "gz"]),
    };
    dialog.pick_file(move |path| {
        let _ = send.send(path);
    });

    tauri::async_runtime::spawn(async move {
        let state = app.state::<CatalogState>();
        let imports = &state.imports;
        let result = async {
            let path = receive
                .await
                .map_err(|_| CommandErrorCode::Unavailable)?
                .ok_or(CommandErrorCode::ImportCancelled)?
                .into_path()
                .map_err(|_| CommandErrorCode::FileUnreadable)?;
            imports.reading(id)?;
            let reader = Arc::clone(imports);
            let records = tauri::async_runtime::spawn_blocking(move || {
                ImportRecords::read(source, &path, || reader.check_cancelled(id))
            })
            .await
            .map_err(|_| CommandErrorCode::Unavailable)??;
            imports.set_total(id, records.len())?;
            let worker = Arc::clone(imports);
            let batch = with_import_catalog(&state, move |catalog| {
                worker.check_cancelled(id)?;
                let repo = catalog
                    .imported()
                    .map_err(|_| CommandErrorCode::Unavailable)?;
                repo.preview_import(records, || worker.advance(id))
            })
            .await?;
            imports.set_preview(id, batch)
        }
        .await;
        if let Err(error) = result {
            let _ = imports.finish(id, Err(error));
        }
    });
    Ok(status)
}

#[tauri::command]
pub(crate) fn get_local_import(
    state: State<'_, CatalogState>,
) -> Result<Option<ImportStatus>, CommandError> {
    Ok(state.imports.current()?)
}

#[tauri::command]
pub(crate) async fn apply_local_import(
    app: tauri::AppHandle,
    state: State<'_, CatalogState>,
    request: ApplyImportRequest,
) -> Result<(), CommandError> {
    let job_id = request.job_id;
    let mut batch = state.imports.take_batch(job_id, request.skip_conflicts)?;
    tauri::async_runtime::spawn(async move {
        let state = app.state::<CatalogState>();
        let imports = Arc::clone(&state.imports);
        let result = with_import_catalog(&state, move |catalog| {
            imports.check_cancelled(job_id)?;
            let repo = catalog
                .imported()
                .map_err(|_| CommandErrorCode::Unavailable)?;
            repo.apply_import(
                &mut batch,
                || imports.advance(job_id),
                || imports.begin_commit(job_id),
            )
        })
        .await;
        let _ = state.imports.finish(job_id, result);
    });
    Ok(())
}

#[tauri::command]
pub(crate) fn cancel_local_import(
    state: State<'_, CatalogState>,
    job_id: u32,
) -> Result<ImportStatus, CommandError> {
    Ok(state.imports.cancel(job_id)?)
}

async fn with_catalog<T: Send + 'static>(
    state: &CatalogState,
    operation: impl FnOnce(&mut Catalog) -> Result<T, CommandErrorCode> + Send + 'static,
) -> Result<T, CommandError> {
    let permit = Arc::clone(&state.slots)
        .try_acquire_owned()
        .map_err(|_| CommandErrorCode::Busy)?;
    Ok(run_catalog(Arc::clone(&state.catalog), permit, operation).await?)
}

async fn with_import_catalog<T: Send + 'static>(
    state: &CatalogState,
    operation: impl FnOnce(&mut Catalog) -> Result<T, CommandErrorCode> + Send + 'static,
) -> Result<T, CommandErrorCode> {
    let permit = Arc::clone(&state.slots)
        .acquire_owned()
        .await
        .map_err(|_| CommandErrorCode::Unavailable)?;
    run_catalog(Arc::clone(&state.catalog), permit, operation).await
}

async fn run_catalog<T: Send + 'static>(
    catalog: Arc<Mutex<Catalog>>,
    permit: OwnedSemaphorePermit,
    operation: impl FnOnce(&mut Catalog) -> Result<T, CommandErrorCode> + Send + 'static,
) -> Result<T, CommandErrorCode> {
    tauri::async_runtime::spawn_blocking(move || {
        let _permit = permit;
        let mut catalog = catalog.lock().map_err(|_| CommandErrorCode::Unavailable)?;
        operation(&mut catalog)
    })
    .await
    .map_err(|_| CommandErrorCode::Unavailable)?
}
