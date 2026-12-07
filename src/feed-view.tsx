import { History, RefreshCw } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { FeedJobDto, FeedPhase, CisaSummaryDto, NvdHistoryDto, NvdSummaryDto } from './generated/contracts';
import { commandErrorMessage } from './lib/api/errors';
import { cancelCisaJob, getCisaJob, getCisaSummary, startCisaRefresh,
  cancelNvdHistoryJob, cancelNvdJob, getNvdHistory, getNvdHistoryJob, getNvdJob, getNvdSummary,
  startNvdHistory, startNvdRefresh } from './lib/api/network';
import { Button } from './ui';

const formatter = new Intl.DateTimeFormat('ru-RU', { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' });
const phases: Record<FeedPhase, string> = {
  downloading: 'Загрузка данных…',
  validating: 'Проверка выгрузки…',
  applying: 'Запись в каталог…',
  committing: 'Сохранение транзакции. Отмена недоступна.',
  completed: 'Обновление завершено',
  cancelled: 'Обновление отменено',
  failed: 'Обновление завершилось ошибкой',
};

function isRunning(phase?: FeedPhase) {
  return phase === 'downloading' || phase === 'validating' || phase === 'applying' || phase === 'committing';
}

const feeds = {
  cisa: { label: 'CISA KEV', getJob: getCisaJob, getSummary: getCisaSummary, start: startCisaRefresh, cancel: cancelCisaJob },
  nvd: { label: 'NVD', getJob: getNvdJob, getSummary: getNvdSummary, start: startNvdRefresh, cancel: cancelNvdJob },
};

export function FeedView({ source, networkEnabled }: { source: keyof typeof feeds; networkEnabled: boolean | undefined }) {
  const feed = feeds[source];
  const heading = source + '-heading';
  const [job, setJob] = useState<FeedJobDto | null>();
  const [summary, setSummary] = useState<CisaSummaryDto | NvdSummaryDto | null>();
  const [loadError, setLoadError] = useState('');
  const [actionError, setActionError] = useState('');
  const [pending, setPending] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const running = isRunning(job?.phase);

  useEffect(() => {
    if (pending) return;
    let mounted = true;
    let timer: number | undefined;
    async function read() {
      try {
        const next = await feed.getJob();
        if (!mounted) return;
        setJob(next);
        if (isRunning(next?.phase)) {
          setLoadError('');
          timer = window.setTimeout(() => { void read(); }, 250);
        } else {
          const recent = await feed.getSummary();
          if (mounted) {
            setSummary(recent);
            setLoadError('');
          }
        }
      } catch (error: unknown) {
        if (mounted) setLoadError(commandErrorMessage(error));
      }
    }
    void read();
    return () => { mounted = false; window.clearTimeout(timer); };
  }, [feed, pending, refresh]);

  async function act(operation: () => Promise<FeedJobDto | void>) {
    setPending(true);
    setActionError('');
    try {
      const result = await operation();
      if (result) setJob(result);
    } catch (error: unknown) {
      setActionError(commandErrorMessage(error));
    } finally {
      setPending(false);
      setRefresh((value) => value + 1);
    }
  }

  return (
    <section className="panel import-panel" aria-labelledby={heading}>
      <h2 id={heading}>{feed.label}</h2>
      {source === 'nvd' && <p className="source-note">Первое обновление загружает изменения за последние 7 дней. Затем загрузка продолжается с сохранённой отметки.</p>}
      {summary && 'version' in summary && (
        <dl className="cisa-summary">
          <div><dt>Записей</dt><dd>{summary.count.toLocaleString('ru-RU')}</dd></div>
          <div><dt>Версия</dt><dd>{summary.version}</dd></div>
          <div><dt>Публикация CISA</dt><dd>{formatter.format(new Date(summary.releasedAt))} UTC</dd></div>
          <div><dt>Последняя успешная проверка</dt><dd>{formatter.format(new Date(summary.checkedAt))} UTC</dd></div>
        </dl>
      )}
      {summary && 'coveredUntil' in summary && (
        <dl className="cisa-summary">
          <div><dt>Получено / применено</dt><dd>{summary.received} / {summary.applied}</dd></div>
          <div><dt>Изменения по</dt><dd>{formatter.format(new Date(summary.coveredUntil))} UTC</dd></div>
          <div><dt>Последняя успешная проверка</dt><dd>{formatter.format(new Date(summary.checkedAt))} UTC</dd></div>
        </dl>
      )}
      {summary === null && !running && <p className="source-note">Данные {feed.label} ещё не загружены.</p>}
      {networkEnabled === false && <p className="source-note">Для обновления выключите режим «Без сети» в настройках.</p>}
      {job && <p role="status">{source === 'cisa' && job.phase === 'completed' ? 'Каталог CISA проверен' : phases[job.phase]}</p>}
      {(job?.phase === 'applying' || job?.phase === 'downloading') && job.total !== null && job.total > 0 && (
        <div className="import-progress">
          <progress aria-label={'Ход обновления ' + feed.label} max={job.total} value={job.processed} />
          <span>{job.processed} / {job.total}</span>
        </div>
      )}
      {job?.error && <p className="error-text" role="alert">{commandErrorMessage({ code: job.error })}</p>}
      {actionError && <p className="error-text" role="alert">{actionError}</p>}
      {loadError && <p className="error-text" role="alert">{loadError}</p>}
      <div className="import-actions">
        <Button variant="primary" disabled={!networkEnabled || pending || running || job === undefined}
          onClick={() => { void act(feed.start); }}>
          <RefreshCw aria-hidden="true" /> Обновить {feed.label}
        </Button>
        {job && running && job.phase !== 'committing' && (
          <Button disabled={pending} onClick={() => { void act(() => feed.cancel(job.jobId)); }}>Отменить обновление</Button>
        )}
        {loadError && <Button onClick={() => setRefresh((value) => value + 1)}>Повторить проверку состояния</Button>}
      </div>
      {source === 'nvd' && (
        <small className="source-note" lang="en">This product uses data from the NVD API but is not endorsed or certified by the NVD.</small>
      )}
    </section>
  );
}

export function NvdHistoryView({ networkEnabled }: { networkEnabled: boolean | undefined }) {
  const [job, setJob] = useState<FeedJobDto | null>();
  const [summary, setSummary] = useState<NvdHistoryDto | null>();
  const [loadError, setLoadError] = useState('');
  const [actionError, setActionError] = useState('');
  const [pending, setPending] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const running = isRunning(job?.phase);
  const complete = Boolean(summary?.completedAt);

  useEffect(() => {
    if (pending) return;
    let mounted = true;
    let timer: number | undefined;
    async function read() {
      try {
        const next = await getNvdHistoryJob();
        if (!mounted) return;
        setJob(next);
        if (isRunning(next?.phase)) {
          setLoadError('');
          timer = window.setTimeout(() => { void read(); }, 250);
        } else {
          const recent = await getNvdHistory();
          if (mounted) {
            setSummary(recent);
            setLoadError('');
          }
        }
      } catch (error: unknown) {
        if (mounted) setLoadError(commandErrorMessage(error));
      }
    }
    void read();
    return () => { mounted = false; window.clearTimeout(timer); };
  }, [pending, refresh]);

  async function act(operation: () => Promise<FeedJobDto | void>) {
    setPending(true);
    setActionError('');
    try {
      const result = await operation();
      if (result) setJob(result);
    } catch (error: unknown) {
      setActionError(commandErrorMessage(error));
    } finally {
      setPending(false);
      setRefresh((value) => value + 1);
    }
  }

  return (
    <section className="panel import-panel" aria-labelledby="nvd-history-heading">
      <h2 id="nvd-history-heading">Полная история NVD</h2>
      <p className="source-note">
        Загружает все доступные CVE порциями по 30 дней. Загрузку можно остановить и продолжить
        с последнего завершённого окна. Время зависит от лимита NVD и наличия ключа.
      </p>
      {summary && (
        <dl className="cisa-summary">
          <div><dt>Окна</dt><dd>{summary.completedWindows} / {summary.totalWindows}</dd></div>
          <div><dt>Получено / применено</dt><dd>{summary.received} / {summary.applied}</dd></div>
          <div><dt>Период</dt><dd>{formatter.format(new Date(summary.startedFrom))} — {formatter.format(new Date(summary.targetUntil))} UTC</dd></div>
          <div><dt>Состояние</dt><dd>{summary.completedAt ? `Завершено ${formatter.format(new Date(summary.completedAt))} UTC` : 'Можно продолжить'}</dd></div>
        </dl>
      )}
      {summary === null && !running && <p className="source-note">Историческая загрузка ещё не начиналась.</p>}
      {networkEnabled === false && <p className="source-note">Для загрузки выключите режим «Без сети» в настройках.</p>}
      {job && <p role="status">{job.phase === 'completed' ? 'История загружена' : phases[job.phase]}</p>}
      {(job?.phase === 'applying' || job?.phase === 'downloading') && job.total !== null && job.total > 0 && (
        <div className="import-progress">
          <progress aria-label="Ход исторической загрузки NVD" max={job.total} value={job.processed} />
          <span>Окно {job.processed} из {job.total}</span>
        </div>
      )}
      {job?.error && <p className="error-text" role="alert">{commandErrorMessage({ code: job.error })}</p>}
      {actionError && <p className="error-text" role="alert">{actionError}</p>}
      {loadError && <p className="error-text" role="alert">{loadError}</p>}
      <div className="import-actions">
        <Button variant="primary" disabled={!networkEnabled || pending || running || job === undefined || summary === undefined || complete}
          onClick={() => { void act(startNvdHistory); }}>
          <History aria-hidden="true" /> {summary && !complete ? 'Продолжить историю' : 'Загрузить историю'}
        </Button>
        {job && running && job.phase !== 'committing' && (
          <Button disabled={pending} onClick={() => { void act(() => cancelNvdHistoryJob(job.jobId)); }}>Отменить загрузку</Button>
        )}
        {loadError && <Button onClick={() => setRefresh((value) => value + 1)}>Повторить проверку состояния</Button>}
      </div>
      <small className="source-note" lang="en">This product uses data from the NVD API but is not endorsed or certified by the NVD.</small>
    </section>
  );
}
