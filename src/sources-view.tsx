import { ArrowRight, FileCode, FileJson } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import type { ImportPhase, ImportStatus, ImportSummary as ImportCounts } from './generated/contracts';
import { commandErrorMessage } from './lib/api/errors';
import { applyLocalImport, cancelLocalImport, getLocalImport, startLocalImport } from './lib/api/local-import';
import { Button } from './ui';
import { FeedView, NvdHistoryView } from './feed-view';

const statuses: Record<ImportPhase, string> = {
  choosing: 'Открыт системный диалог выбора файла.',
  reading: 'Чтение файла и проверка записей…',
  preview: 'Предварительный просмотр',
  applying: 'Запись в каталог…',
  cancelling: 'Отмена импорта…',
  committing: 'Сохранение транзакции. Отмена недоступна.',
  completed: 'Импорт завершён',
  cancelled: 'Импорт отменён',
  failed: 'Импорт завершился ошибкой',
};
const dateTimeFormat = new Intl.DateTimeFormat('ru-RU', { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' });

function isActive(phase?: ImportPhase) {
  return phase === 'choosing' || phase === 'reading' || phase === 'applying'
    || phase === 'cancelling' || phase === 'committing';
}

function ImportSummary({ summary }: { summary: ImportCounts }) {
  return (
    <>
      <dl className="import-counts">
        <div><dt>Новые</dt><dd>{summary.newRecords}</dd></div>
        <div><dt>Обновления</dt><dd>{summary.updates}</dd></div>
        <div><dt>Без изменений</dt><dd>{summary.unchanged}</dd></div>
        <div><dt>Конфликты</dt><dd>{summary.conflicts}</dd></div>
      </dl>
      {summary.warnings > 0 && (
        <p>Некорректные даты, ссылки CVE и оценки CVSS пропущены. Предупреждений: {summary.warnings}.</p>
      )}
      {summary.conflicts > 0 && (
        <details className="import-conflicts">
          <summary>Конфликтующие записи</summary>
          <p>Существующие версии сохранятся. Проверьте совпадения идентификаторов, даты и содержимое записей.</p>
          <ul>{summary.conflictIds.map((id) => <li key={id}><code>{id}</code></li>)}</ul>
          {summary.conflicts > summary.conflictIds.length && (
            <p>Показаны первые {summary.conflictIds.length} из {summary.conflicts} конфликтов.</p>
          )}
        </details>
      )}
    </>
  );
}

export function SourcesView({ openCatalog, networkEnabled }: {
  openCatalog: () => void;
  networkEnabled: boolean | undefined;
}) {
  const [status, setStatus] = useState<ImportStatus | null>();
  const [statusError, setStatusError] = useState('');
  const [actionError, setActionError] = useState('');
  const [pending, setPending] = useState(false);
  const [sync, setSync] = useState(0);
  const phase = status?.phase;
  const active = isActive(phase);
  const statusFocus = useRef<HTMLParagraphElement>(null);

  useEffect(() => {
    if (pending) return;
    let mounted = true;
    let timer: number | undefined;
    async function read() {
      try {
        const next = await getLocalImport();
        if (!mounted) return;
        setStatus(next);
        setStatusError('');
        if (isActive(next?.phase)) timer = window.setTimeout(() => { void read(); }, 250);
      } catch (error: unknown) {
        if (mounted) setStatusError(commandErrorMessage(error));
      }
    }
    void read();
    return () => { mounted = false; window.clearTimeout(timer); };
  }, [pending, sync]);

  useEffect(() => {
    if (phase && document.activeElement === document.body) statusFocus.current?.focus();
  }, [phase]);

  async function act(operation: () => Promise<ImportStatus | void>) {
    setPending(true);
    setActionError('');
    try {
      const next = await operation();
      if (next) setStatus(next);
    } catch (error: unknown) {
      setActionError(commandErrorMessage(error));
    } finally {
      setPending(false);
      setSync((value) => value + 1);
    }
  }

  const preview = phase === 'preview';
  const cancellable = status && (preview || phase === 'reading' || phase === 'applying');
  const summary = status?.summary;
  const onlyConflicts = summary && summary.conflicts === status?.total;
  const chooserDisabled = pending || status === undefined || Boolean(statusError) || active || preview;

  return (
    <div className="workspace sources-workspace">
      <header className="workspace-heading">
        <div><h1 tabIndex={-1}>Источники</h1><p>Добавляйте записи в локальный каталог.</p></div>
        <Button onClick={openCatalog}>Открыть импортированные записи <ArrowRight aria-hidden="true" /></Button>
      </header>
      <section className="panel import-panel" aria-labelledby="local-import-heading">
        <h2 id="local-import-heading">Локальный импорт</h2>
        <ul className="import-sources">
          <li>
            <span className="summary-icon tone-total"><FileJson aria-hidden="true" /></span>
            <div><h3>OSV</h3><p>JSON, до 16 МиБ и 5 000 записей.</p></div>
            <Button variant="primary" disabled={chooserDisabled}
              onClick={() => { void act(() => startLocalImport('osv')); }}>Выбрать JSON</Button>
          </li>
          <li>
            <span className="summary-icon tone-total"><FileCode aria-hidden="true" /></span>
            <div><h3>БДУ ФСТЭК</h3><p>XML или XML.GZ, до 150 000 записей.</p></div>
            <Button variant="primary" disabled={chooserDisabled}
              onClick={() => { void act(() => startLocalImport('fstec')); }}>Выбрать XML</Button>
          </li>
        </ul>
        {status === undefined && !statusError && <p role="status">Загрузка состояния импорта…</p>}
        {statusError && (
          <div>
            <p className="error-text" role="alert">{statusError}</p>
            <Button onClick={() => setSync((value) => value + 1)}>Повторить проверку</Button>
          </div>
        )}
        {status && (
          <div className="import-status">
            <p role="status" ref={statusFocus} tabIndex={-1}>
              <strong>{status.source === 'fstec' ? 'БДУ ФСТЭК' : 'OSV'} · {statuses[status.phase]}</strong>
            </p>
            {(phase === 'reading' || phase === 'applying' || phase === 'cancelling') && (
              <div className="import-progress">
                <progress aria-label="Ход импорта" max={status.total ?? 1} value={status.total === null ? undefined : status.processed} />
                {status.total !== null && <span>{status.processed} / {status.total}</span>}
              </div>
            )}
            {(preview || phase === 'completed') && summary && <ImportSummary summary={summary} />}
            {status.importedAt && <p>{dateTimeFormat.format(new Date(status.importedAt))} UTC</p>}
            {preview && onlyConflicts && <p>В этом файле нет записей, доступных для импорта.</p>}
            {status.error && <p className="error-text" role="alert">{commandErrorMessage({ code: status.error })}</p>}
          </div>
        )}
        {actionError && <p className="error-text" role="alert">{actionError}</p>}
        {(preview || cancellable) && <div className="import-actions">
          {preview && status && (
            <Button variant="primary" disabled={pending || Boolean(onlyConflicts)} onClick={() => {
              void act(() => applyLocalImport({ jobId: status.jobId, skipConflicts: Boolean(summary?.conflicts) }));
            }}>
              {summary?.conflicts ? 'Импортировать без конфликтов' : 'Подтвердить импорт'}
            </Button>
          )}
          {cancellable && <Button disabled={pending} onClick={() => { void act(() => cancelLocalImport(status.jobId)); }}>Отменить</Button>}
        </div>}
      </section>
      <FeedView source="cisa" networkEnabled={networkEnabled} />
      <FeedView source="nvd" networkEnabled={networkEnabled} />
      <NvdHistoryView networkEnabled={networkEnabled} />
    </div>
  );
}
