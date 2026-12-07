import { CalendarClock } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { FeedSource, UpdateScheduleDto, UpdateSchedulesDto } from './generated/contracts';
import { commandErrorMessage } from './lib/api/errors';
import { getUpdateSchedules, setUpdateSchedule } from './lib/api/schedules';
import { Button, Select } from './ui';

const intervals = [
  { hours: 6, label: 'каждые 6 часов' },
  { hours: 12, label: 'каждые 12 часов' },
  { hours: 24, label: 'каждый день' },
  { hours: 72, label: 'каждые 3 дня' },
  { hours: 168, label: 'каждую неделю' },
];
const formatter = new Intl.DateTimeFormat('ru-RU', {
  dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC',
});

function ScheduleRow({
  source, label, schedule, pending, update,
}: {
  source: FeedSource;
  label: string;
  schedule: UpdateScheduleDto;
  pending: FeedSource | null;
  update: (source: FeedSource, enabled: boolean, intervalHours: number) => void;
}) {
  const disabled = pending !== null;
  const choices = intervals.some(({ hours }) => hours === schedule.intervalHours)
    ? intervals
    : [{ hours: schedule.intervalHours, label: `каждые ${schedule.intervalHours} ч` }, ...intervals];
  return (
    <li className="schedule-row">
      <div className="schedule-copy">
        <h3>{label}</h3>
        <p role="status">{schedule.enabled ? 'Автоматическое обновление включено' : 'Автоматическое обновление выключено'}</p>
        {schedule.enabled && schedule.nextRunAt && (
          <small>Ближайший запуск: {formatter.format(new Date(schedule.nextRunAt))} UTC</small>
        )}
      </div>
      <label>
        Интервал
        <Select aria-label={`Интервал обновления ${label}`} value={schedule.intervalHours}
          disabled={disabled}
          onChange={(event) => update(source, schedule.enabled, Number(event.target.value))}>
          {choices.map(({ hours, label: interval }) => (
            <option key={hours} value={hours}>{interval}</option>
          ))}
        </Select>
      </label>
      <Button aria-pressed={schedule.enabled} disabled={disabled}
        onClick={() => update(source, !schedule.enabled, schedule.intervalHours)}>
        {pending === source ? 'Сохранение…' : schedule.enabled ? 'Выключить' : 'Включить'}
      </Button>
    </li>
  );
}

export function UpdateScheduleSettings({ networkEnabled }: { networkEnabled: boolean | undefined }) {
  const [settings, setSettings] = useState<UpdateSchedulesDto>();
  const [pending, setPending] = useState<FeedSource | null>(null);
  const [error, setError] = useState('');
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    let mounted = true;
    setError('');
    void getUpdateSchedules()
      .then((value) => { if (mounted) setSettings(value); })
      .catch((failure: unknown) => { if (mounted) setError(commandErrorMessage(failure)); });
    return () => { mounted = false; };
  }, [revision]);

  async function update(source: FeedSource, enabled: boolean, intervalHours: number) {
    setPending(source);
    setError('');
    try {
      setSettings(await setUpdateSchedule({ source, enabled, intervalHours }));
    } catch (failure: unknown) {
      setError(commandErrorMessage(failure));
    } finally {
      setPending(null);
    }
  }

  return (
    <section className="panel import-panel" aria-labelledby="update-schedules-heading">
      <div className="schedule-heading">
        <span className="summary-icon tone-total" aria-hidden="true"><CalendarClock /></span>
        <div>
          <h2 id="update-schedules-heading">Автоматические обновления</h2>
          <p className="source-note">По умолчанию выключены. Расписание работает, пока приложение открыто.</p>
        </div>
      </div>
      {networkEnabled === false && (
        <p className="source-note">Сеть запрещена. Сохранённые расписания возобновятся после разрешения сети.</p>
      )}
      {!settings && !error && <p role="status">Чтение расписаний…</p>}
      {error && (
        <div>
          <p className="error-text" role="alert">{error}</p>
          <Button onClick={() => setRevision((value) => value + 1)}>Повторить чтение</Button>
        </div>
      )}
      {settings && (
        <ul className="schedule-list">
          <ScheduleRow source="cisa" label="CISA KEV" schedule={settings.cisa}
            pending={pending} update={(source, enabled, hours) => { void update(source, enabled, hours); }} />
          <ScheduleRow source="nvd" label="NVD" schedule={settings.nvd}
            pending={pending} update={(source, enabled, hours) => { void update(source, enabled, hours); }} />
        </ul>
      )}
    </section>
  );
}
