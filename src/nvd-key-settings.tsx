import { useEffect, useRef, useState, type FormEvent } from 'react';
import { commandErrorMessage } from './lib/api/errors';
import { clearNvdKey, getNvdKeyStatus, setNvdKey } from './lib/api/network';
import { Button, Input } from './ui';

export function NvdKeySettings() {
  const input = useRef<HTMLInputElement>(null);
  const [configured, setConfigured] = useState<boolean>();
  const [pending, setPending] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let mounted = true;
    void getNvdKeyStatus().then((present) => {
      if (mounted) setConfigured(present);
    }).catch((failure: unknown) => {
      if (mounted) setError(commandErrorMessage(failure));
    }).finally(() => {
      if (mounted) setPending(false);
    });
    return () => { mounted = false; };
  }, []);

  async function update(operation: () => Promise<boolean>) {
    setPending(true);
    setError('');
    try {
      setConfigured(await operation());
    } catch (failure) {
      setError(commandErrorMessage(failure));
    } finally {
      setPending(false);
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const field = input.current;
    if (!field || pending) return;
    const key = field.value;
    field.value = '';
    void update(() => setNvdKey(key));
  }

  function remove() {
    if (input.current) input.current.value = '';
    void update(clearNvdKey);
  }

  return (
    <section className="panel import-panel" aria-labelledby="nvd-key-heading">
      <h2 id="nvd-key-heading">Ключ API NVD</h2>
      <p className="source-note">Ключ необязателен. Приложение хранит его в диспетчере учётных данных Windows.</p>
      <p className="source-note" role="status">
        {pending ? 'Операция с ключом…' : configured === undefined ? 'Статус ключа неизвестен' :
          configured ? 'Ключ сохранён' : 'Ключ отсутствует'}
      </p>
      {error && <p className="error-text" role="alert">{error}</p>}
      <form className="nvd-key-form" onSubmit={submit}>
        <label htmlFor="nvd-api-key">{configured ? 'Новый ключ' : 'Ключ API'}</label>
        <Input id="nvd-api-key" ref={input} type="password" required maxLength={256}
          autoComplete="off" spellCheck={false} readOnly={pending} />
        <div className="import-actions">
          <Button variant="primary" type="submit" disabled={pending}>
            {configured ? 'Заменить ключ' : 'Сохранить ключ'}
          </Button>
          <Button type="button" disabled={pending || configured === false} onClick={remove}>
            Удалить ключ
          </Button>
        </div>
      </form>
    </section>
  );
}
