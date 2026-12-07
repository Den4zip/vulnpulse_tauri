import assert from 'node:assert/strict';
import test from 'node:test';
import { commandErrorMessage } from '../../src/lib/api/errors.ts';

test('displays the structured command errors', () => {
  assert.match(commandErrorMessage({ code: 'invalid_request' }), /Недопустимый запрос/);
  assert.match(commandErrorMessage({ code: 'busy' }), /Каталог занят/);
  assert.match(commandErrorMessage({ code: 'unavailable' }), /локальный каталог/);
  assert.match(commandErrorMessage({ code: 'not_found' }), /Запись отсутствует/);
  assert.match(commandErrorMessage({ code: 'invalid_fstec' }), /XML или XML\.GZ/);
  assert.match(commandErrorMessage({ code: 'fstec_limit' }), /Превышен лимит/);
  assert.match(commandErrorMessage({ code: 'duplicate_fstec_id' }), /повторяется идентификатор БДУ ФСТЭК/);
});

test('replaces unexpected IPC errors with a safe message', () => {
  const fallback = /Не удалось получить данные/;
  for (const error of [null, 'SQLite file path', { code: 123 }, { code: '__proto__' }, {}]) {
    assert.match(commandErrorMessage(error), fallback);
  }
});
