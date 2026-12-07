import type { CommandErrorCode } from '../../generated/contracts';

const messages: Record<CommandErrorCode, string> = {
  invalid_request: 'Недопустимый запрос к каталогу.',
  busy: 'Каталог занят. Попробуйте ещё раз.',
  unavailable: 'Не удалось открыть локальный каталог.',
  not_found: 'Запись отсутствует в локальном каталоге.',
  file_unreadable: 'Не удалось прочитать выбранный файл.',
  invalid_osv: 'Выберите корректный JSON с одной записью OSV или массивом записей.',
  osv_limit: 'Превышен лимит размера файла, записи или количества записей и идентификаторов.',
  duplicate_osv_id: 'В файле повторяется идентификатор OSV. Оставьте по одной версии каждой записи.',
  invalid_fstec: 'Выберите корректную выгрузку БДУ ФСТЭК в UTF-8 с расширением XML или XML.GZ.',
  fstec_limit: 'Превышен лимит размера XML, глубины вложенности или количества записей и идентификаторов.',
  duplicate_fstec_id: 'В файле повторяется идентификатор БДУ ФСТЭК. Оставьте по одной версии каждой записи.',
  network_disabled: 'Сеть приложения отключена. Измените режим в настройках.',
  feed_unavailable: 'Источник недоступен. Повторите обновление позже.',
  feed_timeout: 'Источник ответил слишком поздно. Повторите обновление.',
  feed_rate_limited: 'Источник ограничил число запросов. Повторите обновление позже.',
  feed_limit: 'Ответ источника превышает допустимый размер.',
  invalid_cisa_feed: 'Источник вернул некорректный каталог CISA KEV.',
  stale_cisa_feed: 'Источник вернул более старый снимок каталога CISA KEV.',
  invalid_nvd_feed: 'NVD вернул некорректные или неполные данные. Повторите обновление.',
  invalid_nvd_key: 'Проверьте формат ключа NVD. Вставьте ключ без пробелов.',
  nvd_credential_unavailable: 'Не удалось получить доступ к диспетчеру учётных данных Windows.',
  import_cancelled: 'Импорт отменён.',
  import_changed: 'Содержимое каталога изменилось после просмотра. Выберите файл ещё раз.',
};

export function commandErrorMessage(error: unknown): string {
  if (typeof error === 'object' && error !== null && 'code' in error) {
    const { code } = error;
    if (typeof code === 'string' && Object.hasOwn(messages, code)) {
      return messages[code as CommandErrorCode];
    }
  }
  return 'Не удалось получить данные. Повторите попытку в приложении VulnPulse.';
}
