# Проверки источников и расписаний на Windows

Расписания CISA KEV и NVD сохраняются в `update-schedules.json` каталога данных приложения. Новый профиль начинает с двух выключенных расписаний. Включённое расписание содержит интервал от 6 часов до 7 дней и ближайшее время запуска в UTC. Файл записывается атомарно и проверяется при чтении; повреждённый файл не запускает обновления.

Rust-планировщик проверяет расписания каждые 30 секунд и запускает те же задания, что и ручные кнопки на экране «Источники». В режиме «Без сети» запуск не начинается, а время остаётся просроченным до разрешения сети. Выключение сети во время загрузки прерывает её существующим механизмом отмены. Расписание работает только пока приложение открыто; после перезапуска просроченный запуск выполняется при первой проверке.

Настройки доступны в разделе «Настройки» → «Автоматические обновления». Команды `get_update_schedules` и `set_update_schedule` разрешены только capability основного окна. Интервалы меньше часа и больше недели отклоняются как `invalid_request`.

## Проверки

```powershell
npm run typecheck
npm run lint
npm test
npm run coverage
npm run build
npm run docs:check
npm run contracts:check
cargo fmt --manifest-path src-tauri/Cargo.toml --all -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --locked --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml --locked
```

Тесты хранилища расписаний проверяют выключенное состояние по умолчанию, сохранение между перезапусками, вычисление срока, перенос следующего запуска, смену интервала, отключение и отказ при повреждённом файле. Desktop smoke проверяет отображение двух строк расписаний, чтение состояния и отказ в командах для окна без capability.

```powershell
npm run tauri -- build --debug --no-bundle -- --locked
npm run desktop:smoke -- src-tauri/target/debug/vulnpulse.exe allowed
npm run tauri -- build --debug --no-bundle --config (Resolve-Path tests/desktop/denied.conf.json).Path -- --locked
npm run desktop:smoke -- src-tauri/target/debug/vulnpulse.exe denied
```

Полная историческая загрузка NVD, межисточниковое объединение и разбор CVSS OSV/ФСТЭК ещё не входят в этот этап проверки. Подготовка Windows описана в [заметках этапа 0](windows-stage-0.md).
