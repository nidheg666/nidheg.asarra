# Electron Fuses + ASAR Integrity

Утилита для Windows, которая работает с упакованным Electron-приложением: переключает fuses, показывает и записывает хэш asar в exe, ищет и правит текст внутри `app.asar`.

Один исполняемый файл `electron-fuses-asar-tool.exe` (~70 КБ), без установки и зависимостей: WinForms на .NET Framework 4.8, который уже есть в Windows 10/11.

## Возможности

### Вкладка «Fuses»
- Ищет байтовую сигнатуру fuse wire в `.exe` и показывает все предохранители с текущими состояниями.
- Переключатели меняют только изменённые байты по смещению: размер файла не меняется, остальное содержимое не трогается.
- Поддерживает 8- и 9-фузовые wire (Electron до и после появления `WasmTrapHandlers`), состояния `removed` и `inherit` не перезаписывает.
- Если в файле несколько копий сигнатуры (универсальные macOS-бинарники), правит все.

### Вкладка «ASAR integrity»
- Читает PE-ресурс `INTEGRITY` / `ELECTRONASAR` и показывает `file`, `alg`, `value`.
- Сам находит `resources\app.asar` рядом с exe, считает SHA-256 его заголовка и показывает «совпадает / не совпадает».
- По кнопке можно выбрать другой asar, посчитать его хэш и записать в ресурс exe (`BeginUpdateResource` / `UpdateResource`).
- Подсвечивает опасную комбинацию: fuse `EnableEmbeddedAsarIntegrityValidation` включён, а ресурса нет — приложение не запустится.

### Вкладка «Поиск в asar»
- Поиск произвольного текста по содержимому файлов внутри архива: без учёта регистра (включая кириллицу), с подсветкой в списке.
- В статусе видно, сколько файлов просмотрено и сколько пропущено (двоичные, большие, нечитаемые).
- Кнопка «Файлы» показывает содержимое архива с размерами.
- При выборе совпадения границы блока определяются автоматически: шаблонная строка `` `…` ``, блок `{…}` или строка. Ручной режим — снять «авто» и задать `± N` строк.
- Правка записывается в архив с пересборкой: сдвигаются оффсеты, пересчитываются размеры и `integrity` (hash + blocks) изменённого файла.
- Если asar — тот, что прописан в загруженном exe, после сохранения предлагается обновить хэш в exe.
- Кнопка «Извлечь в папку app» распаковывает архив целиком в папку `app` рядом с asar (например, `resources\app.asar` → `resources\app`); папка создаётся, если её нет, существующие файлы перезаписываются. Unpacked-файлы копируются из `app.asar.unpacked`, а если их там нет — они пропускаются и это видно в статусе.

### Вкладка «Поиск в папке»
- Поиск по распакованным каталогам (`resources\app`, `backup\app`, `app.asar.unpacked` и любым другим): текст подстрокой, без учёта регистра, включая кириллицу.
- В поле параметра по умолчанию подставлено `Jurisdiction and legal compliance` — его можно заменить своим запросом.
- Сканируются текстовые расширения (`.js`, `.cjs`, `.mjs`, `.json`, `.md`, `.txt`, `.yml`, `.html`, `.css` и подобные), `node_modules` пропускается, пока не отмечен.
- При выборе совпадения блок определяется автоматически (шаблонная строка, блок `{ }`, строка) и редактируется целиком; кнопка «Сохранить в файл» пишет правку прямо в файл на диске.
- Переводы строк сохраняются как в файле: LF остаётся LF, CRLF остаётся CRLF.

## Запуск

```
electron-fuses-asar-tool.exe
electron-fuses-asar-tool.exe "C:\Program Files\App\App.exe"
```

Перед правкой закройте приложение: Windows держит файл, и запись не пройдёт.

## Сборка

Нужен только `csc.exe` из .NET Framework (есть в Windows):

```powershell
& "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe" `
  /nologo /target:winexe /platform:anycpu /optimize+ `
  /out:electron-fuses-asar-tool.exe `
  /r:System.Windows.Forms.dll /r:System.Drawing.dll `
  electron-fuses-asar-tool.cs
```

Перед сборкой закройте запущенный `electron-fuses-asar-tool.exe`, иначе компилятор не сможет перезаписать файл.

## Командная строка

```
--dump <exe> [asar]          fuses, ресурс INTEGRITY, хэш asar и сверка
--set-asar <exe> <asar>      посчитать хэш asar и записать в exe
--set-fuses <exe> <wire>     записать строку предохранителей, например 100011001
--asar-search <asar> <q>     найти текст в архиве
--asar-cat <asar> <path>     вывести файл из архива
--asar-set <asar> <q> <t>    заменить строку первого совпадения
--asar-set-file <asar> <q> <file>   то же, текст из файла (удобно с кавычками)
```

Пример:

```
electron-fuses-asar-tool.exe --dump "C:\App\App.exe"
electron-fuses-asar-tool.exe --set-fuses "C:\App\App.exe" 00000000
```

## Отладочный порт

Для автоматизации и тестов без интерфейса:

```
electron-fuses-asar-tool.exe --serve 8779
electron-fuses-asar-tool.exe --serve 8779 "C:\App\App.exe"
```

HTTP только на `127.0.0.1`, запросы выполняются в UI-потоке, диалоги подтверждения не показываются:

| Запрос | Действие |
|---|---|
| `GET /state` | exe, wire fuses, asar, хэш заголовка, выбранный блок, размер редактора |
| `GET /openasar?path=…` | открыть архив |
| `GET /search?q=…&case=1` | поиск |
| `GET /select?i=0` | выбрать совпадение, вернуть границы блока |
| `GET /text` | текст редактора |
| `POST /settext` | заменить текст редактора (тело — сам текст) |
| `GET /files` | список файлов архива |
| `GET /save` | сохранить правку в архив |
| `GET /openfolder?path=…` | выбрать папку для поиска |
| `GET /fsearch?q=…&path=…&nm=1` | поиск по папке (`nm=1` — с `node_modules`) |
| `GET /fselect?i=0` | выбрать совпадение из папки |
| `GET /ftext`, `POST /fsettext` | текст редактора папки |
| `GET /fsave` | сохранить правку в файл |
| `GET /quit` | выход |

В этом режиме хэш в exe после сохранения asar не обновляется намеренно.

## Что именно правится

**Fuses.** В бинарнике лежит строка `dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX`, за ней байт версии (`0x01`), байт количества предохранителей и по байту на каждый: `0x30` выключен, `0x31` включён, `0x72` помечен как удалённый, `0x90` наследуется. Порядок: `RunAsNode`, `EnableCookieEncryption`, `EnableNodeOptionsEnvironmentVariable`, `EnableNodeCliInspectArguments`, `EnableEmbeddedAsarIntegrityValidation`, `OnlyLoadAppFromAsar`, `LoadBrowserProcessSpecificV8Snapshot`, `GrantFileProtocolExtraPrivileges`, `WasmTrapHandlers`.

**Хэш asar.** Это SHA-256 (hex, нижний регистр) только от JSON-заголовка архива, а не от всего файла. Заголовок в asar лежит так: `[uint32 4][uint32 размер pickle][uint32 размер payload][uint32 длина JSON][JSON][выравнивание до 4]`, дальше идёт содержимое; оффсеты файлов считаются от начала содержимого.

**Ресурс в exe.** Тип `INTEGRITY`, имя `ELECTRONASAR`, значение — JSON-массив `[{"file":"resources\\app.asar","alg":"SHA256","value":"<hex>"}]`. Electron сравнивает `alg` без учёта регистра, `value` приводит к нижнему регистру.

## Ограничения

- Правка текста — только файлы до 64 МБ и только текстовые в UTF-8; двоичные (в том числе UTF-16) в поиске пропускаются и это видно в статусе.
- Любая правка exe или asar ломает цифровую подпись Authenticode: возможны предупреждения SmartScreen и антивируса.
- Проверка хэша asar работает только при включённом fuse `EnableEmbeddedAsarIntegrityValidation` и только на Windows в Electron 30+.
- Инструмент не восстанавливает исходные файлы: делайте копию до правки.

## Файлы

- `electron-fuses-asar-tool.cs` — исходник (единственный файл).
- `electron-fuses-asar-tool.exe` — собранная программа.
- `electron-fuses-toggle.html` — старый прототип на HTML + File System Access API, только переключатели fuses.
- `AGENTS.md` — соглашения по сборке и проверке для разработки.
