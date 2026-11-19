# Анализ PS5-PHU-Trophy-System (ArkSama) — AES-ключ и путь анлока

Источник: https://github.com/ArkSama/PS5-PHU-Trophy-System (phu_trophy.cpp, WORKFLOW.md, phu_trophy.h)

## 1. Как вычисляется AES-ключ

По реверсу из phu_trophy.cpp (комментарии B3/B6, ~строки 1240 и 4400):

- `npbind.dat` на PS5 **полностью AES-зашифрован** (532 байта, только 16-байтовый
  заголовок в открытом виде: magic `0xD294A018` + версия + счётчик).
- Ключ AES — это **SceNpTitleSecret (128 байт)** клиента, лежащий в синглтоне
  NpAsmClient внутри `libSceNpManager.sprx` **игрового процесса**:
  - `+0x14` — NpTitleId (16 байт, `PPSAxxxxx_00`);
  - `+0x24` — secret (128 байт);
  - `+0xa4/+0xa5/+0xa6` — флаги «кэш инициализирован».
- Цепочка демона (SceShellCore, 9.40): `SetupBindInfo FUN_01d49630` →
  `FUN_01a9e9f0 → 01a9eff0 → 01a9ed60 → 01a9db60` (парс-цикл) →
  `FUN_01a9dfe0` (валидатор записи, PRIMARY GATE) →
  `FUN_01a9fdc0` (билдер NpCommSign) → `FUN_01a9fe50` (**AES-дешифр**, BACKUP GATE).
- Для лицензионной игры secret приходит от серверов Sony NP при активации тайтла
  и заполняется в NpAsmClient. У дампа там захардкожен commId `AAAA00000` и
  secret отсутствует (нули) — поэтому PHU (B2) инжектит **фейковый** secret
  `0x5A × 128` (проверка на стороне игры — лишь `bcmp(secret, zeros) != 0`),
  после чего дешифр даёт мусор — и именно поэтому B3 патчит обе функции гейта
  на `xor eax,eax; ret` (пропуск валидации AES вместо корректного дешифра).

Вывод: **ключ не «вычисляется» на консоли из公开 данных** — это 128-байтный
секрет тайтла с серверов Sony. Консоль не содержит пригодного приватного ключа.

## 2. Где находится приватный ключ

- Дешифрование `npbind.dat` выполняет только SceShellCore — «Sony key embedded
  in daemon» (комментарий к B6 в phu_trophy.cpp). Ключевой материал зашит в
  самом демоне и недоступен как экспортируемый приватный ключ.
- **Подписывающие приватные ключи** (NpCommSign, подписи трофеев, подпись
  TROPHY.UCP) находятся только в инфраструктуре Sony. На консоли их нет —
  демон лишь валидирует.
- Поэтому в PHU **ничего не пересобирается и не переподписывается**: гейты
  обходятся (B1: `AAAA00000→ZZZZZZZZZ` ×4, B2: фейковый secret, B3: NOP крипто-гейта,
  B4: app-inventory, B5_LNC: LncManager attr). Пересборка/переподпись дампа
  невозможна в принципе без ключей Sony → «пересборка пакета» не требуется и
  не проверялась, что подтверждает анализ: путь только через обход валидации.

## 3. Как в PHU работает install/unlock

- **Install**: B1+B3+B4+B5_LNC на SceShellCore (DMAP) + B7 (копия
  `npbind.dat`+`trophy00.ucp` из `sce_sys/trophy2/` в
  `/system_data/priv/appmeta/<TID>/`) + B2 (фейковый NpTitleId/secret в игру) +
  B6 (pt_call `CreateContext→CreateHandle→RegisterContext` = IPMI 0x90016).
- **Unlock**: после регистрации анлоки идут **нативно** — игра вызывает
  libSceNpTrophy (cmd 0x9004a «GUNL»), демон сам пишет TRPTITLE.DAT.
  На 10.01 пути A/B мертвы → B5 (auth bypass) открывает
  `sceNpTrophy2SystemDebugUnlockTrophy` (IPMI 0x90018) как основной путь.
- Rollback SceShellCore при исчезновении игры (иначе ломается запуск PS4 BC).

Требуемые зависимости: libhijacker (DMAP), libNineS (pt_call), kstuff,
байт-точные таблицы оффсетов на 24 прошивки (`g_trophy_fw_table[]`).

## 4. Выводы для PS5-Trophy-Info

| Подход | Плюсы | Минусы |
|---|---|---|
| Наш: прямой патч TRPTITLE.DAT (state/flags/ts) | Работает офлайн, без патчей SceShellCore, прост | Демон может держать состояние в памяти: анлок лучше делать при закрытой игре; профиль обновится после перечитки; синк с PSN может перезаписать |
| PHU: нативный unlock через демон | Профиль/внутриигровые триггеры работают сразу | Нужны пер-прошивочные патчи SceShellCore + libhijacker/libNineS/kstuff — отдельный тяжёлый модуль |

Решение: базовый путь — наш файловый патч (он консистентен с тем, что демон
пишет сам: state=0x11, flags|0x2000, оба ts-слота). Нативный путь PHU
(B5-auth + `SystemDebugUnlockTrophy`) можно добавить позже как опциональный
модуль. Пересборка пакета не нужна — ключей подписи на консоли нет.

## 6. Trophy recovery: что происходит при «кривых» трофеях (SceShellCore 11.20)

**Системного восстановления (safe mode / rebuild DB) трофеи не триггерят.**
Вся recovery-механика (`DbRecoveryFw`, `dbRecoverySetCorruptionFlag`,
«rebuild database») относится к app.db/AvContentDB и с трофеями не связана.
У трофеев — собственная per-title/per-user recovery:

- При **каждом запуске тайтла** (`process_mount.cpp`, promote;
  `process_mount_VshPromoteTrophyRecovery` @0x7a9470) демон вызывает:
  - v2: `sceNpTrophy2VshPromoteCheckRecoveryRequired2` (@0xd23670) →
    если требуется — `sceNpTrophy2VshPromoteRecovery2` (@0xd23680);
  - v1 (PS4/BC): аналоги `sceNpTrophyVshPromote{CheckRecoveryRequired,Recovery}2`
    + `trophyInstallRecovery_PS4/PPR`; там же UDS-аналоги.
- `StorageRecovery_CheckRecoveryRequired` (storage_recovery.cpp:41,
  @0xd819e0) ставит флаг, если: загрузка TRPTITLE.DAT не удалась,
  версия хранилища deprecated (IsDeprecatedVersion, @0xda73b0) или
  валидация записей не прошла.
- `StorageRecovery_PerformRecovery` (@0xd81d80) перебирает все тайтлы
  юзера и чинит сломанные: `PerformRecoveryTitle` (@0xd81c60) **пересоздаёт
  данные тайтла** (локальный прогресс тайтла сбрасывается), затем
  `ClearRecoveryRequired` (@0xda8090) пишет запись типа 10 и снимает флаг.
- Маркер поломки — `trpbroken.dat` (пустой файл рядом с TROPHY.UCP в
  conf-каталоге тайтла): пишет `np_trophy_conf_MarkTitleBroken_...`
  (@0xd53c10); `CheckTitleState` (@0xd523c0): 0=ok, 1=UCP отсутствует,
  2=сломан (маркер есть).
- **Если recovery не удался — launch тайтла прерывается с ошибкой**
  (process_mount возвращает ret; `PS::...Recovery...() error ret=[%x]`).

Вывод для PS5-Trophy-Info: пока структура TRPTITLE.DAT консистентна
(заголовки, директория, счётчики, цепочка записей не трогаются) — check
проходит и recovery не запускается. Поломка структуры ⇒ при следующем
запуске игры данные тайтла пересоздаются с потерей локального анлок-прогресса
(это единственная «жертва», не система). Диагностика: наличие
`trophy2/nobackup/conf/<NPWR>/trpbroken.dat` = тайтл помечен сломанным.
14 функций переименованы в IDB (порт 13337), база сохранена.
