# AOT map — ABI_VERSION = 1 (заморожено)

Все числовые поля на диске — little-endian. Смещения полей даны в байтах от начала
соответствующей записи. Типы `#[repr(C)]` из `crates/abi-defs` фиксируют layout,
но не заменяют проверку входа и преобразование порядка байтов. Резерв при записи нулевой.

## AotHeaderV1

Размер `0x100` (256 байт), выравнивание 8. `magic = b"AOTX64\x00\x01"`, `abi_version = 1`.

| Смещение | Поле | Тип |
|---|---|---|
| `0x00` | `magic` | `[u8; 8]` |
| `0x08` | `abi_version` | `u32` |
| `0x0C` | `feature_flags` | `u32` |
| `0x10` | `guest_image_sha256` | `[u8; 32]` |
| `0x30` | `guest_image_base` | `u64` |
| `0x38` | `guest_image_size` | `u64` |
| `0x40` | `aot_code_off` | `u64` |
| `0x48` | `aot_code_size` | `u64` |
| `0x50` | `fn_dir_off` | `u64` |
| `0x58` | `fn_dir_count` | `u32` |
| `0x5C` | `reserved0` | `u32` |
| `0x60` | `safepoint_pool_off` | `u64` |
| `0x68` | `safepoint_pool_size` | `u64` |
| `0x70` | `loc_pool_off` | `u64` |
| `0x78` | `loc_pool_size` | `u64` |
| `0x80` | `flags_pool_off` | `u64` |
| `0x88` | `flags_pool_size` | `u64` |
| `0x90` | `unwind_pool_off` | `u64` |
| `0x98` | `unwind_pool_size` | `u64` |
| `0xA0` | `header_crc32c` | `u32` |
| `0xA4` | `reserved1` | `u32` |
| `0xA8` | `reserved_tail` | `[u8; 88]` |

`feature_flags` (нумерация от младшего бита):

| Бит | Маска | Имя |
|---|---|---|
| 0 | `0x01` | `PRESERVE_FLAGS_AT_TRAPS` (INV-4) |
| 1 | `0x02` | `FEAT_FLAGM` |
| 2 | `0x04` | `FEAT_LRCPC` |
| 3 | `0x08` | `PAGE16K_SAFE` (INV-7) |

## FnDirEntryV1

Размер `0x20` (32 байта), выравнивание 4.

| Смещение | Поле | Тип |
|---|---|---|
| `0x00` | `arm64_start_off` | `u32` |
| `0x04` | `code_size` | `u32` |
| `0x08` | `guest_start_rva` | `u32` |
| `0x0C` | `guest_size` | `u32` |
| `0x10` | `safepoint_off` | `u32` |
| `0x14` | `safepoint_count` | `u16` |
| `0x16` | `entry_flags` | `u16` |
| `0x18` | `unwind_id` | `u32` |
| `0x1C` | `reserved` | `u32` |

## Три уровня safepoint

1. **Каталог функций.** `fn_dir_count` записей `FnDirEntryV1` связывают диапазон кода
   ARM64 с диапазоном гостевых RVA. Для найденной по PC функции `safepoint_off` и
   `safepoint_count` задают начало в пуле точек и число записей, не число байтов.
2. **Поток `may_trap`.** Для каждой функции точки идут по возрастанию ARM64 PC.
   Смещения PC, изменения гостевого RIP и ссылки на записи состояния кодируются
   varint: ULEB128 для беззнаковых величин, SLEB128 для знаковых дельт. Для исключения
   требуется точное совпадение точки, а не ближайшее похожее состояние (INV-3, INV-4).
3. **Дедуплицированный пул `LocationRecord`.** Одинаковые описания мест хранения
   разделяются между точками. `IN_REG` — регистр хоста, `SPILL_HOST_SP` — слот
   относительно нативного `sp`, `SPILL_CTX` — слот в `ThreadContext`, `CONST_IMM` —
   константа, `AFFINE_REG_IMM` — аффинное выражение от регистра и непосредственного
   значения, `PATCH_PREV` — изменения к предыдущей записи. Пул флагов описывает
   `MATERIALIZED` (готовые флаги), `NZCV_ONLY` (достаточно NZCV с известным стилем CF)
   или `LAZY_TUPLE` (отложенная операция с операндами и результатом). Представление
   допустимо лишь при достаточности данных для восстановления требуемых флагов.

## Побайтовый кодек потоков v1 (заморожено в W3-0)

Настоящая поправка замораживает точный побайтовый формат всех четырёх пулов v1
(соответствует `crates/aot-compiler/src/aot_format.rs` и `verify_map.rs`) без
изменения размеров `AotHeaderV1` (`0x100`), `FnDirEntryV1` (`0x20`) и `ThreadContext` (`0x340`).

### Инварианты контейнера, CRC32C и LEB128

- **CRC32C (`header_crc32c`, `0xA0`):** Castagnoli (отражённый полином `0x82F63B78`,
  init `0xFFFFFFFF`, final XOR `0xFFFFFFFF`) по байтам `[0x00..0x100)` с обнулённым полем `[0xA0..0xA4)`.
- **Выравнивание кода (`INV-7`):** `PAGE = 16384`. `aot_code_off > 0`, `aot_code_size > 0`,
  оба кратны `16384`. Хвостовое выравнивание в `aot_code` заполняется ARM64 `NOP` (`0xD503201F` LE).
- **Секции и резервы:** `header`, `aot_code`, `fn_dir`, `safepoint_pool`, `loc_pool`, `flags_pool`,
  `unwind_pool` не выходят за EOF и не пересекаются. Поля `reserved0`, `reserved1`, `reserved_tail`
  и `FnDirEntryV1.reserved` обязаны быть `0`. В v1.0 допускаются только биты `feature_flags & 0x0F`
  (`PAGE16K_SAFE` обязателен).
- **Канонический LEB128:** максимум 10 байт (`u64` / `i64`, без молчаливого переполнения в 10-м байте).
  Неканонические хвостовые нули (`ULEB128`) и избыточное расширение знака (`SLEB128`) запрещены.
- **Каталог `FnDirEntryV1`:** строго отсортирован по возрастанию `arm64_start_off`, функции
  не перекрываются, `arm64_start_off % 4 == 0`, `code_size > 0`, `code_size % 4 == 0`,
  `guest_size > 0`, `guest_start_rva` уникальны, `safepoint_off` — байтовое смещение в
  `safepoint_pool` в порядке каталога, `safepoint_count` — число записей. В v1.0 `entry_flags == 0`.

### 1. `safepoint_pool`

Непрерывный поток записей в порядке `FnDirEntryV1` без неиспользуемого хвоста.
Каждая запись состоит ровно из **5 последовательных varint-полей**:

| # | Поле | Кодировка | Инвариант (`verify_map`) |
|---|---|---|---|
| 1 | `pc_word_off` | `ULEB128` | `(arm64_pc - arm64_start_off) / 4`; строго возрастает внутри функции, `< code_size / 4` |
| 2 | `guest_rip_delta` | `SLEB128` | `guest_rip - (guest_image_base + guest_start_rva)`; `0 <= delta < guest_size` |
| 3 | `kind_and_flags` | `ULEB128` | В v1.0: значение `0..=15` (таблица ниже; `> 15` отвергается) |
| 4 | `flags_meta_id` | `ULEB128` | Плотный 0-based индекс в `flags_pool` (`< flag_count`) |
| 5 | `state_desc_id` | `ULEB128` | Плотный 0-based индекс состояния в `loc_pool` (`< state_count`) |

Значения `kind_and_flags` в v1.0 (`TrapKind` и коды деоптимизации `pe_compile.rs`):

| Код | Имя | Назначение / код причины Stage 1 |
|---|---|---|
| `0` | `Load` | Чтение памяти (`SIGSEGV`/`SIGBUS` read) |
| `1` | `Store` | Запись памяти (`SIGSEGV`/`SIGBUS` write) |
| `2` | `Rmw` | Атомарное/RMW обращение к памяти |
| `3` | `StackRead` | Чтение гостевого стека `x4` (`pop`/`ret`) |
| `4` | `StackWrite` | Запись гостевого стека `x4` (`push`/`call`) |
| `5` | `CallTarget` | Чтение цели косвенного `call`/`jmp` |
| `6` | `DivCheck` | Абстрактный IR-узел (в `.aot` не эмитируется) |
| `7` | `DivZero` | Деление на ноль (Stage 1 reason `5`) |
| `8` | `DivOverflow` | Переполнение `DIV`/`IDIV` (Stage 1 reason `6`) |
| `9` | `BadTarget` | Ошибочная цель в snippet-режиме |
| `10` | `AlignFault` | Нарушение 16-байтного выравнивания SSE (reason `4`) |
| `11` | `InvalidMxcsr` | Зарезервированные биты `LDMXCSR` (reason `1`) |
| `12` | `UnsupportedOpcode` | Неподдержанная инструкция / `UD2` (reason `1`) |
| `13` | `DirectBranchMiss` | Неразрешённый прямой переход за пределы каталога (reason `2`) |
| `14` | `IatStub` | Непривязанный или неизвестный слот IAT (reason `3`) |
| `15` | `GsBaseNull` | `ThreadContext.gs_base == 0` до модификации состояния (`INV-3`, reason `7`) |

### 2. `loc_pool`

Пул состоит из плотно пронумерованных состояний (`state_desc_id = 0, 1, ...`).
Каждое состояние в v1.0 содержит **ровно 33 `LocationRecord`** в фиксированном порядке:

- слоты `0..=15` — гостевые `GPR` (`RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8..R15`), ширина `8` Б;
- слоты `16..=31` — гостевые `XMM0..XMM15`, ширина `16` Б;
- слот `32` — гостевой `MXCSR`, ширина `4` Б (по умолчанию `SpillCtx(0x60)`).

Нумерация хостовых регистров `reg: u8`: `0..=17` (`x0..x17`), `19..=30` (`x19..x30`),
`32..=63` (`v0..v31`; постоянные `XMM0..15` = `32..=47`). **`reg == 18` (`x18`, `INV-1`)
и `reg == 31` (`xzr`/`sp`) запрещены.**

| Тег | Имя | Поля после тега | Семантика и проверка |
|---|---|---|---|
| `0` | `IN_REG` | `reg: u8` | Значение в регистре хоста (`0..=17 \| 19..=30 \| 32..=63`) |
| `1` | `SPILL_HOST_SP` | `off: SLEB128` | Слот на нативном стеке `sp + off` |
| `2` | `SPILL_CTX` | `off: ULEB128` | Слот в `ThreadContext + off`; `off + width <= 0x340` |
| `3` | `CONST_IMM` | `val: ULEB128` | Константа `val` |
| `4` | `AFFINE_REG_IMM` | `reg: u8`, `delta: SLEB128` | `host_reg + delta` |
| `5` | `PATCH_PREV` | *(нет)* | Наследует слот из `state_desc_id - 1`; **запрещён в состоянии `0`** |

### 3. `flags_pool`

Плотно пронумерованные записи `FlagDesc` (`flags_meta_id = 0, 1, ...`):

| Тег | Имя | Поля после тега | Семантика и проверка |
|---|---|---|---|
| `0` | `MATERIALIZED` | *(нет)* | Флаги материализованы в `ThreadContext.eflags_mat` (`0x68`) |
| `1` | `NZCV_ONLY` | `cf_style: u8` | Восстановление из `pstate.NZCV`; `cf_style ∈ {0:Add, 1:Sub, 2:Zero}` (`3:Dirty` запрещён) |
| `2` | `LAZY_TUPLE` | `cf_style: u8` | Восстановление из `lazy_op..lazy_prev_cf` (`0x70..0x97`); `cf_style ∈ {0..=3}` |

Тег `> 2` отвергается немедленно до чтения `cf_style`.

### 4. `unwind_pool`

Плотно пронумерованные дескрипторы ARM64-прологов (`unwind_id = 0, 1, ...`).
Каждая запись — **3 поля `ULEB128`**:

1. `prologue_words` (`u32`, `<= code_size / 4`) — число инструкций пролога ARM64;
2. `frame_bytes` (`u32`, кратно `16`, `INV-2`) — размер нативного кадра `sp`;
3. `saved_gpr_mask` (`u64`, биты `>= 31` и **бит `18`** обязаны быть `0`, `popcount(mask) * 8 <= frame_bytes`).

Базовая запись W2-1/W2-2: `(prologue_words=1, frame_bytes=16, saved_gpr_mask=0x40800000)` (`x23`, `lr`).
Сопоставление с гостевым SEH выполняется по `guest_rip - guest_image_base` в `.pdata`/`.xdata` (см. [seh_v1.md](seh_v1.md)).

## План сжатия и расширения пулов в W3-1 / W3-2

Чтобы не сломать существующие `.aot` (`W2-1`/`W2-2`) и сохранить замороженные размеры структур
`AotHeaderV1` (`0x100`) и `FnDirEntryV1` (`0x20`), расширения W3-1 вводятся через **бит 4
`feature_flags` (`0x10`, `AOTMAP_COMPACT_V1_1`)** (без изменения `abi_version = 1`):

| Компонент | Текущий кодек v1.0 (W2-2) | Расширение W3-1 (`feature_flags & 0x10`) | Ожидаемый эффект |
|---|---|---|---|
| `safepoint_pool` | Абсолютный `pc_word_off`, `kind_and_flags ∈ 0..=15` | Дельта `pc_word_off - prev_pc - 1` (`ULEB128`); биты `kind_and_flags`: `[3:0]`=`TrapKind`, `[4]`=`POST_COMMIT`, `[5]`=`REV_THUNK_BOUNDARY` | 1 Б вместо 2–3 Б на PC в крупных функциях + явная разметка границ |
| `loc_pool` | Полные 33 слота (даже для `PATCH_PREV` = 33 Б) | Заголовок состояния: `0x00` = полный (33 записи), `0x01` = разреженный патч (`count: ULEB128`, пары `(slot: u8, LocationRecord)` от `state_id - 1`) | Сокращение diff-состояния с 33 Б до 3–7 Б |
| `flags_pool` | Теги `0..=2` без `undefined_mask` и без указания регистра `w19` | Тег `3` = `MATERIALIZED_REG(reg: u8, undef_mask: ULEB128)` и тег `4` = `NZCV_WITH_MASK(cf_style: u8, undef_mask: ULEB128)` | Точный `EFLAGS` без лишних `str w19` в hot-path |
| `unwind_pool` | Только ARM64-пролог; нет метаданных гостевого `.pdata` | Опциональные биты `FnDirEntryV1.entry_flags`: `0x0001`=`HAS_GUEST_PDATA`, `0x0002`=`REV_THUNK_ENTRY` (размер `0x20` и `reserved=0` неизменны) | Быстрый фильтр SEH до поиска `.pdata` |

**Правила декодирования и валидации v1.1 (`feature_flags & 0x10`, `INV-1`, `INV-7`, `INV-8`):**
- `safepoint_pool`: начальная база дельты на записи `0` функции равна `prev_pc = -1` (запись `0` кодирует
  `pc_word_off` напрямую, допуская `pc_word_off == 0`; каждая следующая запись кодирует `pc_word_off - prev_pc - 1`).
- `loc_pool`: разреженное состояние `0x01` запрещено для `state_desc_id == 0`; номера слотов `slot < 33` обязаны
  строго возрастать (без дубликатов), а вложенный тег `PATCH_PREV` (`5`) внутри разреженного списка запрещён.
- `flags_pool`: тег `3` (`MATERIALIZED_REG`) допускает только GPR `0..=17 | 19..=30` (`reg == 18` и `reg >= 31`
  запрещены, `INV-1`); тег `4` (`NZCV_WITH_MASK`) запрещает `cf_style == 3` (`Dirty`).
- Валидация v1.0 в `verify_map.rs` (план `W3-1`, по замечанию `W3-0-F6`): добавить явные проверки
  `feature_flags & PAGE16K_SAFE != 0` и `FnDirEntryV1.entry_flags == 0` при `(feature_flags & 0x10) == 0`
  (в W2-2 эти инварианты уже обеспечиваются эмиттером и нативными загрузчиками).

**Целевые метрики W3-1 (`INV-8`):**
- Суммарный размер `fn_dir + safepoint_pool + loc_pool + flags_pool + unwind_pool` на нетривиальных PE:
  **<= 25–40% от `aot_code_size`** (без учёта выравнивания на `16384` Б).
- Строго детерминированный обход (`BTreeMap`/порядок каталога, присвоение `state_desc_id` и `flags_meta_id`
  в порядке первого появления, без `HashMap` и без указателей памяти).
- `verify_map` обязан продолжать принимать v1.0 (`(feature_flags & 0x10) == 0`) по строгим правилам v1.0.
