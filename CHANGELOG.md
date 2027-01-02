# Changelog

Все заметные изменения проекта `aotx64`. Формат ориентирован на проверяемые факты и честно отражает оставшиеся ограничения.

## Unreleased (после `v0.1.0-alpha`)

### JIT, CPU и рантайм (`TSO17-FAST`, `TSO18-ARCH`, `W14-PERF-JIT+OS`, `FIX-CORE-ABI`, `FIX-DCACHE`)

- **Multiblock и XMM-резидентность:** `BIGBLOCK` + `FORWARD`-слияние в пределах одной 4 KiB-страницы (`W62_JIT_BIGBLOCK_FWD_LIMIT = 512`), исправлен `dfe_insn.start_pos` для UPX-подобного кода, добавлены 2-arm diamond `if/else`, проверка границ `loop_head_idx` и флаг `hoisted_emitted` для безопасного вынесения инвариантных загрузок `XMM`.
- **Нативный `CALLRET=2`:** прямой `BL`/`RET` с возвратом через RAS (`97.3%` hit rate на *Lushfoil*, `98.3%` на раннем прогоне *The Long Dark*, `95.4–95.7%` в длинных 3D-сценах *TLD*).
- **Аппаратные `FEAT_FlagM`/`FlagM2` и peepholes:** генерация gated по `AT_HWCAP`/`AT_HWCAP2` с точным fallback; peepholes для `DIV`/`IDIV`, `SHUFPS`/`SHUFPD` (одинаковые операнды → `EXT`/`REV`/`DUP`) и `XOR r,r`.
- **Ускорение TSO и памяти (`W14-PERF-JIT+OS`):**
  - `PE Volatile Metadata` (снято `1 524 769` — `1.52M` лишних барьеров в *Lushfoil*; нулевой `module_size` отвергается с `-EINVAL`);
  - управляемый `AOTX_STACK_TSO_OFF` и слияние `PUSH`/`POP` → `STP`/`LDP` (в `Strict` и `i386` принудительно выключены);
  - скалярное переименование `SS`/`SD`;
  - двухфазная компиляция `compile_lock` (`pthread_mutex_trylock`);
  - `HotPage` SMC с очисткой `w62_jit_clear_hotpages` при unmap;
  - нативный `PAUSE → YIELD`.
- **`Disk Code Cache v3` (`FIX-DCACHE`):** формат `AOTX_DCACHE_FORMAT_VER=3` (`W62_JIT_EMITTER_REV=0x20260103`), настоящие ARM64-релокации `MOVZ`/`MOVK`, lock-free seqlock в обработчике `SIGSEGV` (исправлен race `DC-NEW-02`), изоляция `dc_rx` RAS (`DC-NEW-01`), строгий `W^X = 0` dual-map `memfd` RX на `VA >= 4 GiB`, квота `1 ГиБ` LRU и устойчивость к `-EROFS` на Android 15.
- **OS/Wine оптимизации:**
  - `ADPF` `APerformanceHint_setThreads` (с сортировкой/дедупликацией TID и подключением в `uc_thread_init`/`term`) + Android `GameState.MODE_GAMEPLAY_UNINTERRUPTIBLE` (разблокировка `policy7` до `2496 МГц`);
  - `WINEESYNC=1` (после пробы `eventfd2`), `RLIMIT_NOFILE=32768`, `WINE_LARGE_ADDRESS_AWARE=1`.
- **ARM64-фиксы:** исправлена утечка младших 16 бит `RDX` в `x17` перед `em_dispatch` при `callret == 0`; `AOTX_FASTNAN`/`AOTX_FASTROUND` переведены в `false` по умолчанию.

### Графика, транспорт, звук и ввод (`W9-PLAY`, `W10`, `W11-COMPAT`, `FIX-PRE-DEVICE-ALL`)

- **Zero-Copy `AHardwareBuffer` (`staged = 0`):** учёт in-flight `send_ahb` (`RS-SB-01` / `RS-SB-02`), расширенный общий пул `pending[256]` (квота `16`/reader) и безопасный дренаж `sync_file` fence при ошибках `present`/`OUT_OF_DATE_KHR` и отключении reader (`EC-09`).
- **Vulkan Adreno 810:** санитайзер неинициализированного padding в `VkDeviceCreateInfo` (`w8_1_win32u.h`), устранивший `VK_ERROR_FEATURE_NOT_PRESENT (-8)` на Qualcomm Adreno 810 (`0.800.36`).
- **Звук и ввод:** нативный `winepulse.drv → AAudio 48 kHz` (`0/0` xruns/underruns на замерах *The Long Dark*) и `XInput` (`xinput1_3.dll`, `xinput1_4.dll`, `xinput9_1_0.dll`) поверх SHM.
- **Совместимость PE/DXVK и база WoW64:** `354` системных PE-модуля (`212` x64/ARM64 + `142` i386, `0` unresolved imports), `DXVK 2.6.2` (`d3d8`/`9`/`10core`/`11`/`dxgi`), модули `w10_*` для экспериментального 32-битного WoW64.

### Лаунчер, HUD и сменные CPU-движки (`W15-HUD-LUDASHI`, `W16-HODLL-PRO`)

- **HUD в стиле Winlator Ludashi:** 4 режима (`OFF` / `MINI` / `LUDASHI` / `PRO`) на чистом Android `Canvas` (0 импортов AndroidX/Material), спарклайн frametime на 60 кадров, `0` аллокаций в `onDraw()`.
- **`HUD64`:** новый JNI-снапшот `nativeGetMetricsSnapshot64([F[I[J)I` с 13 точными 64-битными счётчиками `jlong` (без насыщения `INT32_MAX`). `MET_F_GPU_FRAME_MS` честно возвращает `-1.0f` до добавления Vulkan timestamp queries.
- **`HUDXY`:** чистый Java-солвер раскладки `HudLayoutSolver` — `0.0 dp` перекрытие контролов и выреза экрана (`108/108` кейсов `16:9`–`21:9` + `4` XBOX-кейса).
- **Реальный `GPU %` Adreno 810:** поддержка двухчислового формата `/sys/class/kgsl/kgsl-3d0/gpubusy`.
- **`W16-HODLL-PRO`:** выбор сменного CPU-движка через `HODLL64` / реестр `Wow64\x86` с односторонним проверенным импортом `compat_packs/cpu/` (`enabled.sha256` + `PeMachine`) в приватный `filesDir` (внешние DLL не вшиваются в APK) и автопрофили `ExeAutoProfiles`.

### Проверки и тесты

- `tests/mre/fix_*.c` (core ABI/JIT/bridge, `dcache v3`, `-EROFS`, wiring, `multiblock_backedge`, `ahb`, `vk_device_create_pad`), `tests/mre/w15_hud64.c`, `W72cJvmTest` (`76`), `W16JvmTest` (`118`), `HudLudashiJvmTest` (`450`).
- `FIX-PRE-DEVICE-ALL`: `33/33` нативных/MRE/стресс-наборов PASS под `ASan+UBSan+LSan` и `TSan` (ARM64-ветки `#ifdef __aarch64__` на x86-64 хосте отмечены как `SKIP`).
- `RMX5051` (Cortex-A720): `7/7` ARM64-объектов `w6_2_runner`/`aotx64ec.so` прошли `G2` (`0` `x18`/`w18`), `41/41` `.so` в APK имеют `PT_LOAD >= 0x4000`, `W^X = 0/0`.

### Известные ограничения (не решено)

- **`Disk Code Cache v3`:** сохраняет/загружает модули на Android 15 (старт *TLD* быстрее на ~7.7–10.4 с), но runtime `dcache_hits` на живой *TLD* пока **`0`** — в диагностике.
- **Производительность:** *TLD* (`960×540`, `Game Fast`) выдаёт `30.8–38.7` HUD FPS (`p50 = 8.1–13.1 мс`), но периодические спайки `p99` (`217–297 мс`) снижают throughput окна (`8.4–15.3 FPS`); A/B-замеры `Box64EC` и 3D-сцены *Lushfoil* ещё не завершены.
- **WoW64 (*Mafia II* `M2`):** 32-битная игровая совместимость не завершена.
- **`W15-ADRENO-GPU`:** `480p + RCAS` и сменные OEM-драйверы в работе.
- **Upstream Wine `x18` (`F-X18-01`):** 17 явных рукописных ARM64EC TEB-инструкций в `libwine_unix_ntdll.so` (16) и `libwine_preloader.so` (1); в собственном коде и JIT — `0`.
- **Полный `--apk`:** блокируется устаревшим `DT_NEEDED` allowlist (`libm.so` у `aotx64ec.so`) и upstream `x18` в Wine.
- **Ядро `16 KiB` и `G9`:** статические проверки пройдены, живой запуск на ядре `16 KiB` и финальный `G9` не выполнялись.

## `v0.1.0-alpha`

- Первичный публичный снимок `aotx64`: оффлайн Rust AOT-компилятор (`0` внешних крейтов), Stage 1A/1B dual-map W^X JIT, Wine ARM64EC мост, Vulkan Surface Bridge (`SGSR1`/`SGSR-HQ`/`NIS`/`Integer`), базовый лаунчер `w7_2a_launcher` и замеры `TSO13 + gpu_tld` (`TLD`: `13.54 FPS`, `p50 = 66.7 мс`; `Lushfoil`: `9.97 FPS`, `p50 = 100.0 мс`).
