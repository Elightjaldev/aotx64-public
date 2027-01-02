# aotx64

**`aotx64`** — оффлайн AOT/гибридный **x86-64 → ARM64** транслятор и нативный **Android 15** лаунчер для запуска Windows DirectX 8–11 (PE32+ / экспериментально WoW64 PE32) игр на Snapdragon-устройствах **без root, PRoot и X11**.

Проект состоит из детерминированного Rust-компилятора (`0` внешних крейтов, полностью оффлайн-сборка), нативного Bionic-рантайма (`Stage 1A` интерпретатор + `Stage 1B` W^X JIT с `Disk Code Cache v3`) и Android-лаунчера с мостом Wine ARM64EC (`aotx64ec.dll` + `aotx64ec.so`), `DXVK 2.6.2`, Zero-Copy `AHardwareBuffer` Vulkan Surface Bridge со встроенными апскейлерами, аудио-мостом `winepulse.drv → AAudio 48 kHz`, `XInput` поверх SHM и игровым оверлеем **Winlator Ludashi HUD**.

---

## Что нового (после `v0.1.0-alpha`)

Полная хронология — в [`CHANGELOG.md`](CHANGELOG.md).

- **JIT и CPU (`TSO17-FAST`, `TSO18-ARCH`, `W14-PERF-JIT+OS`, `FIX-CORE-ABI`, `FIX-DCACHE`):**
  - **`Multiblock`** (`BIGBLOCK` + `FORWARD` в пределах 4 KiB-страницы, лимит `512` Б; исправлен `dfe_insn.start_pos` для UPX-подобного кода) и удержание `XMM` в циклах с проверкой `hoisted_emitted` и границ `loop_head_idx`.
  - **Нативный `CALLRET=2`** (`97.3–98.3%` hit rate на *Lushfoil* / раннем *The Long Dark*; `95.4–95.7%` в длинных 3D-сценах *TLD*), аппаратные **`FEAT_FlagM`/`FlagM2`** (по `AT_HWCAP`/`AT_HWCAP2`, с fallback) и peepholes (`DIV`/`IDIV`, `SHUFPS`/`SHUFPD`, `XOR r,r`).
  - **`PE Volatile Metadata`** (снято `1 524 769` — `1.52M` лишних TSO-барьеров в *Lushfoil*), управляемый `AOTX_STACK_TSO_OFF` + слияние `PUSH`/`POP` → `STP`/`LDP` (в `Strict` и `i386` принудительно выключен), скалярное переименование `SS`/`SD`, двухфазная компиляция `compile_lock` (`trylock`), `HotPage` SMC с `w62_jit_clear_hotpages` на unmap, нативный `PAUSE → YIELD`.
  - **`Disk Code Cache v3`** (`AOTX_DCACHE_FORMAT_VER=3`, настоящие ARM64-релокации `MOVZ`/`MOVK`, lock-free seqlock в обработчике `SIGSEGV`, строгий `W^X = 0` dual-map `memfd` RX на `VA >= 4 GiB`, квота `1 ГиБ` LRU, устойчивость к `-EROFS` на Android 15).
  - **OS/Wine буст:** **`ADPF` `APerformanceHint_setThreads`** + Android **`GameState`** (`MODE_GAMEPLAY_UNINTERRUPTIBLE`, разблокировка `policy7` до `2496 МГц`), **`WINEESYNC=1`** + `RLIMIT_NOFILE=32768`, `WINE_LARGE_ADDRESS_AWARE=1`.
- **Графика, транспорт, звук и ввод:**
  - Zero-Copy **`AHardwareBuffer`** (`staged = 0`) с отслеживанием in-flight `send_ahb` (`RS-SB-01`/`RS-SB-02`), общим пулом `pending[256]` (квота `16`/reader) и безопасным дренажем `sync_file` fence (`EC-09`).
  - Санитайзер неинициализированного padding в `VkDeviceCreateInfo` (`w8_1_win32u.h`), устранивший `VK_ERROR_FEATURE_NOT_PRESENT (-8)` на Qualcomm Adreno 810 (`0.800.36`).
  - Нативный **`winepulse.drv → AAudio 48 kHz`** (`0/0` xruns/underruns на замерах *TLD*) и **`XInput`** (`xinput1_3`/`1_4`/`9_1_0`) поверх SHM.
- **Игровой оверлей (`W15-HUD-LUDASHI`):**
  - Горизонтальная капсула в стиле **Winlator Ludashi** (`OFF` / `MINI` / `LUDASHI` / `PRO`) на чистом Android `Canvas` (0 зависимостей AndroidX/Material).
  - Спарклайн frametime на 60 кадров, `0` аллокаций в `onDraw()`, 64-битные счётчики `jlong` (`HUD64`, 13 метрик без усечения `INT32_MAX`), автоматическая раскладка **`HudLayoutSolver` (`HUDXY`)** с `0.0 dp` перекрытием контролов и выреза экрана (`108/108` + `4` XBOX-кейса), чтение реального `GPU %` на Adreno 810 через пару `gpubusy`.
- **Модульная совместимость (`W16-HODLL-PRO`):**
  - Поддержка сменного CPU-движка через **`HODLL64`** / реестр `Wow64\x86` (`compat_packs/cpu/` с односторонним проверенным импортом `enabled.sha256` и проверкой PE-заголовков через `PeMachine` в приватный `filesDir`, внешние DLL в APK не вшиваются) и автопрофили **`ExeAutoProfiles`**.

---

## Архитектура стека

```text
Android 15 (untrusted_app, без root / PRoot / X11)
┌────────────────────────────────────────────────────────────────────┐
│  android/w7_2a_launcher (Java, Canvas HUD Ludashi, Drawer, W16)    │
│    ├── HudLayoutSolver (HUDXY, 0 dp overlap) / ExeAutoProfiles     │
│    ├── GameState + ADPF setThreads (policy7 до 2496 МГц)           │
│    └── JNI (libaotx_launcher_jni.so, HUD64 jlong snapshot)         │
│         │                                                          │
│         ▼                                                          │
│  Vulkan Surface Bridge (libaotx_surface_bridge.so)                 │
│    ├── Zero-Copy AHardwareBuffer (staged=0, pending[256], fence)   │
│    └── Апскейлеры (GLSL → SPIR-V): Bilinear / SGSR1 / SGSR-HQ /    │
│                                    NIS / Integer                   │
└────────────────────────────────▲───────────────────────────────────┘
                                 │ SHM (видео / AAudio 48 kHz / XInput)
┌────────────────────────────────┴───────────────────────────────────┐
│  Bionic Wine (proton-11.0-3, WINEESYNC=1, RLIMIT_NOFILE=32768)     │
│    ├── 354 PE-модуля (212 x64/arm64 + 142 i386, 0 unresolved)      │
│    ├── winepulse.drv → AAudio, xinput1_{3,4}/9_1_0, patched win32u │
│    └── HODLL64 / Wow64\x86 (compat_packs/cpu, verified import)    │
│         │                                                          │
│         ▼                                                          │
│  ARM64EC Bridge (aotx64ec.dll ◄──► aotx64ec.so)                    │
│    ├── AOT RX-код (.aot / .aotmap v1.1 + .aot.hwcap)               │
│    ├── Disk Code Cache v3 (MOVZ/MOVK relocs, seqlock, 1 GiB LRU)   │
│    ├── Stage 1B JIT (Multiblock, CALLRET=2, FlagM/M2, VolMeta,     │
│    │                 2-bank memfd dual-map, W^X = 0)               │
│    └── Stage 1A Interpreter (точный fallback и восстановление)     │
│         │ ARM64EC native calls                                     │
│         ▼                                                          │
│  DXVK v2.6.2 (d3d8/9/10core/11.dll, dxgi.dll) ──► Adreno / Turnip  │
└────────────────────────────────────────────────────────────────────┘
```

- **Оффлайн AOT-часть (`crates/`):** разбирает PE32+, переводит x86-64 в SSA IR и генерирует детерминированные `.aot` с компактным `.aotmap` v1.1 и опциональным sidecar `.aot.hwcap`.
- **Stage 1B JIT (`crates/runtime-core/native/w6_2_jit.{c,h}`):** два ping-pong банка через `memfd_create` с раздельными отображениями `RW` и `RX`, синхронизация I-cache (`dc cvau → dsb ish → ic ivau → dsb ish → isb`), `Multiblock`, `CALLRET=2`, `PE Volatile Metadata`, двухфазный `compile_lock`, `HotPage` SMC и `Disk Code Cache v3` (`w7_1_platform.{c,h}`).
- **Wine/DXVK-мост (`w6_2_unixlib.c`, `w6_2_aotx64ec_dll.c`, `w8_1_win32u.{h,patch}`, `w8_2c_ntdll.patch`, `w9_*`, `w10_*`):** работает внутри `untrusted_app` без `W+X` страниц; `w8_1_win32u.h` очищает неинициализированный padding `VkDeviceCreateInfo` для Adreno 810.

---

## Ключевые инварианты

Замороженные контракты ABI v1 находятся в [`spec/`](spec/) ([`invariants.md`](spec/invariants.md), [`abi_v1.md`](spec/abi_v1.md), [`aotmap_v1.md`](spec/aotmap_v1.md), [`seh_v1.md`](spec/seh_v1.md)); локальный mock-контракт адаптера — в [`docs/hodll64_v1.md`](docs/hodll64_v1.md):

- **`W^X = 0` (`INV-5` / `INV-6`):** ни одного отображения `PROT_WRITE | PROT_EXEC` (`aotx_wx_count == 0`, `total_wx_count == 0`, `wine_total_wx_count == 0`); запись кода идёт только через dual-map `memfd`, а `Disk Code Cache v3` маппит RX строго на `VA >= 4 GiB`.
- **16 KiB-совместимость ELF и APK (`INV-7`):** все ARM64 `.so` собраны с `-Wl,-z,max-page-size=16384` (`PT_LOAD align >= 0x4000`, `41/41` `.so` в APK, `GNU_STACK = RW`); упаковка APK проходит `zipalign -c -P 16 4` и проверку подписи **APK Signature Scheme v3**.
- **Строгий Scalar TSO:** барьерный/атомарный порядок операций памяти (`LDAPUR*`/`STLUR*`/`LDAPR`/`STLR` для `--tso-mode lrcpc2`, `__atomic_*` и `dmb ish` для `LOCK`-операций и `MFENCE`/`LFENCE`/`SFENCE`). Послабления `AOTX_STACK_TSO_OFF` и `PE Volatile Metadata` разрешены только в `Game Fast` (в `Strict` и `i386` выключены принудительно).
- **Чистота регистров и TLS (`INV-1`):** `0` обращений к `x18`/`w18` (`-ffixed-x18`, гейт `G2`) и `0` вызовов `__emutls_get_address` во всём собственном коде и JIT (исключение: 17 upstream-инструкций ARM64EC TEB в бинарниках Wine, см. ограничения).
- **Единый источник ABI (`crates/abi-defs`):** layout `AotHeaderV1` (`0x100` B), `FnDirEntryV1` (`0x20` B), `ThreadContext` (`0x340` B) не дублируется между крейтами; верхние половины `YMM` живут в отдельном sidecar.
- **Замыкание PE-модулей:** `354` системных PE-модуля (`212` x64/ARM64: `207` Wine + `5` DXVK, и `142` x32/i386; `0` unresolved imports), `DXVK 2.6.2`.
- **Детерминизм (`INV-8`):** побайтово воспроизводимые `.aot`, `.aotmap` и `.aot.hwcap` при одинаковых входах (`G3`).

---

## Текущие результаты на устройстве и известные ограничения

Стенд: **Realme `RMX5051`** (Snapdragon 7s Gen 3 / Adreno 810, Qualcomm Vulkan `0.800.36`, Android 15, `untrusted_app`, без root/PRoot/X11, `W^X = 0/0`).

### *The Long Dark* (`960×540`, `Game Fast`, 3D-сцена меню *Locomotive Workshop*)

| Прогон | First present / 3D ready | HUD FPS (окно delta) | `p50` | `p99` | Adreno 810 (`gpubusy`) | `policy7` avg / max | `dcache` (`hits` / `load` / `saves`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Cold (`dc_cold`) | `48.2 s` / `148.8 s` | `31.54` (`15.29`, 401 кадр) | `9.97 мс` | `229.1 мс` | `48.1%` (пик `84%`) | `2229` / `2496 МГц` | `0` / `0` / `137` |
| Warm 1 (`dc_warm`) | `41.9 s` / `141.2 s` | `38.69` (`8.44`, 203 кадра) | `8.06 мс` | `217.2 мс` | `40.4%` (пик `74%`) | `803` / `1901 МГц` | `0` / `5` / `123` |
| Warm 2 (`dc_warm2`) | `48.1 s` / `138.4 s` | `30.76` (`13.43`, 356 кадров) | `13.06 мс` | `296.8 мс` | `47.8%` (пик `74%`) | `1213` / `1901 МГц` | `0` / `6` / `127` |

- Во всех трёх прогонах: **`AHB staged = 0`**, **`AAudio xruns/underruns = 0`**, **`W^X = 0/0`**, `thermal = 0 → 0`, `0` крашей, `callret2 = 95.4–95.7%` (`98.3%` на раннем прогоне `TLD`; `97.3%` на *Lushfoil*).
- Для справки, предыдущий базовый замер `TSO13 + gpu_tld` (3D-меню `IRON ROAD`, `SGSR-HQ`): `13.54 FPS`, `p50 = 66.7 мс`, `Adreno 810 = 88.2%` (до `gpu_tld`: `6.28 FPS` / `166.7 мс`).
- Причина разницы между `HUD FPS` (`30.8–38.7`, `p50 = 8–13 мс`) и `window delta` (`8.4–15.3 FPS`) — периодические спайки `p99` (`217–297 мс`) на загрузке и компиляции шейдеров.

### Проверенные наборы тестов (ПК + ARM64)

- **Rust workspace:** `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (`0` внешних крейтов).
- **Нативные/MRE/стресс-наборы (`FIX-PRE-DEVICE-ALL`):** **`33/33`** PASS под **`ASan+UBSan+LSan`** (`0` ошибок, `0` утечек) и **`33/33`** PASS под **`TSan`** (`0` ошибок; ARM64-пути `#ifdef __aarch64__` на x86-64 хосте отмечены как `SKIP`).
- **Чистые JVM-тесты лаунчера:** `W72cJvmTest` (`76` проверок), `W16JvmTest` (`118` проверок), `HudLudashiJvmTest` (`450` проверок, `108/108` `HUDXY` + `4` XBOX-кейса с `0.0 dp` перекрытием).
- **Кремний ARM64 (Cortex-A720, `RMX5051`):** `7/7` ARM64-объектов `w6_2_runner` / `aotx64ec.so` чисты по `G2` (`0` `x18`/`w18`, `41/41` `.so` в APK имеют `PT_LOAD >= 0x4000`, `W^X = 0`).

### Известные ограничения и задачи в работе

- **`Disk Code Cache v3` (`dcache_hits = 0` на живой игре):** на Android 15 кэш сохраняет и загружает модули (`123–137` сохранений, `5–6` загрузок, сокращая выход в 3D на **~7.7–10.4 с**), однако счётчик runtime `dcache_hits` в живой *The Long Dark* пока остаётся **`0`** — проблема находится в диагностике.
- **Спайки `p99` (`217–297 мс`) и A/B-прогоны:** требуется сглаживание фризов на загрузке/шейдерах и добег сравнительных A/B-замеров `Box64EC` (`W16-HODLL-PRO`) и полноценной 3D-сцены *Lushfoil* (на устройстве подтверждён только стартовый экран UE5 с `vol=1`, `1.52M` снятых барьеров).
- **32-битный WoW64 (*Mafia II* `M2`):** база `W10`/`W11` (`142` PE32 i386-модуля) присутствует, но полная игровая совместимость 32-битных DX9-тайтлов ещё в работе.
- **Этап `W15-ADRENO-GPU`:** `480p + RCAS` и сменные OEM-драйверы Turnip/Adreno ещё не завершены; `MET_F_GPU_FRAME_MS` в `HUD64` честно возвращает `-1.0f` (нет Vulkan timestamp queries).
- **Upstream Wine `x18` (`F-X18-01`):** 17 явных рукописных инструкций ARM64EC TEB (`16` в `libwine_unix_ntdll.so` + `1` в `libwine_preloader.so`) внутри бинарников Wine остаются; весь собственный код и JIT — `0` `x18`/`w18`.
- **Полная сборка `--apk` (не `--dev-apk`):** сейчас упирается в устаревший allowlist `DT_NEEDED` в `build_w7_2c_apk.sh` (`aotx64ec.so` требует `libm.so` для x87-математики) и в те же 17 upstream-инструкций `x18` в Wine.
- **Физическое ядро `16 KiB` и полная приёмка `G9`:** статическая совместимость `PT_LOAD=0x4000` / `zipalign -P 16` подтверждена, но запуск на физическом ядре с `host_page_size = 16384` и финальный `G9` не выполнялись.
- **Внепрофильные расширения x86:** `AVX-512`, `F16C`, `MOVBE`, `MMX`, `3DNow!`, `AES`/`SHA`/`PCLMUL`/`GFNI`, `SSE4a`, `ADX`, `FSGSBASE` и инструкции Ring-0 намеренно вне целевого DX11-профиля.
- **Игровые файлы, сторонние бинарники и ключи подписи:** коммерческие игровые данные, сторонние DLL (`box64ec.dll`, `wowbox64.dll`), локальные `*.keystore`/`*.jks`, дампы и временные артефакты (`target/`, `*.apk`, `*.log`, `*.pftrace`) никогда не хранятся в git.

---

## Структура репозитория

```text
.
├── Cargo.toml                     # Оффлайн Rust workspace (8 крейтов, 0 внешних зависимостей)
├── Cargo.lock
├── CHANGELOG.md                   # История ключевых изменений и подтверждённые ограничения
├── crates/
│   ├── abi-defs/                  # Замороженные layout ABI v1 (единственный источник истины)
│   ├── pe-parser/                 # Zero-panic парсер PE32+
│   ├── guest-ir/                  # Декодер x86-64 (GPR, SSE..SSE4.2, VEX/AVX2/FMA3/BMI) и SSA IR
│   ├── aot-compiler/              # Эмиттер ARM64, кодирование .aot/.aotmap v1.1 и hwcap_meta
│   ├── thunk-abi/                 # Win64 <-> AAPCS64 маршалинг, split IAT, COM vtables
│   ├── oracle-fuzz/               # Дифференциальный оракул и selftest-проверки
│   ├── cli/                       # CLI-компилятор и верификатор recomp-cli
│   └── runtime-core/
│       └── native/                # Нативный C/ASM рантайм, Stage 1B JIT, dcache v3, Vulkan bridge,
│                                  # AAudio, XInput, WoW64, шейдеры, патчи win32u/ntdll
│           ├── shaders/           # GLSL-шейдеры (fullscreen, bilinear, sgsr1, sgsr1_hq, nis, integer)
│           ├── w6_2_jit.{c,h}     # Stage 1B dual-map W^X JIT (Multiblock, CALLRET=2, FlagM, VolMeta)
│           ├── w6_2_unixlib.{c,h} # Unixlib-мост для Wine ARM64EC
│           ├── w6_2_aotx64ec_dll.c# ARM64EC PE-мост (aotx64ec.dll)
│           ├── w7_1_platform.{c,h}# Disk Code Cache v3, ADPF setThreads, hwcap, топология CPU
│           ├── w7_2a_ahb_sync.h   # sync_file протокол для AHardwareBuffer
│           ├── w7_2a_launcher_jni.c
│           ├── w7_2a_surface_bridge.c
│           ├── w7_2b_{audio,driver,input,metrics,upscaler}.{c,h}
│           ├── w8_1_win32u.{h,patch,sh}
│           ├── w8_2c_ntdll.{patch,sh}
│           ├── w9_{audio_aaudio,mmdev,pad_unix,xinput}.{c,h}, w9_input_shm.h, w9_wine.py
│           ├── w10_*.{c,h,def,py,sh} # WoW64 i386 / x87 / prefix / VA >= 4 GiB
│           ├── w11_{dxvk.sha256,layers.txt,stage.sh}
│           ├── build_w6_2_runner.sh
│           ├── build_w7_2c_apk.sh
│           └── build_w8_2b_apk.sh
├── android/
│   └── w7_2a_launcher/            # Android 15 лаунчер (Java, Ludashi HUD, W16 HODLL, JVM-тесты)
├── spec/                          # Замороженные контракты ABI, инвариантов, .aotmap, SEH
├── scripts/gates/                 # Автоматические гейты G0–G9 и run_all.sh
├── tests/                         # Фикстуры PE/ASM, golden-эталоны и MRE-тесты (tests/mre/)
├── docs/                          # Технические заметки (hodll64_v1.md)
└── tasks/                         # Манифесты задач и машиночитаемые отчёты (active/done/reports)
```

---

## Сборка с нуля

### Требования

- **Linux x86_64** (тестировалось на Ubuntu/Arch).
- **Rust toolchain** (`rustc` + `cargo`, проверено на `1.100.1`; внешние крейты не нужны, сборка с `--offline --locked`).
- **Android NDK `26.3.11579264`** (`ANDROID_NDK_HOME` или `$HOME/Android/Sdk/ndk/26.3.11579264`).
- **Android SDK** (`ANDROID_HOME` или `$HOME/Android/Sdk`):
  - `platforms/android-35`
  - `build-tools/35.0.0` (или `34.0.0`: `aapt2`, `d8`, `zipalign`, `apksigner`).
- **JDK 11+** (`javac`, `java`, `keytool`; проверено на OpenJDK 21). **Gradle не требуется** — APK собирается напрямую через `aapt2` + `javac` + `d8` + `zipalign` + `apksigner`.
- **Clang** (хостовый компилятор для `ASan`/`TSan` тестов), **Python 3**, **`glslc`** (или `glslangValidator`), **`zstd`**.
- **Пребилды Wine/DXVK и `llvm-mingw`** (тяжёлые бинарные зависимости > 100 МБ вынесены из git в архив релиза `aotx64-prebuilt-deps-arm64.tar.zst`, `109 МБ`):
  - пропатченный `wine` (`proton-11.0-3-20261226`, коммит `c5be294eb42e7c97641c56e7f7f9b87a7c49d314`) с `win32u.so` и `ntdll.so`;
  - `dxvk` (`v2.6.2`, коммит `9d6f54a1ade20d1d27dd421024717a636f3d8c68`): `d3d11.dll`, `dxgi.dll`;
  - `libandroid-shmem` (коммит `7f0bd7e25dbdd146265aff7c6a890029e374622d`);
  - `llvm-mingw-20261215-ucrt-ubuntu-22.04-x86_64.tar.xz` (для сборки `aotx64ec.dll`).
  - Также при отсутствии готового `target/w52c/dx11_window_probe.exe` потребуются `lld-link` и заголовки MinGW (`d3d11.h` через `AOTX_WIN_HEADERS`, `/usr/lib/zig/libc/include/any-windows-any` или `/usr/x86_64-w64-mingw32/include`).

### 1. Распаковка пребилдов из GitHub Release

Скачайте `aotx64-prebuilt-deps-arm64.tar.zst` и `SHA256SUMS.txt` со страницы релиза `v0.1.0-alpha`, проверьте контрольную сумму и распакуйте:

```bash
sha256sum -c --ignore-missing SHA256SUMS.txt

mkdir -p "$HOME/aotx64_staging/deps"
tar --zstd -xf aotx64-prebuilt-deps-arm64.tar.zst -C "$HOME/aotx64_staging/deps"

export AOTX_W62_STAGING_DIR="$HOME/aotx64_staging/deps/aotx64-prebuilt-deps-arm64"

# Распаковка llvm-mingw для сборки ARM64EC PE-моста aotx64ec.dll
mkdir -p "$AOTX_W62_STAGING_DIR/toolchain/llvm-mingw"
tar -xf "$AOTX_W62_STAGING_DIR/llvm-mingw-20261215-ucrt-ubuntu-22.04-x86_64.tar.xz" \
  -C "$AOTX_W62_STAGING_DIR/toolchain/llvm-mingw" --strip-components=1
```

Скрипт `build_w7_2c_apk.sh` автоматически сверяет `contents.sha256` и `patches.sha256` (`w8_1_win32u.h`, `w8_1_win32u.patch`, `w8_2c_ntdll.patch`), чтобы пребилды не расходились с патчами в репозитории.

### 2. Сборка dev APK (режим `--dev-apk`)

```bash
export ANDROID_HOME="$HOME/Android/Sdk"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/26.3.11579264"

# Сборка dev APK (использует распакованный AOTX_W62_STAGING_DIR)
bash crates/runtime-core/native/build_w8_2b_apk.sh --dev-apk
```

Готовый подписанный debug-APK появится по пути:
`target/w82b/aotx64-launcher-debug.apk` (выравнивание `zipalign -c -P 16 4` и проверка `apksigner verify --verbose` выполняются автоматически).

> **Примечание:** полный режим `--apk` (без `--dev-apk`) предназначен для пересборки `win32u.so`/`ntdll.so` из настроенного дерева исходников Wine в `$AOTX_W62_STAGING_DIR/src/wine` и запуска полного аудита PE-замыкания и гейта `G2`. Сейчас он останавливается на устаревшем allowlist `DT_NEEDED` (`libm.so`) и upstream-инструкциях `x18` в Wine.

### 3. Сборка CLI и оффлайн-тесты Rust

```bash
CARGO_NET_OFFLINE=true cargo fmt --all -- --check
CARGO_NET_OFFLINE=true cargo clippy --workspace --all-targets -- -D warnings
CARGO_NET_OFFLINE=true cargo test --workspace --offline --locked
CARGO_NET_OFFLINE=true cargo build --offline --locked --bin recomp-cli
```

---

## Установка и запуск на Android 15

### Вариант А: готовый APK из GitHub Releases

1. Скачайте `aotx64-v0.1.0-alpha-arm64-debug.apk` и `SHA256SUMS.txt` из релиза `v0.1.0-alpha`.
2. Проверьте контрольную сумму:
   ```bash
   sha256sum -c --ignore-missing SHA256SUMS.txt
   ```
3. Установите на устройство Android 15 ARM64:
   ```bash
   adb install -r --no-incremental aotx64-v0.1.0-alpha-arm64-debug.apk
   ```
4. При первом запуске выдайте разрешение на доступ ко всем файлам (`MANAGE_EXTERNAL_STORAGE` — единственное разрешение в манифесте) для чтения каталога игр `/storage/emulated/0/games`.

### Вариант Б: проверка на хосте (`ASan`/`UBSan`/`LSan`, `TSan`, JVM)

```bash
bash crates/runtime-core/native/build_w8_2b_apk.sh --host-asan
bash crates/runtime-core/native/build_w8_2b_apk.sh --host-tsan
bash crates/runtime-core/native/build_w8_2b_apk.sh --jvm-tests
ASAN_OPTIONS=detect_leaks=1 bash tests/mre/w8-2c.sh
```

Дополнительные проверки нативных подсистем и детерминизма:

```bash
bash crates/runtime-core/native/build_w6_2_runner.sh --host-asan
bash crates/runtime-core/native/build_w6_2_runner.sh --host-tsan
bash scripts/gates/g2_abi_audit.sh --self-test --require-scan
bash scripts/gates/g3_determinism.sh
```
