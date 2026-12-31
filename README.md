# aotx64

**`aotx64`** — оффлайн AOT/гибридный **x86-64 → ARM64** транслятор и нативный **Android 15** лаунчер для запуска Windows DirectX 11 (PE32+) игр на Snapdragon-устройствах **без root, PRoot и X11**.

Проект состоит из детерминированного Rust-компилятора (`0` внешних крейтов, полностью оффлайн-сборка), нативного Bionic-рантайма (`Stage 1A` интерпретатор + `Stage 1B` W^X JIT) и Android-лаунчера с мостом Wine ARM64EC (`aotx64ec.dll` + `aotx64ec.so`), `dxvk-arm64x` и Vulkan Surface Bridge со встроенными апскейлерами.

---

## Архитектура стека

```text
Android 15 (untrusted_app, без root / PRoot / X11)
┌────────────────────────────────────────────────────────────────────┐
│  android/w7_2a_launcher (Java, SurfaceView, HUD, In-Game Drawer)   │
│         │ JNI (libaotx_launcher_jni.so)                            │
│         ▼                                                          │
│  Vulkan Surface Bridge (libaotx_surface_bridge.so)                 │
│    ├── AImageReader / ANativeWindow (RGBA8 UNORM, FIFO / MAILBOX)  │
│    └── Апскейлеры (GLSL → SPIR-V): Bilinear / SGSR1 / SGSR-HQ /    │
│                                    NIS / Integer                   │
└────────────────────────────────▲───────────────────────────────────┘
                                 │ SHM / WSI
┌────────────────────────────────┴───────────────────────────────────┐
│  Bionic Wine (proton-11.0-3, patched win32u.so + ntdll.so)         │
│         │                                                          │
│         ▼                                                          │
│  ARM64EC HODLL64 Bridge (aotx64ec.dll ◄──► aotx64ec.so)            │
│    ├── AOT RX-код (.aot / .aotmap v1.1 + .aot.hwcap)               │
│    ├── Stage 1B JIT (2-bank ping-pong memfd dual-map, W^X = 0)     │
│    └── Stage 1A Interpreter (точный fallback и восстановление)     │
│         │ ARM64EC native calls                                     │
│         ▼                                                          │
│  DXVK v2.6.2 (d3d11.dll / dxgi.dll) ──► Adreno / Turnip Vulkan ICD │
└────────────────────────────────────────────────────────────────────┘
```

- **Оффлайн AOT-часть (`crates/`):** разбирает PE32+, переводит x86-64 в SSA IR и генерирует детерминированные `.aot` с компактным `.aotmap` v1.1 и опциональным sidecar `.aot.hwcap`.
- **Stage 1B JIT (`crates/runtime-core/native/w6_2_jit.{c,h}`):** два ping-pong банка через `memfd_create` с раздельными отображениями `RW` и `RX`, синхронизация I-cache (`dc cvau → dsb ish → ic ivau → dsb ish → isb`), L1-кэш на поток, проверка SMC-хэшей и точный recovery при `SIGSEGV`/`SIGBUS`.
- **Wine/DXVK-мост (`w6_2_unixlib.c`, `w6_2_aotx64ec_dll.c`, `w8_1_win32u.patch`, `w8_2c_ntdll.patch`):** работает внутри `untrusted_app` с изоляцией процессов и без `W+X` страниц в коде проекта и в Wine-рантайме.

---

## Ключевые инварианты

Замороженные контракты ABI v1 находятся в [`spec/`](spec/) ([`invariants.md`](spec/invariants.md), [`abi_v1.md`](spec/abi_v1.md), [`aotmap_v1.md`](spec/aotmap_v1.md), [`seh_v1.md`](spec/seh_v1.md)):

- **`W^X = 0` (`INV-5` / `INV-6`):** ни одного отображения `PROT_WRITE | PROT_EXEC` (`aotx_wx_count == 0`, `total_wx_count == 0`, `wine_total_wx_count == 0`); запись кода идёт только через dual-map `memfd`.
- **16 KiB-совместимость ELF и APK (`INV-7`):** все ARM64 `.so` собраны с `-Wl,-z,max-page-size=16384` (`PT_LOAD align = 0x4000`, `GNU_STACK = RW`, `NEEDED <= libc.so, libdl.so`); упаковка APK проходит `zipalign -c -P 16 4` и проверку подписи **APK Signature Scheme v3**.
- **Строгий Scalar TSO:** барьерный/атомарный порядок операций памяти (`LDAPUR*`/`STLUR*`/`LDAPR`/`STLR` для `--tso-mode lrcpc2`, `__atomic_*` и `dmb ish` для `LOCK`-операций и `MFENCE`/`LFENCE`/`SFENCE` в рантайме).
- **Чистота регистров и TLS (`INV-1`):** `0` обращений к `x18`/`w18` (`-ffixed-x18`, проверка гейтом `G2`) и `0` вызовов `__emutls_get_address` в нашем нативном коде и объектах.
- **Единый источник ABI (`crates/abi-defs`):** layout `AotHeaderV1` (`0x100` B), `FnDirEntryV1` (`0x20` B), `ThreadContext` (`0x340` B) не дублируется между крейтами; верхние половины `YMM` живут в отдельном sidecar.
- **Детерминизм (`INV-8`):** побайтово воспроизводимые `.aot`, `.aotmap` и `.aot.hwcap` при одинаковых входах (`G3`).

---

## Подтверждённые результаты (`RMX5051`, `TSO13 + gpu_tld`)

Стенд: **Realme `RMX5051`** (Snapdragon 7s Gen 3 / Adreno 810, Qualcomm Vulkan `0.800.36`, Android 15, `untrusted_app`, без root/PRoot/X11, `W^X = 0`).

| Игра / сцена | Разрешение и апскейлер | FPS | `p50` | Загрузка Adreno 810 |
|---|---|---:|---:|---:|
| **The Long Dark** (3D-меню `IRON ROAD`) | `960×540 → SGSR-HQ` | **`13,54`** | **`66,7 мс`** | **`88,2%`** |
| **Lushfoil Photography Sim** (меню UE5) | `960×540 → SGSR-HQ` | **`9,97`** | **`100,0 мс`** | **`44,8%`** |

### Дополнительные проверенные метрики

- Для **The Long Dark** (`target/gpu_tld/gpu_tld.result.json`, APK SHA-256 `db82e24eb08f3c047b9bf42000ea6d5cee5eeff3cf137a28762abff80d712fae`): устойчивое 60-секундное окно (`812` кадров, `0` пауз в окне), `p99 = 100,1 мс`, `max = 133,4 мс`, `RSS = 810,8 МБ`, `max_wx = [0, 0]`, `avc_denial_count = 0`, против baseline `6,28 FPS` / `p50 = 166,7 мс` / `Adreno 810 = 98,0%` до оптимизаций `gpu_tld`.
- Проверки сборки и тестов: `cargo test --workspace --offline --locked`, хостовые `ASan/UBSan/LSan` и `TSan` (`build_w8_2b_apk.sh --host-asan/--host-tsan`), чистые JVM-тесты лаунчера (`--jvm-tests`), `MRE tests/mre/w8-2c.sh`, `G1`, `G3`, `G4`, `G5`, `G6`, `G8`.
- Полная приёмка гейтом `G9` и физический запуск на ядре с размером страницы `16 KiB` пока не выполнялись (на тестовом устройстве `host_page_size = 4096`; совместимость `LOAD=0x4000` и `zipalign -P 16` проверяется статически).

---

## Структура репозитория

```text
.
├── Cargo.toml                     # Оффлайн Rust workspace (8 крейтов, 0 внешних зависимостей)
├── Cargo.lock
├── crates/
│   ├── abi-defs/                  # Замороженные layout ABI v1 (единственный источник истины)
│   ├── pe-parser/                 # Zero-panic парсер PE32+
│   ├── guest-ir/                  # Декодер x86-64 (GPR, SSE..SSE4.2, VEX/AVX2/FMA3/BMI) и SSA IR
│   ├── aot-compiler/              # Эмиттер ARM64, кодирование .aot/.aotmap v1.1 и hwcap_meta
│   ├── thunk-abi/                 # Win64 <-> AAPCS64 маршалинг, split IAT, COM vtables
│   ├── oracle-fuzz/               # Дифференциальный оракул и selftest-проверки
│   ├── cli/                       # CLI-компилятор и верификатор recomp-cli
│   └── runtime-core/
│       └── native/                # Нативный C/ASM рантайм, Stage 1B JIT, Vulkan bridge, шейдеры,
│                                  # патчи win32u/ntdll и скрипты сборки APK
│           ├── shaders/           # GLSL-шейдеры (fullscreen, bilinear, sgsr1, sgsr1_hq, nis, integer)
│           ├── w6_2_jit.{c,h}     # Stage 1B 2-bank dual-map W^X JIT
│           ├── w6_2_unixlib.{c,h} # Unixlib-мост для Wine ARM64EC
│           ├── w6_2_aotx64ec_dll.c# ARM64EC PE-мост (aotx64ec.dll)
│           ├── w7_2a_launcher_jni.c
│           ├── w7_2a_surface_bridge.c
│           ├── w7_2b_{audio,driver,input,metrics,upscaler}.{c,h}
│           ├── w8_1_win32u.{h,patch,sh}
│           ├── w8_2c_ntdll.{patch,sh}
│           ├── build_w6_2_runner.sh
│           ├── build_w7_2c_apk.sh
│           └── build_w8_2b_apk.sh
├── android/
│   └── w7_2a_launcher/            # Android 15 лаунчер (Java, AndroidManifest.xml, JVM-тесты)
├── spec/                          # Замороженные контракты ABI, инвариантов, .aotmap, SEH
├── scripts/gates/                 # Автоматические гейты G0–G9 и run_all.sh
├── tests/                         # Фикстуры PE/ASM, golden-эталоны и MRE-тесты (вкл. w8-2c.sh)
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

> **Примечание:** полный режим `--apk` (без `--dev-apk`) предназначен для пересборки `win32u.so`/`ntdll.so` из настроенного дерева исходников Wine в `$AOTX_W62_STAGING_DIR/src/wine` и запуска полного аудита PE-замыкания и гейта `G2`. В архив `aotx64-prebuilt-deps-arm64.tar.zst` входят уже пропатченные бинарные модули Wine/DXVK, поэтому для сборки с архивом используется `--dev-apk`.

### 3. Сборка CLI и оффлайн-тесты Rust

```bash
CARGO_NET_OFFLINE=true cargo fmt --all -- --check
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

---

## Известные ограничения (`v0.1.0-alpha`)

- **Звук (AAudio):** сквозной вывод игрового звука через `AAudio` пока не доведён (драйверы `winealsa.drv`/`winepulse.drv` не собраны в базовом бандле; self-test SHM/AAudio присутствует, но живой звук из игр не подключён).
- **Геймпад (XInput):** полноценная привязка физического XInput-геймпада для игр пока не реализована.
- **Физическое ядро `16 KiB`:** подтверждена статическая совместимость (`PT_LOAD=0x4000`, `zipalign -P 16`), но запуск на физическом устройстве с `4 KiB`-отличным ядром ещё не проводился.
- **Внепрофильные расширения x86:** `AVX-512`, `F16C`, `MOVBE`, `x87`, `MMX`, `3DNow!`, `AES`/`SHA`/`PCLMUL`/`GFNI`, `SSE4a`, `ADX`, `FSGSBASE` и системные инструкции Ring-0 намеренно вне целевого DX11-профиля.
- **Игровые файлы и ключи подписи:** коммерческие игровые данные, локальные `*.keystore` / `*.jks`, дампы и временные артефакты (`target/`, `*.apk`, `*.pftrace`) никогда не хранятся в git.
