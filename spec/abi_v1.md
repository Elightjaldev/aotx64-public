# ABI_VERSION = 1 — граница AOT / Stage 1 (заморожено)

Цель: Windows x86-64 PE32+ → Android ARM64. Стек проекта: Rust workspace, тонкий слой
C/ARM64-ASM в `runtime-core/native`, собственный лёгкий SSA-IR и прямой ARM64-эмиттер.
Позже возможен внешний PGO-оптимизатор; v1 от него не зависит. Типы определены в
`crates/abi-defs`, обязательны [INV-1..INV-8](invariants.md).

## Регистры в транслированном коде

| ARM64 | Назначение |
|---|---|
| `x0..x7` | `RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI` соответственно |
| `x8..x15` | `R8..R15` один к одному |
| `x16/x17` | scratch |
| `x18` | запрещён даже для чтения (INV-1) |
| `x19..x25` | временные значения, кеш, L1 |
| `x26` | `dispatch_table_ptr` |
| `x27` | `arena_base` (0 для x86-64) |
| `x28` | `ThreadContext*` |
| `x29` | `fp` |
| `x30` | `lr` |
| `sp` | нативный стек, выравнивание 16, не гостевой `RSP` |
| `v0..v15` | `XMM0..XMM15` один к одному |
| `v16..v31` | старшие половины `YMM` и SIMD scratch; нельзя затереть живую половину |

При вызовах C/Rust-хелперов сохраняются **все 128 бит** каждого `v0..v15`.
Обычная гарантия сохранения части регистра по AAPCS64 недостаточна.

`CfStyle` имеет `#[repr(u32)]`: `Add = 0`, `Sub = 1`, `Zero = 2`, `Dirty = 3`.
Поле `cf_style` хранит числовой код, а не Rust enum.

## Общий трамплин деоптимизации

`deopt_stage1_fn(ThreadContext* ctx, uint64_t guest_rip, uint32_t reason)`

Перед подготовкой аргументов трамплин сохраняет `x0..x15` в `spill_gpr`, `v0..v15`
в `spill_xmm` и состояние `NZCV` в `ThreadContext`. Флаги должны быть доступны в
гостевом представлении (`eflags_mat` с учётом `cf_style` и отложенных флагов);
отдельного слота сырого `NZCV` нет, `reserved0` и `padding0` для него не используются.
Затем трамплин переключает `sp` на выровненный `host_tramp_sp` и передаёт `ctx` из
`x28` в `x0`, `guest_rip` в `x1`, `reason` в `w2` для вызова `ctx->deopt_stage1_fn`.
`guest_rip` передаётся явно, а не извлекается из несуществующего поля контекста.

## ThreadContext

`#[repr(C, align(64))]`, размер `0x340` (832 байта), выравнивание 64 байта.
Адреса и указатели функций представлены как `u64`. Смещения в байтах от начала структуры.
`magic = 0x414F5458_43545831` (числовая метка `AOTXCTX1`), `abi_version = 1`.

| Смещение | Поле | Тип |
|---|---|---|
| `0x00` | `magic` | `u64` |
| `0x08` | `abi_version` | `u32` |
| `0x0C` | `cf_style` | `u32` |
| `0x10` | `gs_base` | `u64` |
| `0x18` | `fs_base` | `u64` |
| `0x20` | `l1_icache_ptr` | `u64` |
| `0x28` | `dispatch_slow_fn` | `u64` |
| `0x30` | `deopt_stage1_fn` | `u64` |
| `0x38` | `smc_epoch` | `u64` |
| `0x40` | `host_tramp_sp` | `u64` |
| `0x48` | `alt_stack_top` | `u64` |
| `0x50` | `rev_thunk_frames_ptr` | `u64` |
| `0x58` | `arena_base` | `u64` |
| `0x60` | `mxcsr` | `u32` |
| `0x64` | `df_flag` | `u32` |
| `0x68` | `eflags_mat` | `u32` |
| `0x6C` | `reserved0` | `u32` |
| `0x70` | `lazy_op` | `u64` |
| `0x78` | `lazy_lhs` | `u64` |
| `0x80` | `lazy_rhs` | `u64` |
| `0x88` | `lazy_res` | `u64` |
| `0x90` | `lazy_prev_cf` | `u64` |
| `0x98` | `pending_exc_ptr` | `u64` |
| `0xA0` | `pending_ctx_ptr` | `u64` |
| `0xA8` | `padding0` | `[u8; 24]` |
| `0xC0` | `spill_gpr` | `[u64; 16]` |
| `0x140` | `spill_xmm` | `[[u8; 16]; 16]` |
| `0x240` | `spill_ymm_hi` | `[[u8; 16]; 16]` |
