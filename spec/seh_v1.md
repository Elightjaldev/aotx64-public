# SEH / VEH и реконструкция состояния — ABI_VERSION = 1 (W3-0)

Контракт обработки синхронных сбоев, точной реконструкции `GuestState` из `ucontext_t` + `.aotmap`
и доставки Windows VEH/SEH (включая раскрутку через `reverse thunk`). Опирается на
[invariants.md](invariants.md), [abi_v1.md](abi_v1.md) и [aotmap_v1.md](aotmap_v1.md).

## 1. Классификация синхронных сбоев

| Источник на ARM64 / в AOT | Код Windows NTSTATUS | Параметры `ExceptionInformation` |
|---|---|---|
| `SIGSEGV` / `SIGBUS` (чтение, `ESR_EL1.WnR=0`, или `TrapKind::Load/StackRead/CallTarget`) | `0xC0000005` (`STATUS_ACCESS_VIOLATION`) | `[0] = 0` (read), `[1] = fault_va` (`si_addr`) |
| `SIGSEGV` / `SIGBUS` (запись, `ESR_EL1.WnR=1`, или `TrapKind::Store/Rmw/StackWrite`) | `0xC0000005` (`STATUS_ACCESS_VIOLATION`) | `[0] = 1` (write), `[1] = fault_va` (`si_addr`) |
| `SIGSEGV` при попытке исполнения NX-страницы (`ESR_EL1.EC = 0x20` Inst Abort) | `0xC0000005` (`STATUS_ACCESS_VIOLATION`) | `[0] = 8` (DEP/execute), `[1] = fault_va` |
| Софт-трап `AlignFault` (reason `4`) / невыровненный SSE | `0x80000002` (`STATUS_DATATYPE_MISALIGNMENT`) | `NumberParameters = 0` |
| Софт-трап `DivZero` (reason `5`) | `0xC0000094` (`STATUS_INTEGER_DIVIDE_BY_ZERO`) | `NumberParameters = 0` |
| Софт-трап `DivOverflow` (reason `6`) | `0xC0000095` (`STATUS_INTEGER_OVERFLOW`) | `NumberParameters = 0` |
| `UnsupportedOpcode` / `UD2` / `InvalidMxcsr` (reason `1`) | `0xC000001D` (`STATUS_ILLEGAL_INSTRUCTION`) | `NumberParameters = 0` |
| `GsBaseNull` (reason `7`, `ctx->gs_base == 0`) | `0xC0000005` (`STATUS_ACCESS_VIOLATION`) | `[0] = 0/1`, `[1] = x24` (`base + index*scale + disp`) |

`ESR_EL1` извлекается из `ucontext_t.uc_mcontext.__reserved` по записи `ESR_MAGIC` (уже проверено в `rt_sig.c`);
при отсутствии `ESR_MAGIC` тип доступа определяется по `safepoint.kind_and_flags` (`Load/StackRead/CallTarget` (`0/3/5`) → `0`, `Store/Rmw/StackWrite` (`1/2/4`) → `1`).

## 2. Конвейер реконструкции `GuestState` в обработчике сигнала

Обработчик `SIGSEGV`/`SIGBUS` регистрируется с `SA_SIGINFO | SA_ONSTACK` на выделенном `sigaltstack`
(`ctx->alt_stack_top`, offset `0x48`). **Внутри signal handler запрещены:** `malloc`/`free`, мьютексы,
stdio/логирование, `longjmp` и прямой вызов гостевых обработчиков.

Пошаговый алгоритм (только async-signal-safe операции):

1. **Проверка принадлежности PC:** проверить `uc_mcontext.pc` на попадание в RX-маппинг `.aot`
   (`[rx_base, rx_base + aot_code_size)`). Если PC вне `.aot` или `si_code <= 0` — делегировать
   предыдущему обработчику / аварийно завершить процесс (не маскировать баги хоста).
2. **Поиск функции и safepoint:**
   - бинарный поиск по `FnDirEntryV1.arm64_start_off` для `rel_off = pc - rx_base`;
   - декодирование потока `safepoint_pool` функции до точного совпадения `pc_word_off == (rel_off - arm64_start_off) / 4`;
   - если точной записи нет — **fail-fast** в Stage 1 abort (диагностика `UNMAPPED_PC`, без тихой порчи `GuestState`).
3. **Восстановление `RIP`, `GPR[0..15]`, `XMM[0..15]`, `MXCSR` (`INV-3`, `INV-4`):**
   - `RIP = guest_image_base + entry.guest_start_rva + guest_rip_delta`;
   - извлечь `x0..x30` и `sp` из `uc_mcontext.regs[]`/`sp`, `v0..v31`, `fpcr`, `fpsr` из записи `FPSIMD_MAGIC` в `__reserved`;
   - применить `state_desc_id` из `loc_pool` (33 слота, разрешая цепочку `PATCH_PREV`):
     - `IN_REG(r)` → `regs[r]` (для `0..=30`, `r != 18`) или `vregs[r - 32]` (для `32..=63`);
     - `SPILL_HOST_SP(off)` → `*(uc_mcontext.sp + off)`;
     - `SPILL_CTX(off)` → `*(ctx + off)` (где `ctx = uc_mcontext.regs[28]`);
     - `CONST_IMM(v)` → `v`; `AFFINE_REG_IMM(r, d)` → `regs[r] + d`;
   - `MXCSR` и округление `FPCR.RMode`:
     - на memory-трапах до `fp_begin()` (`MSR FPSR, xzr`, см. `crates/aot-compiler/src/sse.rs:116-140,246`) авторитетным
       является слот 32 (`ctx->mxcsr`, `0x60`): **подмешивать `FPSR` запрещено**, чтобы не занести устаревшие
       хостовые флаги в гостевой `MXCSR`; слияние sticky-битов `FPSR` (`IOC,DZC,OFC,UFC,IXC` → `IE,ZE,OE,UE,PE`
       по `W1-3`) допустимо **только** для safepoint-ов внутри активного FP-участка после `fp_begin()`;
     - двунаправленная перестановка битов округления `RD`/`RU` между ARM64 `FPCR.RMode[23:22]` (`00=RN, 01=RU, 10=RD, 11=RZ`)
       и x86 `MXCSR.RC[14:13]` (`00=RN, 01=RD, 10=RU, 11=RZ`, см. `sse.rs:241-244`):
       `rmode = (((mxcsr >> 13) & 1) << 1) | ((mxcsr >> 14) & 1)` (`MXCSR → FPCR[23:22]`) и
       `rc = (((fpcr >> 22) & 1) << 1) | ((fpcr >> 23) & 1)` (`FPCR → MXCSR[14:13]`);
     - нетронутые старшие половины `XMM0..XMM15` сохраняются полностью (128 бит).
4. **Точная реконструкция `EFLAGS` по `flags_pool`:**
   - `MATERIALIZED` (`0`): прочитать `ctx->eflags_mat` (`0x68`) (или регистр из `MATERIALIZED_REG` в v1.1);
   - `NZCV_ONLY` (`1`): извлечь `N, Z, C, V` из `uc_mcontext.pstate[31:28]`:
     `SF = N`, `ZF = Z`, `OF = V`, `CF = (cf_style == Sub) ? !C : (cf_style == Zero) ? 0 : C`;
     `PF`/`AF` не гарантируются `NZCV_ONLY` — компилятор эмитирует `NZCV_ONLY` только когда `PF`/`AF` мертвы;
   - `LAZY_TUPLE` (`2`): вычислить `CF, PF, AF, ZF, SF, OF` из `(lazy_op, lazy_lhs, lazy_rhs, lazy_res, lazy_prev_cf)` (`0x70..0x97`) с учётом `cf_style`;
   - всегда подмешать `DF` (`bit 10`) из `ctx->df_flag` (`0x64`) и фиксированный бит `1` (`0x0002`):
     для `ctx->eflags_mat` маска `(& 0x00000CD5) | 0x0002` (`CF|PF|AF|ZF|SF|DF|OF` + bit 1); при формировании Windows `CONTEXT.EFlags` также выставляется `IF` (`0x0200` → `| 0x0202`).
5. **Безопасный выход из сигнала (trampoline redirect):**
   - записать сформированные `EXCEPTION_RECORD` и `CONTEXT` в предвыделённые слоты `ctx->pending_exc_ptr` (`0x98`) и
     `ctx->pending_ctx_ptr` (`0xA0`), а снимок регистров — в `ctx->spill_gpr`/`ctx->spill_xmm`/`ctx->eflags_mat`;
   - **до подмены `uc_mcontext`** сохранить в предвыделённый блок продолжения (рядом с `pending_ctx_ptr`) сбойный
     нативный кадр `(fault_arm64_pc, fault_native_sp, x23, x29, x30, x26, x27, x28, fpcr, fpsr)` и live-временные регистры
     при необходимости точного продолжения инструкции;
   - подменить в `uc_mcontext`: `sp = ctx->host_tramp_sp` (`0x40`, выровнен на 16, `INV-2`), `regs[0] = ctx`,
     `pc = &aotx_seh_safe_trampoline`, и **нормально вернуться из signal handler** (`rt_sigreturn`).
   - Вся тяжёлая диспетчеризация VEH/SEH и вызов гостевых обработчиков выполняются уже вне signal context на обычном нативном стеке `host_tramp_sp`.

## 3. Доставка исключений: VEH → табличный SEH (`.pdata`/`.xdata`)

Порядок диспетчеризации внутри `aotx_seh_safe_trampoline`:

1. **Построение Windows-структур (x64):**
   - `EXCEPTION_RECORD` (152 Б): `ExceptionCode`, `ExceptionFlags`, `ExceptionRecord`, `ExceptionAddress = guest_rip`, `NumberParameters`, `ExceptionInformation[0..1]`;
   - `CONTEXT` (x64, **1232 Б (`0x4D0`), выравнивание 16 Б**): `ContextFlags = CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT`, `MxCsr`, `EFlags`, `Rax..R15`, `Rip`, `Xmm0..Xmm15`;
   - `DISPATCHER_CONTEXT` (для SEH): `ControlPc`, `ImageBase`, `FunctionEntry` (`RUNTIME_FUNCTION*`), `EstablisherFrame`, `TargetIp`, `ContextRecord`, `LanguageHandler`, `HandlerData`, `HistoryTable`, `ScopeIndex`.
2. **Фаза 1 — VEH (Vectored Exception Handlers):**
   - последовательный вызов зарегистрированных гостевых VEH-коллбэков через `reverse thunk` (`cb(EXCEPTION_POINTERS*)`);
   - возврат `EXCEPTION_CONTINUE_EXECUTION` (`-1` / `0xFFFFFFFF`): перенести модифицированный `CONTEXT` обратно в
     `ctx->spill_gpr`/`spill_xmm`/`eflags_mat`/`df_flag`/`mxcsr` (синхронизируя `FPCR.RMode` через swap `RD`/`RU`),
     и выбрать ветку продолжения (без `x18`, `INV-1`, `INV-2`):
     - **`CONTEXT.Rip == fault_guest_rip`** (продолжение прерванной инструкции, например после `PAGE_GUARD`): восстановить
       сохранённый сбойный нативный кадр `(sp, x23, x29, x30, x26, x27, x28)`, загрузить обновлённые `GPR`/`XMM`/`EFLAGS`/`MXCSR`
       (и `pstate.NZCV` при `NZCV_ONLY`) и вернуть управление **напрямую на `fault_arm64_pc`** (минуя L1, так как L1 индексирует только входы функций);
     - **`CONTEXT.Rip != fault_guest_rip`** (перенаправление обработчиком): перестроить/раскрутить нативный `sp` до кадра,
       соответствующего `CONTEXT.Rsp` (по `unwind_pool`, с `x23 = *(uint64_t *)CONTEXT.Rsp`, без утечки брошенных `ENTER`-кадров);
       если `CONTEXT.Rip` — известный вход функции в `FnDirEntryV1`, перейти через L1/диспетчер; если `CONTEXT.Rip` указывает
       внутрь функции (mid-function цель), передать управление в Stage 1 fallback;
   - возврат `EXCEPTION_CONTINUE_SEARCH` (`0`): перейти к следующему VEH, затем к SEH.
3. **Фаза 2 — Табличный SEH (`.pdata` / `.xdata`):**
   - бинарный поиск `RUNTIME_FUNCTION` по `ControlPc - ImageBase` (контракт `crates/pe-parser/src/pdata.rs`: `UNWIND_INFO` версий `1|2`, флаги `EHANDLER=1`, `UHANDLER=2`, `CHAININFO=4`, жёсткий лимит глубины цепочки `<= 16`, детектор циклов);
   - виртуальная раскрутка гостевого кадра (`UWOP_PUSH_NONVOL`, `UWOP_ALLOC_LARGE/SMALL`, `UWOP_SET_FPREG`, `UWOP_SAVE_NONVOL/XMM128`, пролог/эпилог) для вычисления `EstablisherFrame` и восстановления `CONTEXT` вызывающего кадра;
   - если `EHANDLER` задан — вызов `LanguageHandler(exc_rec, establisher_frame, ctx_rec, disp_ctx)` через `reverse thunk`:
     - `ExceptionContinueExecution` (`0`): восстановить `CONTEXT` и продолжить исполнение по тем же двум веткам (`CONTEXT.Rip ==` vs `!= fault_guest_rip`), что и для VEH;
     - `ExceptionContinueSearch` (`1`): продолжить раскрутку к следующему гостевому кадру;
     - `ExceptionCollidedUnwind` (`3`): перечитать `disp_ctx` и продолжить раскрутку.
   - При переходе к обработчику (`__except` / `EXCEPTION_EXECUTE_HANDLER`) вызывается `RtlUnwindEx` (фаза 2 раскрутки): проход от места сбоя до `TargetFrame` с флагом `EXCEPTION_UNWINDING (0x2)`, вызовом всех `UHANDLER` (`__finally` termination handlers) по пути, затем установка `CONTEXT.Rip = TargetIp`, `CONTEXT.Rax = ReturnValue` и переход в `.aot`.
4. **Фаза 3 — Unhandled:** если ни VEH, ни SEH не обработали сбой, фиксируется `exit_code = ExceptionCode` и выполняется контролируемый выход на хост.

## 4. Раскрутка через `reverse thunk` (`ctx->rev_thunk_frames_ptr`, offset `0x50`)

При вложенном вызове `guest A → native thunk → reverse thunk → guest B` указатель `ctx->rev_thunk_frames_ptr`
адресует 16-байтный заголовок стека (`+0x00 depth: u32`, `+0x04 max_depth: u32`, `+0x08 peak_depth: u32`,
`+0x0C total_calls: u32`), за которым со смещения `+0x10` следует массив `frames[MAX_REV_DEPTH]` (`MAX_REV_DEPTH = 16`,
шаг `32` Б; соответствует `w2_2_winapi_host.c` и `w2_2_winapi_trampoline.S`):

| Смещение | Поле | Назначение |
|---|---|---|
| `0x00` | `sentinel_ret_va` (`u64`) | Уникальный адрес возврата гостя (`0xDEAD_0000_0000_1000 + depth*16`) |
| `0x08` | `saved_guest_rsp` (`u64`) | `RSP` внешнего гостя до входа в нативный thunk |
| `0x10` | `callback_guest_va` (`u64`) | VA входа гостевого коллбэка |
| `0x18` | `native_return_sp` (`u64`) | Нативный `sp`/`x29` кадра `enter_rev_cb` (сохранённые `x19..x30`, `d8..d15`, `fpcr`, `fpsr`) |

**Правила раскрутки на границе `reverse thunk`:**
- Виртуальный unwinder останавливается при достижении `ReturnAddress == frame.sentinel_ret_va`
  (маркер границы коллбэка) и **никогда не пытается раскручивать промежуточные нативные C/Bionic-кадры через неконтролируемый `longjmp`**.
- **Случай A (`TargetFrame` внутри `guest B`):** `RtlUnwindEx` остаётся ниже `sentinel_ret_va`; нативный стек `sp` не меняется (кроме восстановления нативного `sp` до кадра `TargetFrame` по `unwind_pool` ARM64-прологов AOT-функций `guest B`).
- **Случай B (`TargetFrame` в `guest A` выше `reverse thunk`):** сначала выполняются все `__finally` внутри `guest B`, затем уменьшается `rev_stack.depth`, восстанавливается `native_return_sp` и нативные callee-saved (`x19..x30`, `d8..d15`) кадра `enter_rev_cb` (и обрамляющего `call_thunk`), после чего раскрутка продолжается в `guest A` начиная с `saved_guest_rsp`. Если промежуточный нативный C-код не поддерживает сквозной unwind, граница возвращает `STATUS_UNWIND_CONSOLIDATE` / контролируемую ошибку `UNWIND_ACROSS_NATIVE_UNSUPPORTED` вместо порчи стека.

## 5. Ограничения и границы W3

- **FP-исключения:** в W3 поддерживаются маскированные `MXCSR` (sticky-флаги `IE..PE` по `W1-3`); немаскированные FP-трапы (`SIGFPE` → `STATUS_FLOAT_*`) вне скоупа W3-1.
- **Потоки:** каждый гостевой поток обязан иметь собственный `ThreadContext` (TLS-изоляция `l1_icache_ptr`, `rev_thunk_frames_ptr`, `alt_stack_top`, `host_tramp_sp`, `pending_exc_ptr`, `pending_ctx_ptr`), без глобальных статических буферов при переходе к многопоточности.
- **Страницы 4 КБ / 16 КБ (`INV-7`):** защита `VirtualProtect` / `PAGE_GUARD` отслеживается с гранулярностью 4 КБ; если хостовая страница 16 КБ содержит соседние 4 КБ подстраницы с разными правами, сигнал `SIGSEGV` на разрешённой подстранице обрабатывается прозрачно (эмуляция/перевыполнение) без генерации ложного `STATUS_ACCESS_VIOLATION` гостю.
