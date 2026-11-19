/*
 * worker.ld - link script for the freestanding mono worker blob
 * (mono_worker.c -> build/worker.elf -> objcopy -O binary -> build/worker.bin).
 *
 * The flat binary is copied by the trophy_mono payload into a fresh RWX
 * mmap inside the host process (ptrace inject; OnionHEN scheme - see
 * ptrace_inject.h).  Addresses that are load-bearing and therefore covered
 * by ASSERTs:
 *
 *   .text.entry @ 0x0000 : seven 0x40-byte entry slots (six getter stubs
 *       + the slot-6 TrophyWebApi_Execute passthrough trampoline).  LEGACY
 *       (v3 E9 mechanics, no longer patched by the payload) but the layout
 *       is kept so slot offsets stay stable.
 *
 *   .cabi @ 0x01c0 : legacy tick trampoline (cabi_worker).
 *
 *   .thrent @ 0x0200 : worker_thread_main - the pthread entry the payload
 *       spawns via the ptrace stager (v4 thread mode).
 *
 *   .ctl @ 0x2000 : the control block (struct worker_ctl, worker_ctl.h).
 *       Entry stubs reference it RIP-relative; the outside payload reads
 *       and writes it at the CTL_* offsets.  The .ctl CONTENT does not
 *       have to survive the flat-binary conversion: the payload
 *       initializes magic/fntab/flags/values/log_len individually after
 *       the copy.
 *
 * Everything in between (.text/.rodata) is position-flexible; it must only
 * stay below 0x3000 (v4: the reader's rodata outgrew the old 0x2000 cut).
 */

OUTPUT_FORMAT("elf64-x86-64")
OUTPUT_ARCH(i386:x86-64)
ENTRY(worker_entry_0)

SECTIONS
{
  . = 0x0;

  .text.entry 0x0 : {
    KEEP(*(.text.entry))
  }

  /* fixed-offset trampoline into c_worker: the outside payload synthesizes
   * call-thunks (tick hook) that land here.  A data pointer would need a
   * relocation the flat binary cannot carry, hence a function. */
  .cabi 0x1c0 : {
    KEEP(*(.cabi))
  }

  /* fixed-offset thread entry (v4): the payload passes blob_base+0x200 to
   * pthread_create through the ptrace stager. */
  .thrent 0x200 : {
    KEEP(*(.thrent))
  }

  .text : {
    *(.text .text.*)
  }

  .rodata : {
    *(.rodata .rodata.* .srodata.*)
  }

  . = 0x3000;

  .ctl : {
    __ctl_start = .;
    KEEP(*(.ctl))
    __ctl_end = .;
  }

  .data : {
    *(.data .data.* .sdata.*)
  }

  .bss : {
    *(.bss .bss.* .sbss.*)
    *(COMMON)
  }

  /DISCARD/ : {
    *(.eh_frame .eh_frame.*)
    *(.comment)
    *(.note .note.*)
  }

  ASSERT(worker_entry_0 == 0x0000, "entry slot 0 misplaced")
  ASSERT(worker_entry_1 == 0x0040, "entry slot 1 misplaced")
  ASSERT(worker_entry_2 == 0x0080, "entry slot 2 misplaced")
  ASSERT(worker_entry_3 == 0x00c0, "entry slot 3 misplaced")
  ASSERT(worker_entry_4 == 0x0100, "entry slot 4 misplaced")
  ASSERT(worker_entry_5 == 0x0140, "entry slot 5 misplaced")
  ASSERT(worker_entry_6 == 0x0180, "entry slot 6 misplaced")
  ASSERT(cabi_worker == 0x01c0, "cabi trampoline misplaced")
  ASSERT(worker_thread_main == 0x0200, "thread entry misplaced")
  ASSERT(__ctl_start == 0x3000, "control block misplaced")
  ASSERT(__ctl_end <= 0x6000, "control block exceeds BLOB_MAX_SIZE")
  ASSERT(. <= 0x6000, "blob exceeds BLOB_MAX_SIZE")
}
