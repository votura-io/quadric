/* The RAMs of the MPS2 boards AN385 (Cortex-M3) and AN386 (Cortex-M4) as QEMU emulates them
   (hw/arm/mps2.c of QEMU 8.2): 4 MiB of ZBT SSRAM1 at 0, where QEMU loads the program, 4 MiB of
   ZBT SSRAM2 and 3 at 0x20000000 for the data and the stack, and 16 MiB of PSRAM at 0x21000000,
   the heap of src/main.rs, which nothing here places anything in. */
MEMORY
{
  FLASH : ORIGIN = 0x00000000, LENGTH = 4M
  RAM : ORIGIN = 0x20000000, LENGTH = 4M
}
