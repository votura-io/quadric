//! The known answers of quadric-mqom on bare-metal 32-bit Arm, under QEMU's emulation of the MPS2
//! boards (`README.md` here). The targets thumbv6m-none-eabi, thumbv7m-none-eabi and
//! thumbv7em-none-eabihf have no standard library to run `tests/kat.rs` on, so this program makes
//! its checks on the first vectors of each of the eighteen files of `tests/kat/`, with the DRBG
//! and the parser of `tests/support/mod.rs`: the SHA-256 of the message, of the public key, of the
//! secret key and of the signature, and the verification of the signature decoded again. It
//! prints a line for each file through semihosting and leaves through semihosting, QEMU's exit
//! status 0 when every check passed and 1 otherwise (a panic, a fault, an allocation that fails).
//!
//! `QUADRIC_KAT_VECTORS` at build time sets the number of vectors of each file (1 by default, 100
//! at most). The heap is the board's 16 MiB of PSRAM.

#![no_std]
#![no_main]

extern crate alloc;

use core::{
    alloc::{GlobalAlloc, Layout},
    cell::UnsafeCell,
    fmt::{self, Write},
    ptr::{self, NonNull},
};

use cortex_m_rt::{ExceptionFrame, entry, exception};
use linked_list_allocator::Heap;
use quadric_mqom::{Params, Signature, keygen};
use sha2::{Digest, Sha256};

#[path = "../../../tests/support/mod.rs"]
mod support;

use support::{NistDrbg, kat_seeds_and_messages, parse_kat};

/// The calls of Arm's semihosting (`BKPT 0xAB` on M-profile processors), which QEMU serves with
/// `-semihosting-config enable=on,target=native`.
mod semihosting {
    const SYS_WRITE0: u32 = 0x04;
    const SYS_CLOCK: u32 = 0x10;
    const SYS_EXIT: u32 = 0x18;
    /// The reasons of `SYS_EXIT`: QEMU's status is 0 for the first, 1 for any other.
    const ADP_STOPPED_APPLICATION_EXIT: usize = 0x2_0026;
    const ADP_STOPPED_RUN_TIME_ERROR_UNKNOWN: usize = 0x2_0023;

    fn call(op: u32, arg: usize) -> u32 {
        let mut r0 = op;
        // SAFETY: a semihosting call reads the memory that `arg` points to for the operations
        // that take one (a string that ends in a zero byte for `SYS_WRITE0`), and writes none.
        unsafe {
            core::arch::asm!("bkpt #0xab", inout("r0") r0, in("r1") arg, options(nostack));
        }
        r0
    }

    /// Prints `text`, which must end in a zero byte and hold no other.
    pub fn write0(text: &[u8]) {
        debug_assert!(text.last() == Some(&0));
        call(SYS_WRITE0, text.as_ptr() as usize);
    }

    /// The host's clock since the program began, in hundredths of a second.
    pub fn clock() -> u32 {
        call(SYS_CLOCK, 0)
    }

    pub fn exit(success: bool) -> ! {
        call(
            SYS_EXIT,
            if success {
                ADP_STOPPED_APPLICATION_EXIT
            } else {
                ADP_STOPPED_RUN_TIME_ERROR_UNKNOWN
            },
        );
        // QEMU has stopped: nothing runs after the call.
        loop {
            core::hint::spin_loop();
        }
    }
}

/// A line of output, printed through semihosting when it fills up and when it is dropped.
struct Console {
    buffer: [u8; 128],
    len: usize,
}

impl Console {
    fn new() -> Self {
        Self {
            buffer: [0; 128],
            len: 0,
        }
    }

    fn flush(&mut self) {
        if self.len > 0 {
            self.buffer[self.len] = 0;
            semihosting::write0(&self.buffer[..=self.len]);
            self.len = 0;
        }
    }
}

impl Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &b in s.as_bytes() {
            if self.len == self.buffer.len() - 1 {
                self.flush();
            }
            // a zero byte would end the string early
            self.buffer[self.len] = if b == 0 { b'?' } else { b };
            self.len += 1;
        }
        Ok(())
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        self.flush();
    }
}

macro_rules! println {
    ($($arg:tt)*) => {{
        let _ = writeln!(Console::new(), $($arg)*);
    }};
}

/// The board's PSRAM (`memory.x`).
const HEAP_START: usize = 0x2100_0000;
const HEAP_SIZE: usize = 16 << 20;

/// The heap, with the most that it held at once.
struct Allocator {
    heap: UnsafeCell<Heap>,
    peak: UnsafeCell<usize>,
}

// SAFETY: one processor and no handler of an interrupt that allocates: no two calls overlap.
unsafe impl Sync for Allocator {}

// SAFETY: `Heap` hands out each block once until it is given back, aligned as asked.
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: no other call runs (above).
        let (heap, peak) = unsafe { (&mut *self.heap.get(), &mut *self.peak.get()) };
        match heap.allocate_first_fit(layout) {
            Ok(block) => {
                *peak = (*peak).max(heap.used());
                block.as_ptr()
            }
            Err(()) => ptr::null_mut(),
        }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: `block` came from `alloc` with this layout, and no other call runs.
        unsafe { (*self.heap.get()).deallocate(NonNull::new_unchecked(block), layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Allocator = Allocator {
    heap: UnsafeCell::new(Heap::empty()),
    peak: UnsafeCell::new(0),
};

/// The most that the heap held at once since the last call, in KiB.
fn take_peak() -> usize {
    // SAFETY: no allocation runs at the same time.
    unsafe {
        let peak = &mut *ALLOCATOR.peak.get();
        let kib = *peak >> 10;
        *peak = (*ALLOCATOR.heap.get()).used();
        kib
    }
}

/// The eighteen files of `tests/kat/`: the set and the text, whose header is the set's name.
const FILES: [(Params, &str); 18] = [
    (
        Params::L1_GF2_SHORTER_CT,
        include_str!("../../../tests/kat/cat1_gf2_shorter_ct.kat"),
    ),
    (
        Params::L1_GF2_SHORTER_OT,
        include_str!("../../../tests/kat/cat1_gf2_shorter_ot.kat"),
    ),
    (
        Params::L1_GF16_SHORT_CT,
        include_str!("../../../tests/kat/cat1_gf16_short_ct.kat"),
    ),
    (
        Params::L1_GF16_SHORT_OT,
        include_str!("../../../tests/kat/cat1_gf16_short_ot.kat"),
    ),
    (
        Params::L1_GF16_FAST_CT,
        include_str!("../../../tests/kat/cat1_gf16_fast_ct.kat"),
    ),
    (
        Params::L1_GF16_FAST_OT,
        include_str!("../../../tests/kat/cat1_gf16_fast_ot.kat"),
    ),
    (
        Params::L3_GF2_SHORTER_CT,
        include_str!("../../../tests/kat/cat3_gf2_shorter_ct.kat"),
    ),
    (
        Params::L3_GF2_SHORTER_OT,
        include_str!("../../../tests/kat/cat3_gf2_shorter_ot.kat"),
    ),
    (
        Params::L3_GF16_SHORT_CT,
        include_str!("../../../tests/kat/cat3_gf16_short_ct.kat"),
    ),
    (
        Params::L3_GF16_SHORT_OT,
        include_str!("../../../tests/kat/cat3_gf16_short_ot.kat"),
    ),
    (
        Params::L3_GF16_FAST_CT,
        include_str!("../../../tests/kat/cat3_gf16_fast_ct.kat"),
    ),
    (
        Params::L3_GF16_FAST_OT,
        include_str!("../../../tests/kat/cat3_gf16_fast_ot.kat"),
    ),
    (
        Params::L5_GF2_SHORTER_CT,
        include_str!("../../../tests/kat/cat5_gf2_shorter_ct.kat"),
    ),
    (
        Params::L5_GF2_SHORTER_OT,
        include_str!("../../../tests/kat/cat5_gf2_shorter_ot.kat"),
    ),
    (
        Params::L5_GF16_SHORT_CT,
        include_str!("../../../tests/kat/cat5_gf16_short_ct.kat"),
    ),
    (
        Params::L5_GF16_SHORT_OT,
        include_str!("../../../tests/kat/cat5_gf16_short_ot.kat"),
    ),
    (
        Params::L5_GF16_FAST_CT,
        include_str!("../../../tests/kat/cat5_gf16_fast_ct.kat"),
    ),
    (
        Params::L5_GF16_FAST_OT,
        include_str!("../../../tests/kat/cat5_gf16_fast_ot.kat"),
    ),
];

/// The checks of `tests/kat.rs` on the first `count` vectors of a file.
fn run(params: Params, text: &str, drawn: &[([u8; 48], alloc::vec::Vec<u8>)], count: usize) {
    let (name, vectors) = parse_kat(text);
    assert_eq!(name, params.name());
    assert_eq!(vectors.len(), 100);
    for (vector, (seed, msg)) in vectors.iter().zip(drawn).take(count) {
        let count = vector.count;
        assert_eq!(vector.seed, seed, "seed of vector {count}");
        assert_eq!(vector.mlen, msg.len());
        assert_eq!(
            Sha256::digest(msg).as_slice(),
            vector.msg_sha256,
            "message {count}"
        );
        let mut rng = NistDrbg::new(seed);
        let pair = keygen(&params, &mut rng);
        assert_eq!(
            Sha256::digest(pair.public.to_bytes()).as_slice(),
            vector.pk_sha256,
            "pk of {count}"
        );
        assert_eq!(
            Sha256::digest(&pair.secret.to_bytes()[..]).as_slice(),
            vector.sk_sha256,
            "sk of {count}"
        );
        let sig = pair.secret.sign(msg, &mut rng).expect("sign");
        let bytes = sig.to_bytes();
        drop(sig);
        assert_eq!(
            Sha256::digest(&bytes).as_slice(),
            vector.sig_sha256,
            "signature of {count}"
        );
        let decoded = Signature::from_bytes(&params, &bytes).expect("signature");
        assert!(pair.public.verify(msg, &decoded), "verify {count}");
    }
}

#[entry]
fn main() -> ! {
    // the probes of `tools/sites`, kept in the program with `--cfg quadric_mqom_probes`
    #[cfg(quadric_mqom_probes)]
    core::hint::black_box(quadric_mqom::probes::keep());
    // SAFETY: the PSRAM holds nothing else (`memory.x`), and this runs once, before any
    // allocation.
    unsafe { (*ALLOCATOR.heap.get()).init(HEAP_START as *mut u8, HEAP_SIZE) };
    let count = option_env!("QUADRIC_KAT_VECTORS")
        .map_or(1, |n| n.parse().expect("QUADRIC_KAT_VECTORS"))
        .clamp(1, 100);
    println!(
        "quadric-mqom known answers, {}, constant-time {}, zeroize {}, low-memory {}, \
         {count} vectors a file",
        env!("QEMU_TARGET"),
        cfg!(feature = "constant-time"),
        cfg!(feature = "zeroize"),
        cfg!(quadric_mqom_memory = "low"),
    );
    let begin = semihosting::clock();
    let drawn = kat_seeds_and_messages();
    for (params, text) in FILES {
        let start = semihosting::clock();
        run(params, text, &drawn, count);
        let time = semihosting::clock() - start;
        println!(
            "{}: {count} pass, {}.{:02} s, heap peak {} KiB",
            params.name(),
            time / 100,
            time % 100,
            take_peak()
        );
    }
    let time = semihosting::clock() - begin;
    println!("all pass, {}.{:02} s", time / 100, time % 100);
    semihosting::exit(true)
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("panic: {info}");
    semihosting::exit(false)
}

#[exception]
unsafe fn HardFault(frame: &ExceptionFrame) -> ! {
    println!(
        "hard fault at pc {:#010x}, lr {:#010x}",
        frame.pc(),
        frame.lr()
    );
    semihosting::exit(false)
}

#[exception]
unsafe fn DefaultHandler(irqn: i16) {
    println!("unexpected exception {irqn}");
    semihosting::exit(false)
}
