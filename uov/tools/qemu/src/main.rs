//! The known answers of quadric-uov on bare-metal 32-bit Arm, under QEMU's emulation of the MPS2
//! boards (`README.md` here). The targets thumbv6m-none-eabi, thumbv7m-none-eabi and
//! thumbv7em-none-eabihf have no standard library to run `tests/kat.rs` on, so this program makes
//! its checks on the first vectors of each of the twelve files of `tests/kat/`, with the DRBG and
//! the parser of `tests/support/mod.rs`: the SHA-256 of the message, of the public key and of the
//! secret key in the file's format, the secret key decoded as a signer would, the signature, for
//! pkc-skc also the signature from the seed, and its verification by the key of the format. It
//! prints a line for each file through semihosting and leaves through semihosting, QEMU's exit
//! status 0 when every check passed and 1 otherwise (a panic, a fault, an allocation that fails).
//!
//! `QUADRIC_KAT_VECTORS` at build time sets the number of vectors of each file (1 by default, 100
//! at most). The heap is the board's 16 MiB of PSRAM: the checks drop each key as soon as they are
//! done with it, so that uov-V in the classic format, whose expanded public key takes 3.2 MB, stays
//! inside it.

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
use quadric_uov::{
    CompressedPublicKey, CompressedSecretKey, KeyPair, Params, PublicKey, SecretKey, Signature,
    keygen,
};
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Classic,
    Pkc,
    PkcSkc,
}

/// The twelve files of `tests/kat/`: the set, the format, the text and its header.
const FILES: [(Params, Format, &str, &str); 12] = [
    (
        Params::IP,
        Format::Classic,
        include_str!("../../../tests/kat/Ip.kat"),
        "OV(256,119,45)-classic",
    ),
    (
        Params::IP,
        Format::Pkc,
        include_str!("../../../tests/kat/Ip_pkc.kat"),
        "OV(256,119,45)-pkc",
    ),
    (
        Params::IP,
        Format::PkcSkc,
        include_str!("../../../tests/kat/Ip_pkc_skc.kat"),
        "OV(256,119,45)-pkc-skc",
    ),
    (
        Params::IS,
        Format::Classic,
        include_str!("../../../tests/kat/Is.kat"),
        "OV(16,160,64)-classic",
    ),
    (
        Params::IS,
        Format::Pkc,
        include_str!("../../../tests/kat/Is_pkc.kat"),
        "OV(16,160,64)-pkc",
    ),
    (
        Params::IS,
        Format::PkcSkc,
        include_str!("../../../tests/kat/Is_pkc_skc.kat"),
        "OV(16,160,64)-pkc-skc",
    ),
    (
        Params::III,
        Format::Classic,
        include_str!("../../../tests/kat/III.kat"),
        "OV(256,193,72)-classic",
    ),
    (
        Params::III,
        Format::Pkc,
        include_str!("../../../tests/kat/III_pkc.kat"),
        "OV(256,193,72)-pkc",
    ),
    (
        Params::III,
        Format::PkcSkc,
        include_str!("../../../tests/kat/III_pkc_skc.kat"),
        "OV(256,193,72)-pkc-skc",
    ),
    (
        Params::V,
        Format::Classic,
        include_str!("../../../tests/kat/V.kat"),
        "OV(256,259,96)-classic",
    ),
    (
        Params::V,
        Format::Pkc,
        include_str!("../../../tests/kat/V_pkc.kat"),
        "OV(256,259,96)-pkc",
    ),
    (
        Params::V,
        Format::PkcSkc,
        include_str!("../../../tests/kat/V_pkc_skc.kat"),
        "OV(256,259,96)-pkc-skc",
    ),
];

/// The checks of `tests/kat.rs` on the first `count` vectors of a file, in an order that holds
/// fewer keys at once: the secret key's, the signature's, then the public key's.
fn run(
    params: Params,
    format: Format,
    text: &str,
    header: &str,
    drawn: &[([u8; 48], alloc::vec::Vec<u8>)],
    count: usize,
) {
    let (name, vectors) = parse_kat(text);
    assert_eq!(name, header);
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
        let KeyPair { public, secret } = keygen(&params, &mut rng);

        // the secret key in the format, decoded as a signer would, then the signature
        let sk = match format {
            Format::Classic | Format::Pkc => secret.to_bytes().to_vec(),
            Format::PkcSkc => secret.seed().to_vec(),
        };
        assert_eq!(
            Sha256::digest(&sk).as_slice(),
            vector.sk_sha256,
            "sk of {count}"
        );
        let signer = match format {
            Format::Classic | Format::Pkc => SecretKey::from_bytes(&params, &sk).expect("sk"),
            Format::PkcSkc => {
                SecretKey::from_seed(&params, &sk.as_slice().try_into().expect("seed"))
            }
        };
        assert_eq!(signer, secret);
        drop(secret);
        let sig = signer.sign(msg, &mut rng).expect("sign");
        assert_eq!(sig.to_bytes(), vector.sig, "signature of {count}");
        drop(signer);
        if let Format::PkcSkc = format {
            let compressed = CompressedSecretKey::from_bytes(&params, &sk).expect("seed");
            let again = compressed.sign_with_salt(msg, sig.salt()).expect("sign");
            assert_eq!(
                again.to_bytes(),
                vector.sig,
                "signature of {count} from the seed"
            );
        }
        drop(sk);

        // the public key in the format, decoded as a verifier would, and the verification
        let decoded = Signature::from_bytes(&params, &vector.sig).expect("signature");
        match format {
            Format::Classic => {
                let expanded = public.expand();
                drop(public);
                let pk = expanded.to_bytes();
                assert_eq!(
                    Sha256::digest(&pk).as_slice(),
                    vector.pk_sha256,
                    "pk of {count}"
                );
                let key = PublicKey::from_bytes(&params, &pk).expect("pk");
                drop(pk);
                assert_eq!(key, expanded);
                drop(expanded);
                assert!(key.verify(msg, &decoded), "verify {count}");
            }
            Format::Pkc | Format::PkcSkc => {
                let pk = public.to_bytes();
                assert_eq!(
                    Sha256::digest(&pk).as_slice(),
                    vector.pk_sha256,
                    "pk of {count}"
                );
                let key = CompressedPublicKey::from_bytes(&params, &pk).expect("pk");
                drop(pk);
                assert_eq!(key, public);
                assert!(key.verify(msg, &decoded), "verify {count}");
            }
        }
    }
}

#[entry]
fn main() -> ! {
    // the probes of the repository's tools/sites, linked when the program is built with
    // `--cfg quadric_uov_probes`, for side-channel-toolkit's ct-asmcheck (never run)
    #[cfg(quadric_uov_probes)]
    core::hint::black_box(quadric_uov::probes::keep());
    // SAFETY: the PSRAM holds nothing else (`memory.x`), and this runs once, before any
    // allocation.
    unsafe { (*ALLOCATOR.heap.get()).init(HEAP_START as *mut u8, HEAP_SIZE) };
    let count = option_env!("QUADRIC_KAT_VECTORS")
        .map_or(1, |n| n.parse().expect("QUADRIC_KAT_VECTORS"))
        .clamp(1, 100);
    println!(
        "quadric-uov known answers, {}, constant-time {}, zeroize {}, {count} vectors a file",
        env!("QEMU_TARGET"),
        cfg!(feature = "constant-time"),
        cfg!(feature = "zeroize"),
    );
    let begin = semihosting::clock();
    let drawn = kat_seeds_and_messages();
    for (params, format, text, header) in FILES {
        let start = semihosting::clock();
        run(params, format, text, header, &drawn, count);
        let time = semihosting::clock() - start;
        println!(
            "{header}: {count} pass, {}.{:02} s, heap peak {} KiB",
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
