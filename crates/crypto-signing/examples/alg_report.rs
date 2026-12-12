//! Size, speed and peak-heap report for every algorithm, as a Markdown table.
//! Run: `cargo run --release -p ceg-signing --example alg_report`.
use ceg_signing::{Algorithm, SigningKey, b64, sign, verify};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;

struct Counting;
static CUR: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            let now = CUR.fetch_add(l.size(), Relaxed) + l.size();
            PEAK.fetch_max(now, Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) };
        CUR.fetch_sub(l.size(), Relaxed);
    }
}

#[global_allocator]
static A: Counting = Counting;

/// Peak heap above the baseline while running `f`, in bytes.
fn peak<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = CUR.load(Relaxed);
    PEAK.store(base, Relaxed);
    let out = f();
    (out, PEAK.load(Relaxed) - base)
}

fn micros<T>(n: u32, mut f: impl FnMut() -> T) -> f64 {
    let t = Instant::now();
    for _ in 0..n {
        std::hint::black_box(f());
    }
    t.elapsed().as_secs_f64() * 1e6 / f64::from(n)
}

fn main() {
    let payload = vec![7u8; 1024];
    println!(
        "| Algorithm | Public key (B) | Signature (B) | Key file secret (B) | Keygen (µs) | Sign 1 KiB (µs) | Verify (µs) | Peak heap keygen / sign / verify (KiB) |"
    );
    println!("|---|---:|---:|---:|---:|---:|---:|---|");
    for alg in Algorithm::ALL {
        let i = alg.info();
        let (k, hk) = peak(|| SigningKey::from_seed(*alg, &[9; 32]).unwrap());
        let vk = k.verifying_key();
        let (s, hs) = peak(|| sign(&k, "bench", &payload).unwrap());
        let (_, hv) = peak(|| verify(&vk, "bench", &payload, &s).unwrap());
        let n = if alg.is_quantum_safe() { 200 } else { 2000 };
        let tk = micros(n, || SigningKey::from_seed(*alg, &[9; 32]).unwrap());
        let ts = micros(n, || sign(&k, "bench", &payload).unwrap());
        let tv = micros(n, || verify(&vk, "bench", &payload, &s).unwrap());
        let secret = b64::decode(k.to_key_file().secret.as_deref().unwrap()).unwrap().len();
        println!(
            "| {} | {} | {} | {} | {:.1} | {:.1} | {:.1} | {:.1} / {:.1} / {:.1} |",
            i.name,
            i.public_key_bytes,
            i.signature_bytes,
            secret,
            tk,
            ts,
            tv,
            hk as f64 / 1024.0,
            hs as f64 / 1024.0,
            hv as f64 / 1024.0
        );
    }
}
