//! Four fixed S06b component observations; no private-package implementation.
use std::{cell::Cell, rc::Rc};
use zeroize::{Zeroize, Zeroizing};

fn native_known_answers() -> bool {
    // The real maintained profile and stored-vector checks run exactly once.
    cec_crypto::NativeCrypto::checked_new().is_ok()
}

fn owned_zeroization() -> bool {
    let mut bytes = [0x5au8; 32];
    bytes.zeroize();
    if bytes != [0; 32] {
        return false;
    }
    let mut buffer = Vec::with_capacity(64);
    buffer.extend_from_slice(&[0xa5u8; 32]);
    let capacity = buffer.capacity();
    let allocation = buffer.as_ptr();
    buffer.zeroize();
    // Vec's documented cleared length and retained allocation are observable
    // safely. Spare capacity and freed storage are never inspected.
    if !buffer.is_empty() || buffer.capacity() != capacity || buffer.as_ptr() != allocation {
        return false;
    }
    buffer.extend_from_slice(&[0x3cu8; 32]);
    buffer.as_slice() == [0x3c; 32] && buffer.capacity() == capacity
}

struct ObservedValue {
    bytes: [u8; 8],
    zeroize_calls: Rc<Cell<u32>>,
    drop_calls: Rc<Cell<u32>>,
    ordered: Rc<Cell<bool>>,
}

impl Zeroize for ObservedValue {
    fn zeroize(&mut self) {
        self.zeroize_calls.set(self.zeroize_calls.get() + 1);
        self.bytes.zeroize();
    }
}

impl Drop for ObservedValue {
    fn drop(&mut self) {
        self.ordered
            .set(self.zeroize_calls.get() == 1 && self.bytes == [0; 8]);
        self.drop_calls.set(self.drop_calls.get() + 1);
    }
}

fn zeroizing_drop_contract() -> bool {
    let zeroize_calls = Rc::new(Cell::new(0));
    let drop_calls = Rc::new(Cell::new(0));
    let ordered = Rc::new(Cell::new(false));
    {
        let _wrapped = Zeroizing::new(ObservedValue {
            bytes: [0x5a; 8],
            zeroize_calls: Rc::clone(&zeroize_calls),
            drop_calls: Rc::clone(&drop_calls),
            ordered: Rc::clone(&ordered),
        });
    }
    zeroize_calls.get() == 1 && drop_calls.get() == 1 && ordered.get()
}

fn zeroizing_debug_is_opaque() -> bool {
    let canary = Zeroizing::new([0xa7u8; 32]);
    // Exact inspected 1.9.1 contract; never print the canary or formatted value.
    format!("{canary:?}") == "Zeroizing { .. }"
}

fn main() {
    let cases: [(&str, fn() -> bool); 4] = [
        ("R01.native_known_answers", native_known_answers),
        ("R02.owned_zeroization", owned_zeroization),
        ("R03.zeroizing_drop_contract", zeroizing_drop_contract),
        ("R04.zeroizing_debug_is_opaque", zeroizing_debug_is_opaque),
    ];
    let mut failed = false;
    for (label, observe) in cases {
        if failed {
            println!("NOT_RUN {label}");
            continue;
        }
        println!("START {label}");
        if observe() {
            println!("PASS {label}");
        } else {
            println!("FAIL {label}");
            failed = true;
        }
    }
    if failed {
        std::process::exit(10);
    }
}
