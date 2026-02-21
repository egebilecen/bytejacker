use bytejacker::hook;
use bytejacker::{naked_asm_restore_all_registers, naked_asm_save_all_registers, naked_asm_compose};
use std::slice;
use zydis::*;

#[unsafe(naked)]
#[unsafe(no_mangle)]
extern "C" fn naked_func() {
    naked_asm_compose!(
        naked_asm_save_all_registers!(),
        "mov rax, 0x1234567890ABCDEF",
        "mov rbx, 0x0FEDCBA098765432",
        naked_asm_restore_all_registers!(),
    );
}

fn another_func() {
    println!("This is another function.");
}

fn some_func() {
    another_func();
    println!("This is some function.");
}

fn decode_until_ret_or_max(func: *const (), max_size: usize) {
    let start = func as u64;
    let decoder = Decoder::new64();
    let formatter = Formatter::intel();

    // Decode a bounded window of code bytes from the function entrypoint.
    let bytes = unsafe { slice::from_raw_parts(func.cast::<u8>(), max_size) };

    for insn_info in decoder.decode_all::<VisibleOperands>(bytes, start) {
        let (ip, raw_bytes, insn) = match insn_info {
            Ok(v) => v,
            Err(err) => {
                eprintln!("Decode error at 0x{start:016X}: {err}");
                break;
            }
        };

        match formatter.format(Some(ip), &insn) {
            Ok(text) => println!("0x{ip:016X} {:<20} {text}", hex_bytes(raw_bytes)),
            Err(err) => {
                eprintln!("Format error at 0x{ip:016X}: {err}");
                break;
            }
        }

        // Stop once we decode a RET variant.
        if matches!(raw_bytes.first(), Some(0xC3 | 0xC2 | 0xCB | 0xCA)) {
            break;
        }
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn main() {
    println!("Address of some_func: {:p}", some_func as *const ());
    println!("Address of another_func: {:p}", another_func as *const ());
    println!();

    decode_until_ret_or_max(some_func as *const (), 128);
    let analysis_result = hook::analyze(some_func as *const (), 5);
    println!("{:#?}", analysis_result);
}
