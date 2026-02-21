use hde_rs::hde_sys::hde64::*;
use std::ops::Range;

/* -------------------------------------------------------------------------- */
/*                                  Constants                                 */
/* -------------------------------------------------------------------------- */
pub(crate) const ABSOLUTE_JUMP_OPCODES: [u8; 13] = [
    0x49, 0xBA, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // MOV R10, <address>
    0x41, 0xFF, 0xE2, // JMP R10
];

pub(crate) const ABSOLUTE_CALL_OPCODES: [u8; 13] = [
    0x49, 0xBA, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // MOV R10, <address>
    0x41, 0xFF, 0xD2, // CALL R10
];

/* -------------------------------------------------------------------------- */
/*                                   Structs                                  */
/* -------------------------------------------------------------------------- */
/// Error type for disassembly errors, containing the error flags from the HDE.
#[allow(dead_code)]
pub struct DisassemblyError(u32);

/* -------------------------------------------------------------------------- */
/*                                  Functions                                 */
/* -------------------------------------------------------------------------- */
/// Disassemble the instruction at `addr` and return the decoded instruction information.
pub fn disassemble(addr: *const ()) -> Result<hde64s, DisassemblyError> {
    let mut hde = unsafe { std::mem::zeroed::<hde64s>() };
    unsafe { hde64_disasm(addr as *const _, &mut hde) };

    if hde.flags & F_ERROR != 0 {
        return Err(DisassemblyError(hde.flags));
    }

    Ok(hde)
}

/// Fill the memory at `addr` with NOP instructions for `size` bytes.
pub unsafe fn nop(addr: *mut (), size: usize) {
    for i in 0..size {
        unsafe {
            *(addr as *mut u8).add(i) = 0x90;
        }
    }
}

/// Insert an absolute jump instruction at `src` that jumps to `dst`.
///
/// **Warning:** This function doesn't check the instruction boundary.
///              The caller must ensure that the instruction boundary is sufficient
///              for the jump instruction, otherwise it may lead to undefined behavior.
pub unsafe fn absolute_jump(src: *mut (), dst: *const ()) -> Result<(), String> {
    let opcodes = get_absolute_jump_opcodes(dst);
    unsafe {
        std::ptr::copy_nonoverlapping::<u8>(opcodes.as_ptr(), src as *mut u8, opcodes.len());
    }

    Ok(())
}

/// Update the bytes in `byte_slice` to represent the given `addr` in native endian format.
/// The `byte_slice` must be exactly 8 bytes long, otherwise an error will be returned.
pub(crate) fn set_addr(byte_slice: &mut [u8], addr: u64) -> Result<(), String> {
    if byte_slice.len() != 8 {
        return Err("Byte slice must be exactly 8 bytes long.".to_string());
    }

    let dst_bytes = addr.to_ne_bytes();
    byte_slice.copy_from_slice(&dst_bytes);
    Ok(())
}

/// Get the opcodes for an absolute jump instruction that jumps to `dst`, with the address already set in the opcodes.
pub(crate) fn get_absolute_jump_opcodes(dst: *const ()) -> [u8; ABSOLUTE_JUMP_OPCODES.len()] {
    let mut opcodes = ABSOLUTE_JUMP_OPCODES;
    set_addr(
        &mut opcodes[get_absolute_jump_addr_offset_range()],
        dst as u64,
    )
    .expect("Failed to set address in absolute jump opcodes.");

    opcodes
}

#[inline]
pub(crate) fn get_absolute_jump_addr_offset_range() -> Range<usize> {
    2..2 + 8
}

/// Get the opcodes for an absolute call instruction that calls `dst`, with the address already set in the opcodes.
pub(crate) fn get_absolute_call_opcodes(dst: *const ()) -> [u8; ABSOLUTE_CALL_OPCODES.len()] {
    let mut opcodes = ABSOLUTE_CALL_OPCODES;
    set_addr(
        &mut opcodes[get_absolute_call_addr_offset_range()],
        dst as u64,
    )
    .expect("Failed to set address in absolute call opcodes.");

    opcodes
}

#[inline]
pub(crate) fn get_absolute_call_addr_offset_range() -> Range<usize> {
    2..2 + 8
}

/* -------------------------------------------------------------------------- */
/*                                    Tests                                   */
/* -------------------------------------------------------------------------- */
#[cfg(test)]
mod tests {
    use super::*;

    static TEST_ADDR: u64 = 0xDEADBEEF_CAFEC0DE;

    #[test]
    fn set_addr_test() {
        let mut addr_bytes = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        set_addr(&mut addr_bytes, TEST_ADDR).expect("set_addr failed!");

        assert_eq!(u64::from_ne_bytes(addr_bytes), TEST_ADDR);
    }

    #[test]
    fn get_absolute_jump_opcodes_test() {
        let opcodes = get_absolute_jump_opcodes(TEST_ADDR as *const ());

        assert_eq!(opcodes[0..2], ABSOLUTE_JUMP_OPCODES[0..2]);
        assert_eq!(
            &opcodes[get_absolute_jump_addr_offset_range()],
            &TEST_ADDR.to_ne_bytes()
        );
        assert_eq!(opcodes[10..], ABSOLUTE_JUMP_OPCODES[10..]);
    }

    #[test]
    fn get_absolute_call_opcodes_test() {
        let opcodes = get_absolute_call_opcodes(TEST_ADDR as *const ());

        assert_eq!(opcodes[0..2], ABSOLUTE_CALL_OPCODES[0..2]);
        assert_eq!(
            &opcodes[get_absolute_call_addr_offset_range()],
            &TEST_ADDR.to_ne_bytes()
        );
        assert_eq!(opcodes[10..], ABSOLUTE_CALL_OPCODES[10..]);
    }

    #[test]
    fn nop_test() {
        let mut code: [u8; 5] = [0x00; 5];
        unsafe {
            nop(code.as_mut_ptr() as *mut (), code.len());
        }

        assert_eq!(code, [0x90; 5]);
    }

    #[test]
    fn absolute_jump_test() {
        let mut code = vec![0; ABSOLUTE_JUMP_OPCODES.len()];

        unsafe {
            absolute_jump(code.as_mut_ptr() as *mut (), TEST_ADDR as *const ())
                .expect("absolute_jump failed!");
        }

        assert_eq!(code[0..2], ABSOLUTE_JUMP_OPCODES[0..2]);
        assert_eq!(
            &code[get_absolute_jump_addr_offset_range()],
            &TEST_ADDR.to_ne_bytes()
        );
        assert_eq!(code[10..], ABSOLUTE_JUMP_OPCODES[10..]);
    }
}
