/* -------------------------------------------------------------------------- */
/*                                  Debugging                                 */
/* -------------------------------------------------------------------------- */
macro_rules! dprintln {
    ($($arg:tt)*) => {
        #[cfg(feature = "debug-logs")]
        println!($($arg)*);
    };
}

pub(crate) use dprintln;

/* -------------------------------------------------------------------------- */
/*                                  Assembly                                  */
/* -------------------------------------------------------------------------- */
#[macro_export]
/// Be sure stack is 16 byte aligned.
/// If called within a function, be sure it is a naked function.
macro_rules! naked_asm_save_all_registers {
    (@append [$($out:tt)*] ; $($rest:tt)*) => {
        $crate::naked_asm_compose!(
            @expand
            [
                $($out)*
                // Save all registers.
                "push rax",
                "push rbx",
                "push rcx",
                "push rdx",
                "push rsi",
                "push rdi",
                "push rbp",
                "push r8",
                "push r9",
                "push r10",
                "push r11",
                "push r12",
                "push r13",
                "push r14",
                "push r15",

                // Save flags.
                "pushfq",

                // Save all XMM registers.
                "sub rsp, 0x100",
                "movdqa [rsp + 0x00], xmm0",
                "movdqa [rsp + 0x10], xmm1",
                "movdqa [rsp + 0x20], xmm2",
                "movdqa [rsp + 0x30], xmm3",
                "movdqa [rsp + 0x40], xmm4",
                "movdqa [rsp + 0x50], xmm5",
                "movdqa [rsp + 0x60], xmm6",
                "movdqa [rsp + 0x70], xmm7",
                "movdqa [rsp + 0x80], xmm8",
                "movdqa [rsp + 0x90], xmm9",
                "movdqa [rsp + 0xA0], xmm10",
                "movdqa [rsp + 0xB0], xmm11",
                "movdqa [rsp + 0xC0], xmm12",
                "movdqa [rsp + 0xD0], xmm13",
                "movdqa [rsp + 0xE0], xmm14",
                "movdqa [rsp + 0xF0], xmm15",

                // Allocate shadow space.
                "sub rsp, 0x20",
            ]
            $($rest)*
        )
    };
    () => {
        compile_error!("save_all_registers! must be used inside naked_asm_compose!");
    };
}

#[macro_export]
/// Be sure stack is 16 byte aligned.
/// If called within a function, be sure it is a naked function.
macro_rules! naked_asm_restore_all_registers {
    (@append [$($out:tt)*] ; $($rest:tt)*) => {
        $crate::naked_asm_compose!(
            @expand
            [
                $($out)*
                // Restore shadow space.
                "add rsp, 0x20",

                // Restore all XMM registers.
                "movdqa xmm15, [rsp + 0xF0]",
                "movdqa xmm14, [rsp + 0xE0]",
                "movdqa xmm13, [rsp + 0xD0]",
                "movdqa xmm12, [rsp + 0xC0]",
                "movdqa xmm11, [rsp + 0xB0]",
                "movdqa xmm10, [rsp + 0xA0]",
                "movdqa xmm9, [rsp + 0x90]",
                "movdqa xmm8, [rsp + 0x80]",
                "movdqa xmm7, [rsp + 0x70]",
                "movdqa xmm6, [rsp + 0x60]",
                "movdqa xmm5, [rsp + 0x50]",
                "movdqa xmm4, [rsp + 0x40]",
                "movdqa xmm3, [rsp + 0x30]",
                "movdqa xmm2, [rsp + 0x20]",
                "movdqa xmm1, [rsp + 0x10]",
                "movdqa xmm0, [rsp + 0x00]",
                "add rsp, 0x100",

                // Restore flags.
                "popfq",

                // Restore all registers.
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop r11",
                "pop r10",
                "pop r9",
                "pop r8",
                "pop rbp",
                "pop rdi",
                "pop rsi",
                "pop rdx",
                "pop rcx",
                "pop rbx",
                "pop rax",
            ]
            $($rest)*
        )
    };
    () => {
        compile_error!("restore_all_registers! must be used inside naked_asm_compose!");
    };
}

#[macro_export]
/// Compose a single naked_asm! invocation from string literals and/or other macros
/// that expand to comma-separated instruction operands.
macro_rules! naked_asm_compose {
    (@expand [$($out:tt)*]) => {
        ::std::arch::naked_asm!($($out)*);
    };
    (@expand [$($out:tt)*] $insn:literal, $($rest:tt)*) => {
        $crate::naked_asm_compose!(@expand [$($out)* $insn,] $($rest)*);
    };
    (@expand [$($out:tt)*] $insn:literal) => {
        $crate::naked_asm_compose!(@expand [$($out)* $insn,]);
    };
    (@expand [$($out:tt)*] $frag:ident!(), $($rest:tt)*) => {
        $frag!(@append [$($out)*] ; $($rest)*);
    };
    (@expand [$($out:tt)*] $frag:ident!()) => {
        $frag!(@append [$($out)*] ;);
    };
    (@expand [$($out:tt)*] , $($rest:tt)*) => {
        $crate::naked_asm_compose!(@expand [$($out)*] $($rest)*);
    };
    ($($ops:tt)*) => {
        $crate::naked_asm_compose!(@expand [] $($ops)*);
    };
}
