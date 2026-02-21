use std::ffi::CStr;
use std::fmt;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_CONTROL_AMD64, GetThreadContext, IMAGE_DIRECTORY_ENTRY_IMPORT,
    IMAGE_NT_HEADERS64,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleA;
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ,
    VirtualAlloc, VirtualFree, VirtualQuery,
};
use windows::Win32::System::Memory::{
    PAGE_EXECUTE_READWRITE, PAGE_PROTECTION_FLAGS, VirtualProtect,
};
use windows::Win32::System::SystemServices::{
    IMAGE_DOS_HEADER, IMAGE_IMPORT_BY_NAME, IMAGE_IMPORT_DESCRIPTOR, IMAGE_NT_SIGNATURE,
    IMAGE_ORDINAL_FLAG64,
};
use windows::Win32::System::Threading::{
    GetCurrentProcessId, GetCurrentThreadId, OpenThread, ResumeThread, Sleep, SuspendThread,
    THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION, THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME,
};
use windows::Win32::System::WindowsProgramming::IMAGE_THUNK_DATA64;
use windows::core::PCSTR;

use crate::macros::*;
use crate::mem;

/* -------------------------------------------------------------------------- */
/*                                  Constants                                 */
/* -------------------------------------------------------------------------- */
pub static TRAMPOLINE_SIZE: usize = mem::ABSOLUTE_JUMP_OPCODES.len();

/* -------------------------------------------------------------------------- */
/*                                    Types                                   */
/* -------------------------------------------------------------------------- */
type RawPtr = usize;

/* -------------------------------------------------------------------------- */
/*                                   Structs                                  */
/* -------------------------------------------------------------------------- */
/// Analysis result for the code at the hook target address, which includes the
/// instruction boundary for hooking and a list of relocation entries for relative
/// instructions.
#[derive(Debug)]
pub struct AnalysisResult {
    pub instruction_boundary: usize,
    pub nop_padding: usize, // Number of NOP bytes that would be needed if `min_boundary` is smaller than the actual instruction boundary.
    pub relocation_list: Vec<RelocationEntry>,
}

/// Relocation entry for instructions that require address relocation when copied
/// to the trampoline.
pub struct RelocationEntry {
    pub offset: usize,         // Offset from the disassembly start address
    pub instruction: u8,       // Opcode of the instruction that requires relocation
    pub immediate_val: u32,    // Immediate value of the instruction that requires relocation
    pub size: usize, // Total size of the original instruction including the immediate value (if exists)
    pub absolute_addr: RawPtr, // Absolute address that the original instruction targets. Calculated as `IP + immediate value`
    pub disassembly_flags: u32,
}

impl fmt::Debug for RelocationEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelocationEntry")
            .field("offset", &format_args!("0x{:02X}", self.offset))
            .field("instruction", &format_args!("0x{:02X}", self.instruction))
            .field(
                "immediate_val",
                &format_args!("0x{:02X}", self.immediate_val),
            )
            .field("size", &self.size)
            .field(
                "absolute_addr",
                &format_args!("0x{:016X}", self.absolute_addr),
            )
            .field(
                "disassembly_flags",
                &format_args!("0x{:02X}", self.disassembly_flags),
            )
            .finish()
    }
}

/// Trampoline hook information, which includes the original hook target address, the trampoline address and the trampoline size.
pub struct TrampolineHook {
    pub entry_addr: RawPtr, // Original function entry point where the hook is installed
    pub addr: RawPtr, // Address of the trampoline that contains the stolen instructions and a jump back to the original function
    pub size: usize, // Size of the trampoline in bytes, including the stolen instructions, the jump back to the original function and any extra space needed for relocations
    pub relocation_list: Vec<RelocationEntry>,
}

/* -------------------------------------------------------------------------- */
/*                                  Functions                                 */
/* -------------------------------------------------------------------------- */
/// Analyze the code at `addr` to determine the instruction boundary for hooking
/// and collect relocation information for relative instructions.
pub fn analyze(addr: *const (), min_boundary: usize) -> Result<AnalysisResult, String> {
    let mut min_len = min_boundary;
    let mut addr = addr;
    let mut total_len: usize = 0;
    let mut relocation_list = Vec::new();

    while min_len > 0 {
        unsafe {
            let hs = mem::disassemble(addr).map_err(|_| "Disassembly failed!".to_string())?;

            total_len = total_len.saturating_add(hs.len as usize);
            let ip = addr.byte_add(hs.len as usize);

            // Relative CALL.
            if hs.opcode == 0xE8 {
                let dst = ip.byte_offset(hs.imm.imm32 as i32 as isize);

                relocation_list.push(RelocationEntry {
                    offset: total_len - hs.len as usize,
                    instruction: hs.opcode,
                    immediate_val: hs.imm.imm32,
                    size: hs.len as usize,
                    absolute_addr: dst as RawPtr,
                    disassembly_flags: hs.flags,
                });
            }
            // Relative JMP (32-bit (0xE9) or 8-bit (0xEB)).
            else if (hs.opcode & 0xFD) == 0xE9 {
                let is_32bit = hs.opcode == 0xE9;

                let dst = ip.byte_offset(if is_32bit {
                    hs.imm.imm32 as i32 as isize
                } else {
                    hs.imm.imm8 as i8 as isize
                });

                relocation_list.push(RelocationEntry {
                    offset: total_len - hs.len as usize,
                    instruction: hs.opcode,
                    immediate_val: if is_32bit {
                        hs.imm.imm32
                    } else {
                        hs.imm.imm8 as u32
                    },
                    size: hs.len as usize,
                    absolute_addr: dst as RawPtr,
                    disassembly_flags: hs.flags,
                });
            } else if (hs.opcode & 0xF0) == 0x70
                || (hs.opcode & 0xFC) == 0xE0
                || (hs.opcode2 & 0xF0) == 0x80
            {
                return Err(format!(
                    "Unsupported instruction for relocation at address: {:p}",
                    addr
                ));
            }

            addr = ip;
            min_len = min_len.saturating_sub(hs.len as usize);
        }
    }

    Ok(AnalysisResult {
        instruction_boundary: total_len,
        nop_padding: total_len.saturating_sub(min_boundary),
        relocation_list,
    })
}

/// Insert an absolute jump instruction at `src` that jumps to `dst`.
/// Instruction boundary will be determined automatically with the use of an disassembler.
/// The overwritten code will be padded with NOPs if the jump instruction is smaller than the overwritten code.
pub unsafe fn absolute_jump(src: *mut (), dst: *const ()) -> Result<(), String> {
    let analysis_result = analyze(src, mem::ABSOLUTE_JUMP_OPCODES.len())?;

    if analysis_result.instruction_boundary < mem::ABSOLUTE_JUMP_OPCODES.len() {
        return Err(
            "Instruction boundary is too small for the absolute jump instruction!".to_string(),
        );
    }

    // Change `src` memory protection to allow reading, writing and executing.
    let mut old_protect = PAGE_PROTECTION_FLAGS(0);
    unsafe {
        VirtualProtect(
            src as *mut _,
            analysis_result.instruction_boundary,
            PAGE_EXECUTE_READWRITE,
            &mut old_protect,
        )
        .map_err(|_| "Failed to change memory protection!".to_string())?;
    }

    // Write the jump instruction to the source address.
    // Fill the rest with NOPs if necessary.
    unsafe {
        mem::absolute_jump(src, dst)?;
        mem::nop(
            src.byte_add(mem::ABSOLUTE_JUMP_OPCODES.len()),
            analysis_result.nop_padding,
        );
    }

    // Restore `src`'s original memory protection.
    unsafe {
        VirtualProtect(
            src as *mut _,
            analysis_result.instruction_boundary,
            old_protect,
            &mut old_protect,
        )
        .map_err(|_| "Failed to restore memory protection!".to_string())?;
    }

    Ok(())
}

/// The trampoline will be allocated in the heap and the caller is responsible
/// for removing it after use.
pub unsafe fn create_trampoline(src: *mut (), dst: *const ()) -> Result<TrampolineHook, String> {
    let analysis_result = analyze(src, mem::ABSOLUTE_JUMP_OPCODES.len())?;

    if analysis_result.instruction_boundary < mem::ABSOLUTE_JUMP_OPCODES.len() {
        return Err(
            "Instruction boundary is too small for installing an absolute jump instruction!"
                .to_string(),
        );
    }

    dprintln!(
        "Instruction boundary for trampoline: {} bytes",
        analysis_result.instruction_boundary
    );

    // Calculate extra size needed for trampoline in case there are relocations that needs to be fixed up.
    let mut extra_size: usize = 0;

    for entry in &analysis_result.relocation_list {
        let size_diff = mem::ABSOLUTE_JUMP_OPCODES.len().saturating_sub(entry.size);
        extra_size = extra_size.saturating_add(size_diff);
    }

    dprintln!("Extra size needed for trampoline: {} bytes", extra_size);

    // Allocate memory for the trampoline.
    let trampoline_size =
        analysis_result.instruction_boundary + extra_size + mem::ABSOLUTE_JUMP_OPCODES.len();
    dprintln!("Total trampoline size: {} bytes", trampoline_size);

    unsafe {
        // Allocate memory for the trampoline with read, write and execute permissions.
        let trampoline = VirtualAlloc(
            None,
            trampoline_size,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        ) as *mut u8;

        if trampoline.is_null() {
            return Err("Failed to allocate memory for trampoline!".to_string());
        }

        //? To keep the relocations simple, we will first copy the stolen instructions as is, then replace the relative address instructions
        //? in the trampoline with absolute jumps to the original destinations, and then finally we will add an absolute jump to the end of
        //? the trampoline which will jump back to the original location and continue execution normally.
        let src = src as *mut u8;
        let dst = dst as *mut u8;

        // Copy stolen bytes to the trampoline.
        std::ptr::copy_nonoverlapping::<u8>(src, trampoline, analysis_result.instruction_boundary);

        // Append a jump back to the original location just after the stolen bytes.
        let opcodes = mem::get_absolute_jump_opcodes(
            dst.add(analysis_result.instruction_boundary) as *const ()
        );
        std::ptr::copy_nonoverlapping::<u8>(
            opcodes.as_ptr(),
            trampoline.add(analysis_result.instruction_boundary),
            opcodes.len(),
        );
        dprintln!("Trampoline created at address: {:p}", trampoline);

        // Fix up relocations in the trampoline.
        let mut reloc_offset_correction: usize = 0;

        for entry in &analysis_result.relocation_list {
            dprintln!("Fixing up relocation entry:\n{:#?}", entry);

            // Calculate the address in the trampoline where the relocation needs to be fixed.
            let reloc_target_addr =
                trampoline.add(entry.offset.saturating_add(reloc_offset_correction));

            // Move the bytes coming after the relocation target.
            let reloc_src = reloc_target_addr.add(entry.size);
            let reloc_dst = reloc_target_addr.add(mem::ABSOLUTE_JUMP_OPCODES.len());
            let byte_count = trampoline_size - (reloc_dst.byte_offset_from(reloc_src) as usize);
            dprintln!(
                "Relocation target: {:p}, source: {:p}, destination: {:p}, byte to move: {} bytes",
                reloc_target_addr,
                reloc_src,
                reloc_dst,
                byte_count
            );
            std::ptr::copy::<u8>(reloc_src, reloc_dst, byte_count);

            // Write an absolute jump/call to the original destination.
            if entry.instruction == 0xE8 {
                std::ptr::copy_nonoverlapping::<u8>(
                    mem::get_absolute_call_opcodes(entry.absolute_addr as *const ()).as_ptr(),
                    reloc_target_addr,
                    mem::ABSOLUTE_CALL_OPCODES.len(),
                );
            } else if (entry.instruction & 0xFD) == 0xE9 {
                std::ptr::copy_nonoverlapping::<u8>(
                    mem::get_absolute_jump_opcodes(entry.absolute_addr as *const ()).as_ptr(),
                    reloc_target_addr,
                    mem::ABSOLUTE_JUMP_OPCODES.len(),
                );
            } else {
                let _ = VirtualFree(trampoline as *mut _, 0, MEM_RELEASE);

                return Err(format!(
                    "Unsupported instruction for relocation at address: {:p}",
                    src.add(entry.offset)
                ));
            }

            dprintln!(
                "Relocation at offset 0x{:02X} fixed in trampoline to point to: {:p}",
                entry.offset + reloc_offset_correction,
                entry.absolute_addr
            );
            reloc_offset_correction = reloc_offset_correction
                .saturating_add(mem::ABSOLUTE_JUMP_OPCODES.len().saturating_sub(entry.size));
        }

        // Change trampoline memory protection to be read and execute.
        let mut old_protect = PAGE_PROTECTION_FLAGS(0);

        if VirtualProtect(
            trampoline as *mut _,
            trampoline_size,
            PAGE_EXECUTE_READ,
            &mut old_protect,
        )
        .is_err()
        {
            let _ = VirtualFree(trampoline as *mut _, 0, MEM_RELEASE);
            return Err("Failed to change trampoline memory protection!".to_string());
        }

        // Install an absolute jump at the `src` to the ``.
        absolute_jump(src as *mut (), dst as *const ())?;
        dprintln!("Hook installed at address: {:p} to jump to {:p}", src, dst);

        Ok(TrampolineHook {
            entry_addr: src as RawPtr,
            addr: trampoline as RawPtr,
            size: trampoline_size,
            relocation_list: analysis_result.relocation_list,
        })
    }
}

pub unsafe fn remove_trampoline(trampoline: TrampolineHook) -> Result<(), String> {
    if trampoline.addr == 0 || trampoline.entry_addr == 0 {
        return Err("Invalid address in trampoline!".to_string());
    }

    unsafe {
        // Change memory protection of the trampoline to allow writing back the original bytes to the source.
        let mut old_protect = PAGE_PROTECTION_FLAGS(0);

        VirtualProtect(
            trampoline.addr as *mut _,
            trampoline.size,
            PAGE_EXECUTE_READWRITE,
            &mut old_protect,
        )
        .map_err(|_| "Failed to change trampoline memory protection!".to_string())?;

        // Revert the relocations back to their original form in the trampoline before copying back to the source.
        let mut original_size = trampoline.size;

        for entry in &trampoline.relocation_list {
            dprintln!("Reverting relocation entry:\n{:#?}", entry);
            revert_relocation(&trampoline, entry)?;

            original_size = original_size
                .saturating_sub(mem::ABSOLUTE_JUMP_OPCODES.len().saturating_sub(entry.size));
        }

        // Subtract the absolute jump instruction at the end of the trampoline, which is used to jump back to the original function.
        original_size = original_size.saturating_sub(mem::ABSOLUTE_JUMP_OPCODES.len());
        dprintln!(
            "Original size of the stolen bytes to be restored: {} bytes",
            original_size
        );

        // Change memory protection to allow writing back the original bytes to the source.
        VirtualProtect(
            trampoline.entry_addr as *mut _,
            original_size,
            PAGE_EXECUTE_READWRITE,
            &mut old_protect,
        )
        .map_err(|_| "Failed to change source memory protection!".to_string())?;

        // Copy the original bytes back to the source.
        std::ptr::copy_nonoverlapping::<u8>(
            trampoline.addr as *const u8,
            trampoline.entry_addr as *mut u8,
            original_size,
        );

        // Restore original memory protection of the source.
        VirtualProtect(
            trampoline.entry_addr as *mut _,
            original_size,
            old_protect,
            &mut old_protect,
        )
        .map_err(|_| "Failed to restore source memory protection!".to_string())?;

        // Free the trampoline memory.
        VirtualFree(trampoline.addr as *mut _, 0, MEM_RELEASE)
            .map_err(|_| "Failed to free trampoline memory!".to_string())?;

        Ok(())
    }
}

unsafe fn revert_relocation(
    trampoline: &TrampolineHook,
    entry: &RelocationEntry,
) -> Result<(), String> {
    unsafe {
        let trampoline_addr = trampoline.addr as *mut u8;

        let reloc_start_addr = trampoline_addr.add(entry.offset);
        let reloc_end_addr = reloc_start_addr.add(mem::ABSOLUTE_JUMP_OPCODES.len());
        let trampoline_end_addr = trampoline_addr
            .add(trampoline.size)
            .sub(mem::ABSOLUTE_JUMP_OPCODES.len());

        dprintln!(
            "Reverting relocation at offset 0x{:02X} in trampoline, relocation start address: {:p}, relocation end address: {:p}, trampoline end address: {:p}",
            entry.offset,
            reloc_start_addr,
            reloc_end_addr,
            trampoline_end_addr
        );

        // Move the bytes coming after the relocation target back to their original position.
        let byte_count = trampoline_end_addr.byte_offset_from(reloc_end_addr) as usize;

        if byte_count > 0 {
            let reloc_src = reloc_end_addr;
            let reloc_dst = reloc_start_addr.add(entry.size);
            std::ptr::copy::<u8>(reloc_src, reloc_dst, byte_count);
        }

        // Write the original instruction back to the relocation target.
        reloc_start_addr.write(entry.instruction);

        // Restore the immediate value.
        std::ptr::copy(
            entry.immediate_val.to_ne_bytes().as_ptr(),
            reloc_start_addr.add(1),
            entry.size - 1,
        );

        Ok(())
    }
}

/// Hook an imported function in the IAT of the specified module. Returns the original function address if the hook is successful.
pub unsafe fn iat_hook(
    module_name: &str,
    function_name: &str,
    new_function: *const (),
) -> Result<*const (), String> {
    unsafe {
        if !module_name.ends_with(".dll") {
            return Err("Module name must end with .dll!".to_string());
        }

        let module_handle = GetModuleHandleA(PCSTR::null())
            .map_err(|_| "Couldn't get module handle!".to_string())?;

        if module_handle.is_invalid() {
            return Err("Module handle is invalid!".to_string());
        }

        let dos_header = module_handle.0 as *const IMAGE_DOS_HEADER;
        let nt_header =
            dos_header.byte_add((*dos_header).e_lfanew as usize) as *const IMAGE_NT_HEADERS64;

        if (*nt_header).Signature != IMAGE_NT_SIGNATURE {
            return Err("Invalid NT header signature!".to_string());
        }

        let mut current_import_descriptor = dos_header.byte_add(
            (*nt_header).OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT.0 as usize]
                .VirtualAddress as usize,
        ) as *const IMAGE_IMPORT_DESCRIPTOR;
        let import_descriptor_iter = std::iter::from_fn(|| {
            if current_import_descriptor.is_null()
                || (*current_import_descriptor).Anonymous.Characteristics == 0
            {
                None
            } else {
                current_import_descriptor = current_import_descriptor.add(1);
                Some(current_import_descriptor)
            }
        });

        for import_descriptor in import_descriptor_iter {
            let current_module_name = CStr::from_ptr(
                dos_header.byte_add((*import_descriptor).Name as usize) as *const i8,
            )
            .to_string_lossy();

            if !current_module_name.eq_ignore_ascii_case(module_name) {
                dprintln!(
                    "Current module name: {}, target module name: {}, skipping to next descriptor...",
                    current_module_name,
                    module_name
                );
                continue;
            }

            if (*import_descriptor).FirstThunk == 0
                || (*import_descriptor).Anonymous.OriginalFirstThunk == 0
            {
                dprintln!(
                    "Invalid import descriptor for module: {}, skipping to next descriptor...",
                    current_module_name
                );
                continue;
            }

            let mut thunk = dos_header.byte_add((*import_descriptor).FirstThunk as usize)
                as *mut IMAGE_THUNK_DATA64;
            let mut original_thunk = dos_header
                .byte_add((*import_descriptor).Anonymous.OriginalFirstThunk as usize)
                as *const IMAGE_THUNK_DATA64;

            while (*thunk).u1.Function != 0 {
                let import_by_name = (dos_header
                    .byte_add((*original_thunk).u1.AddressOfData as usize))
                    as *const IMAGE_IMPORT_BY_NAME;

                if (*original_thunk).u1.Ordinal & IMAGE_ORDINAL_FLAG64 != 0
                    || import_by_name.is_null()
                    || CStr::from_ptr((*import_by_name).Name.as_ptr()).to_string_lossy()
                        != function_name
                {
                    thunk = thunk.add(1);
                    original_thunk = original_thunk.add(1);
                    continue;
                }

                let mut old_protect = PAGE_PROTECTION_FLAGS(0);
                let mut mbi = std::mem::zeroed::<MEMORY_BASIC_INFORMATION>();

                if VirtualQuery(
                    Some(thunk as *const _),
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                ) == 0
                {
                    return Err("Failed to query memory information for IAT entry!".to_string());
                }

                VirtualProtect(
                    mbi.BaseAddress,
                    mbi.RegionSize,
                    PAGE_EXECUTE_READWRITE,
                    &mut old_protect,
                )
                .map_err(|_| "Failed to change memory protection for IAT entry!".to_string())?;

                let original_func = (*thunk).u1.Function as *const ();
                (*thunk).u1.Function = new_function as u64;

                VirtualProtect(
                    mbi.BaseAddress,
                    mbi.RegionSize,
                    mbi.Protect,
                    &mut old_protect,
                )
                .map_err(|_| "Failed to restore memory protection for IAT entry!".to_string())?;

                return Ok(original_func);
            }
        }

        Err("Failed to find the specified function in the IAT!".to_string())
    }
}

fn enum_threads() -> Result<Vec<u32>, String> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
            .map_err(|_| "Failed to create thread snapshot!".to_string())?;

        let mut thread_entry = std::mem::zeroed::<THREADENTRY32>();
        thread_entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;

        if Thread32First(snapshot, &mut thread_entry).is_err() {
            return Err("Failed to get first thread from snapshot!".to_string());
        }

        let mut thread_list = Vec::new();

        loop {
            if thread_entry.th32OwnerProcessID == GetCurrentProcessId()
                && thread_entry.th32ThreadID != GetCurrentThreadId()
            {
                thread_list.push(thread_entry.th32ThreadID);
            }

            if Thread32Next(snapshot, &mut thread_entry).is_err() {
                break;
            }
        }

        let _ = CloseHandle(snapshot);
        Ok(thread_list)
    }
}

pub unsafe fn freeze_threads(hook_addr: *const (), hook_size: usize) -> Result<Vec<u32>, String> {
    let thread_list = enum_threads()?;
    let mut frozen_threads = Vec::new();

    for thread_id in thread_list {
        unsafe {
            let thread_handle = OpenThread(
                THREAD_SUSPEND_RESUME
                    | THREAD_GET_CONTEXT
                    | THREAD_SET_CONTEXT
                    | THREAD_QUERY_INFORMATION,
                false,
                thread_id,
            )
            .map_err(|_| format!("Failed to open thread with ID: {}", thread_id))?;

            loop {
                let result = SuspendThread(thread_handle);

                if result == u32::MAX {
                    dprintln!("Failed to suspend thread with ID: {}", thread_id);
                    break;
                }

                // Thread is already suspended. Skip.
                if result > 0 {
                    // Not suspended by us. Increment its suspend count and skip.
                    ResumeThread(thread_handle);
                    break;
                }

                let mut ctx = std::mem::zeroed::<CONTEXT>();
                ctx.ContextFlags = CONTEXT_CONTROL_AMD64;

                if GetThreadContext(thread_handle, &mut ctx).is_err() {
                    dprintln!("Failed to get context of thread with ID: {}", thread_id);
                    ResumeThread(thread_handle);
                    break;
                }

                let ip = ctx.Rip;

                if ip >= hook_addr as u64 && ip < hook_addr.byte_add(hook_size) as u64 {
                    dprintln!(
                        "Thread with ID: {} is in the hook region. Waiting...",
                        thread_id
                    );

                    ResumeThread(thread_handle);
                    Sleep(10);
                    continue;
                }

                break;
            }

            frozen_threads.push(thread_id);
            let _ = CloseHandle(thread_handle);
        }
    }

    Ok(frozen_threads)
}

pub unsafe fn unfreeze_threads(thread_list: Vec<u32>) -> Result<(), String> {
    for thread_id in thread_list {
        unsafe {
            let thread_handle = OpenThread(THREAD_SUSPEND_RESUME, false, thread_id)
                .map_err(|_| format!("Failed to open thread with ID: {}", thread_id))?;

            if ResumeThread(thread_handle) == u32::MAX {
                dprintln!("Failed to resume thread with ID: {}", thread_id);
            }

            let _ = CloseHandle(thread_handle);
        }
    }

    Ok(())
}

/* -------------------------------------------------------------------------- */
/*                                    Tests                                   */
/* -------------------------------------------------------------------------- */
#[cfg(test)]
mod tests {
    use super::*;

    // TODO: Add more test codes.
    static TEST_CODE: [u8; 14] = [
        0x48, 0x83, 0xEC, 0x58, // sub rsp, 0x58
        0xE8, 0x47, 0xF7, 0xFF, 0xFF, // call RIP-0x3B9
        0x48, 0x8D, 0x4C, 0x24, 0x28, // lea rcx, [rsp+0x28]
    ];
    static TEST_ADDR: u64 = 0xDEADBEEF_CAFEC0DE;

    #[test]
    fn analyze_test() {
        let analysis_result = analyze(TEST_CODE.as_ptr() as *const (), 5).expect("analyze failed!");

        assert_eq!(analysis_result.instruction_boundary, 9);
        assert_eq!(analysis_result.nop_padding, 4);
        assert_eq!(analysis_result.relocation_list.len(), 1);

        let entry = &analysis_result.relocation_list[0];
        assert_eq!(entry.offset, 4);
        assert_eq!(entry.instruction, 0xE8);
        assert_eq!(entry.immediate_val, 0xFFFF_F747);
        assert_eq!(entry.size, 5);
        assert_eq!(
            entry.absolute_addr,
            (TEST_CODE.as_ptr() as usize + entry.offset + entry.size)
                .saturating_add_signed(entry.immediate_val as i32 as isize)
                as RawPtr
        );
    }

    #[test]
    fn absolute_jump_test() {
        let mut code = TEST_CODE;

        if code.len() < mem::ABSOLUTE_JUMP_OPCODES.len() {
            panic!("Test code must be at least as long as the absolute jump opcodes!");
        }

        let src = code.as_mut_ptr() as *mut ();
        let dst = TEST_ADDR as *const ();

        unsafe {
            absolute_jump(src, dst).expect("absolute_jump failed!");
        }

        assert_eq!(&code[0..2], &mem::ABSOLUTE_JUMP_OPCODES[0..2]);

        let expected_addr_bytes = (dst as u64).to_ne_bytes();
        assert_eq!(
            &code[mem::get_absolute_jump_addr_offset_range()],
            &expected_addr_bytes
        );

        assert_eq!(
            &code[10..mem::ABSOLUTE_JUMP_OPCODES.len()],
            &mem::ABSOLUTE_JUMP_OPCODES[10..mem::ABSOLUTE_JUMP_OPCODES.len()]
        );

        let nop_count = code.len() - mem::ABSOLUTE_JUMP_OPCODES.len();

        if nop_count > 0 {
            assert_eq!(
                &code[mem::ABSOLUTE_JUMP_OPCODES.len()..],
                vec![0x90; nop_count].as_slice()
            );
        }
    }

    #[test]
    fn create_trampoline_test() {
        let mut code = TEST_CODE;
        let src = code.as_mut_ptr() as *mut ();
        let dst = TEST_ADDR as *const ();

        let analysis_result =
            analyze(src, mem::ABSOLUTE_JUMP_OPCODES.len()).expect("analyze failed!");
        let trampoline_hook =
            unsafe { create_trampoline(src, dst).expect("create_trampoline failed!") };

        // Check the trampoline hook information.
        assert_eq!(trampoline_hook.entry_addr, src as RawPtr);
        assert!(trampoline_hook.addr != 0);
        assert!(trampoline_hook.size > 0);

        // Check if absolute jump to the destination is correctly written at the `src`.
        let opcode = mem::get_absolute_jump_opcodes(dst);
        assert_eq!(
            unsafe { std::slice::from_raw_parts(src as *const u8, opcode.len()) },
            &opcode
        );

        // Check if NOP padding is correctly written after the jump instruction at the `src`.
        assert_eq!(
            analysis_result.nop_padding,
            analysis_result
                .instruction_boundary
                .saturating_sub(opcode.len())
        );
        assert_eq!(
            unsafe {
                std::slice::from_raw_parts(
                    (src as *const u8).add(opcode.len()),
                    analysis_result.nop_padding,
                )
            },
            vec![0x90; analysis_result.nop_padding].as_slice()
        );

        // Check if relocations are correctly fixed up in the trampoline.
        let mut reloc_offset_correction: usize = 0;

        for entry in &analysis_result.relocation_list {
            let expected_opcodes = if entry.instruction == 0xE8 {
                mem::get_absolute_call_opcodes(entry.absolute_addr as *const ())
            } else if (entry.instruction & 0xFD) == 0xE9 {
                mem::get_absolute_jump_opcodes(entry.absolute_addr as *const ())
            } else {
                panic!("Found unsupported instruction in relocation entry!");
            };

            assert_eq!(
                unsafe {
                    std::slice::from_raw_parts(
                        (trampoline_hook.addr as *const u8)
                            .add(entry.offset + reloc_offset_correction),
                        expected_opcodes.len(),
                    )
                },
                &expected_opcodes
            );

            reloc_offset_correction = reloc_offset_correction
                .saturating_add(expected_opcodes.len().saturating_sub(entry.size));
        }

        // Check if stolen bytes are correctly copied to the trampoline.
        // Revert the relocations in the trampoline to get the original stolen bytes,
        // then compare them with the original entry.
        unsafe {
            let mut old_protect = PAGE_PROTECTION_FLAGS(0);
            VirtualProtect(
                trampoline_hook.addr as *const _,
                trampoline_hook.size,
                PAGE_EXECUTE_READWRITE,
                &mut old_protect,
            )
            .expect("VirtualProtect failed!");
        }

        for entry in &trampoline_hook.relocation_list {
            unsafe {
                revert_relocation(&trampoline_hook, entry)
                    .expect("Failed to revert relocation in trampoline!");

                let trampoline_addr = trampoline_hook.addr as *const u8;
                assert_eq!(
                    (trampoline_addr.add(entry.offset)).read(),
                    entry.instruction
                );
                assert_eq!(
                    std::slice::from_raw_parts(
                        trampoline_addr.add(entry.offset + 1),
                        entry.size - 1,
                    ),
                    &entry.immediate_val.to_ne_bytes()[..entry.size - 1]
                );
            }
        }
    }

    #[test]
    fn remove_trampoline_test() {
        let original_code = TEST_CODE;
        let mut code = original_code;

        let src = code.as_mut_ptr() as *mut ();
        let dst = TEST_ADDR as *const ();

        unsafe {
            let trampoline_hook = create_trampoline(src, dst).expect("create_trampoline failed!");
            remove_trampoline(trampoline_hook).expect("remove_trampoline failed!");

            // Check if the original bytes are correctly restored at the `src`.
            assert_eq!(
                std::slice::from_raw_parts(src as *const u8, code.len()),
                &original_code
            );
        }
    }

    #[test]
    fn freeze_unfreeze_threads_test() {
        let hook_addr = TEST_ADDR as *const ();
        let hook_size = 0x100; // Arbitrary size for the hook region

        unsafe {
            let frozen_threads =
                freeze_threads(hook_addr, hook_size).expect("freeze_threads failed!");
            unfreeze_threads(frozen_threads).expect("unfreeze_threads failed!");
        }
    }
}

#[cfg(test)]
mod iat_tests {
    use super::*;
    use std::sync::OnceLock;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{MB_OK, MESSAGEBOX_RESULT, MessageBoxA};
    use windows::core::PCSTR;

    type MessageBoxAPtr = unsafe extern "system" fn(HWND, PCSTR, PCSTR, u32) -> i32;
    static ORIGINAL_MESSAGEBOXA: OnceLock<MessageBoxAPtr> = OnceLock::new();

    extern "C" fn iat_hook_func() -> MESSAGEBOX_RESULT {
        unsafe {
            let original_func = ORIGINAL_MESSAGEBOXA
                .get()
                .expect("Original function address is not set in the hook function!");

            original_func(
                HWND(std::ptr::null_mut()),
                PCSTR::from_raw(c"Hello from hooked function!".as_ptr() as *const _),
                PCSTR::from_raw(c"Hooked MessageBoxA".as_ptr() as *const _),
                MB_OK.0,
            );

            MESSAGEBOX_RESULT(0x1BADC0DE)
        }
    }

    #[test]
    fn iat_hook_test() {
        unsafe {
            let original_func = iat_hook("user32.dll", "MessageBoxA", iat_hook_func as *const ())
                .expect("IAT hook failed!");

            let original_func_ptr: MessageBoxAPtr = std::mem::transmute(original_func);
            ORIGINAL_MESSAGEBOXA
                .set(original_func_ptr)
                .expect("Failed to set original function address in the hook function!");

            let result = MessageBoxA(
                None,
                PCSTR::from_raw(c"Hello world!".as_ptr() as *const _),
                PCSTR::from_raw(c"Test MessageBoxA".as_ptr() as *const _),
                MB_OK,
            );

            assert_eq!(result, MESSAGEBOX_RESULT(0x1BADC0DE));
        }
    }
}
