// This tool uses various APIs to elevate into TrustedInstaller and spawn a shell or other process.
// This tool requires administrator privileges and does not attempt to elevate in a hacky way.

// If no parameters are provided, this tool will spawn Powershell.
// You can specify what process to start by naming the process as the first parameter.
// All other parameters are ignored.

// This code does not attempt to shutdown the TrustedInstaller service because it automatically shuts itself down after a short time.

use std::ptr;
use std::mem;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Services::CloseServiceHandle;
use windows::core::{Result, PCSTR, PSTR};
use windows::Win32::Foundation::{HANDLE, BOOL, INVALID_HANDLE_VALUE, ERROR_SUCCESS, ERROR_SERVICE_ALREADY_RUNNING};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_INFORMATION, PROCESS_CREATE_PROCESS, 
    InitializeProcThreadAttributeList, UpdateProcThreadAttribute,
    DeleteProcThreadAttributeList, CreateProcessA, STARTUPINFOEXA, STARTUPINFOA, 
    LPPROC_THREAD_ATTRIBUTE_LIST, EXTENDED_STARTUPINFO_PRESENT, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, CREATE_NEW_CONSOLE
};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::System::Memory::HeapAlloc;
use windows::Win32::System::Memory::HEAP_ZERO_MEMORY;
use windows::Win32::System::Memory::GetProcessHeap;
use windows::Win32::System::Services::{OpenSCManagerA, SC_MANAGER_CONNECT, OpenServiceA, SERVICE_START, StartServiceA};
use windows::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, TH32CS_SNAPPROCESS, PROCESSENTRY32, Process32First, Process32Next};

fn start_ti_service() -> Result<()> {
    unsafe{
        let scm_handle = 
            OpenSCManagerA(
                None,
                None,
                SC_MANAGER_CONNECT,
            )?;
        
        let ti_service = 
            OpenServiceA(
                scm_handle, 
                PCSTR::from_raw("TrustedInstaller\0".as_ptr() as *const u8), 
                SERVICE_START
            )?;

        if ti_service.is_invalid() {
            println!("Failed to open service.");
            return Err(windows_result::Error::new(ERROR_SUCCESS.into(), "Failed to open service."))
        }

        let result = StartServiceA(
            ti_service,
            None
        );

        match result {
            Ok(_) => {
                ()
            } Err(e) => {
                if e.code() != ERROR_SERVICE_ALREADY_RUNNING.into() {
                    println!("Failed to start service.");
                    return Err(windows_result::Error::new(ERROR_SUCCESS.into(), "Failed to start service."))
                }
            }
        }

        let _ = CloseServiceHandle(scm_handle);
        let _ = CloseServiceHandle(ti_service);
    }

    Ok(())
}

fn get_ti_pid_by_process_name() -> Result<u32>{
    unsafe {
        let name = "TrustedInstaller.exe";
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)?;
        if snapshot == INVALID_HANDLE_VALUE {
            println!("CreateToolhelp32Snapshot: INVALID_HANDLE_VALUE");
        }
    
        let mut entry: PROCESSENTRY32 = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32>() as u32;

        match Process32First(snapshot, &mut entry) {
            Ok(_) => {
                loop {
                    
                    let process_name = std::str::from_utf8_unchecked(std::mem::transmute(&entry.szExeFile as &[i8])).to_string();
                    if process_name.to_lowercase().contains(&name.to_lowercase()){
                        println!("{} {}", name, entry.th32ProcessID);
                        let _ = CloseHandle(snapshot);
                        return Ok(entry.th32ProcessID)
                    }
                    // Reset the Memory
                    entry = std::mem::zeroed();
                    entry.dwSize = std::mem::size_of::<PROCESSENTRY32>() as u32;

                    match Process32Next(snapshot, &mut entry) {
                        Ok(_) => {
                            ()
                        } Err(_) => {
                            println!("{}", format!("Could not find the process {}!", name));
                            let _ = CloseHandle(snapshot);
                            return Err(windows_result::Error::new(ERROR_SUCCESS.into(), format!("Could not find the process {}!", name)));
                        }
                    }
                }
            } Err(_) => {
                println!("Could not enumerate processes!");
                let _ = CloseHandle(snapshot);
                return Err(windows_result::Error::new(ERROR_SUCCESS.into(), "Could not enumerate processes!"))
            }
        }
    }
}

fn main() -> Result<()> {
    unsafe {
        start_ti_service()?;
        let ti_pid = get_ti_pid_by_process_name()?;

        let mut pi = PROCESS_INFORMATION::default();

        let mut cmdline_buf: Vec<u8> = match std::env::args().nth(1) {
            None => b"powershell.exe\0".to_vec(),
            Some(arg1) => {
                let mut v = arg1.into_bytes();
                v.push(0); // NUL-terminate
                v
            }
        };
        let lp_command_line = PSTR::from_raw(cmdline_buf.as_mut_ptr());
        let mut size: usize = 0;

        // First call to get the size of the attribute list
        let _ = InitializeProcThreadAttributeList(windows::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST(ptr::null_mut()), 1, 0, &mut size);
        if size == 0 {
            return Err(windows::core::Error::from_win32());
        }

        let lp_attribute_list = LPPROC_THREAD_ATTRIBUTE_LIST(HeapAlloc(GetProcessHeap()?, HEAP_ZERO_MEMORY, size));
        if lp_attribute_list.0.is_null() {
            return Err(windows::core::Error::from_win32());
        }

        // Initialize the attribute list
        InitializeProcThreadAttributeList(lp_attribute_list, 1, 0, &mut size)?;

        let mut si = STARTUPINFOEXA {
            StartupInfo: STARTUPINFOA {
                cb: mem::size_of::<STARTUPINFOEXA>() as u32,
                ..Default::default()
            },
            lpAttributeList: lp_attribute_list,
        };

        let h_parent = OpenProcess(
            PROCESS_CREATE_PROCESS,
            BOOL(0),
            ti_pid
        )?;

        // Update the attribute list with the parent process attribute
        UpdateProcThreadAttribute(
            si.lpAttributeList,
            0,
            PROC_THREAD_ATTRIBUTE_PARENT_PROCESS as usize,
            Some(&h_parent as *const _ as *mut _),
            mem::size_of::<HANDLE>(),
            None,
            None
        )?;

        // Create the process with the specified startup info
        CreateProcessA(
            PSTR::null(),
            lp_command_line,
            Some(&SECURITY_ATTRIBUTES::default()),
            Some(&SECURITY_ATTRIBUTES::default()),
            BOOL(0),
            EXTENDED_STARTUPINFO_PRESENT | CREATE_NEW_CONSOLE,
            None,
            PSTR::null(),
            &mut si.StartupInfo,
            &mut pi
        )?;

        // Cleanup
        DeleteProcThreadAttributeList(si.lpAttributeList);

        println!("Process created successfully!");

        let _ = CloseHandle(h_parent);
    }

    Ok(())
}
