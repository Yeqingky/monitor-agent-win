use super::*;
use std::{os::windows::ffi::OsStrExt, ptr::null};
use windows_sys::Win32::{
    Foundation::{LocalFree, ERROR_MORE_DATA},
    System::Services::*,
    UI::Shell::CommandLineToArgvW,
};

pub struct Installation {
    pub name: String,
    pub config: PathBuf,
    pub running: bool,
}

unsafe fn wide_string(ptr: *const u16) -> OsString {
    let mut len = 0;
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    unsafe { OsString::from_wide(std::slice::from_raw_parts(ptr, len)) }
}

// QueryServiceConfig returns the entire ImagePath, including quoted options.
fn command_line(command: &Path) -> Result<Vec<OsString>> {
    let wide: Vec<_> = command.as_os_str().encode_wide().chain([0]).collect();
    let mut count = 0;
    let argv = unsafe { CommandLineToArgvW(wide.as_ptr(), &mut count) };
    if argv.is_null() {
        return Err(std::io::Error::last_os_error().into());
    }
    let args = (0..count as usize).map(|i| unsafe { wide_string(*argv.add(i)) }).collect();
    unsafe {
        LocalFree(argv.cast());
    }
    Ok(args)
}

pub fn installation(name: &str, command: &Path, running: bool) -> Result<Option<Installation>> {
    let args = command_line(command)?;
    if !args.first().is_some_and(|exe| exe.eq_ignore_ascii_case(installed_binary_path().as_os_str()))
        || !args.get(1).is_some_and(|arg| arg == "service")
    {
        return Ok(None);
    }
    validate_service_name(name)?;
    let config = args[2..]
        .windows(2)
        .find(|pair| pair[0] == "--config")
        .map(|pair| PathBuf::from(&pair[1]))
        .unwrap_or_else(|| default_config_path(name));
    Ok(Some(Installation { name: name.to_owned(), config, running }))
}

pub fn installed() -> Result<Vec<Installation>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ENUMERATE_SERVICE) };
    if scm.is_null() {
        return Err(std::io::Error::last_os_error().into());
    }
    let result = enumerate(scm, &manager);
    unsafe {
        CloseServiceHandle(scm);
    }
    result
}

fn enumerate(scm: SC_HANDLE, manager: &ServiceManager) -> Result<Vec<Installation>> {
    let mut found = Vec::new();
    let mut resume = 0;
    // The SCM fills the aligned buffer with records followed by UTF-16 names.
    let mut buffer =
        vec![ENUM_SERVICE_STATUS_PROCESSW::default(); 256 * 1024 / size_of::<ENUM_SERVICE_STATUS_PROCESSW>()];
    loop {
        let (mut needed, mut count) = (0, 0);
        let done = unsafe {
            EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_STATE_ALL,
                buffer.as_mut_ptr().cast(),
                size_of_val(buffer.as_slice()) as u32,
                &mut needed,
                &mut count,
                &mut resume,
                null(),
            )
        } != 0;
        if !done {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_MORE_DATA as i32) || count == 0 {
                return Err(error.into());
            }
        }
        for record in &buffer[..count as usize] {
            let name = unsafe { wide_string(record.lpServiceName) };
            let Ok(service) = manager.open_service(&name, ServiceAccess::QUERY_CONFIG) else { continue };
            let Ok(config) = service.query_config() else { continue };
            if let Some(entry) = installation(
                &name.to_string_lossy(),
                &config.executable_path,
                record.ServiceStatusProcess.dwCurrentState != SERVICE_STOPPED,
            )? {
                found.push(entry);
            }
        }
        if done {
            return Ok(found);
        }
    }
}

#[test]
fn detects_custom_config_from_image_path() {
    let cmd = format!(
        r#""{}" service --config "D:\My Agent\custom.env" --service-name other"#,
        installed_binary_path().display()
    );
    let entry = installation("other", Path::new(&cmd), true).unwrap().unwrap();
    assert_eq!(entry.config, Path::new(r"D:\My Agent\custom.env"));
    assert!(installation("other", Path::new("other.exe service"), false).unwrap().is_none());
}

pub fn set_start(name: &str, start: ServiceStartType) -> Result<()> {
    let service = open_service(name, ServiceAccess::CHANGE_CONFIG)?;
    let success = unsafe {
        ChangeServiceConfigW(
            service.raw_handle(),
            SERVICE_NO_CHANGE,
            start.to_raw(),
            SERVICE_NO_CHANGE,
            null(),
            null(),
            std::ptr::null_mut(),
            null(),
            null(),
            null(),
            null(),
        )
    };
    if success == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
