//! Standalone native initialization fixture. The created window is never shown.
use std::ffi::c_void;
use std::io::Write;
#[link(name="kernel32")]
unsafe extern "system" {
    fn GetCurrentThreadId() -> u32;
    fn GetLastError() -> u32;
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
}
#[link(name="user32")]
unsafe extern "system" {
    fn GetProcessWindowStation() -> *mut c_void;
    fn GetThreadDesktop(thread: u32) -> *mut c_void;
    fn GetUserObjectInformationW(object: *mut c_void, index: i32, value: *mut c_void, bytes: u32, needed: *mut u32) -> i32;
    fn OpenDesktopW(name: *const u16, flags: u32, inherit: i32, access: u32) -> *mut c_void;
    fn CloseDesktop(desktop: *mut c_void) -> i32;
    fn SwitchDesktop(desktop: *mut c_void) -> i32;
    fn CreateWindowExW(ex: u32, class: *const u16, title: *const u16, style: u32, x:i32,y:i32,w:i32,h:i32,
        parent: *mut c_void, menu: *mut c_void, instance: *mut c_void, param: *const c_void) -> *mut c_void;
    fn DestroyWindow(window: *mut c_void) -> i32;
}
#[link(name="bcrypt")]
unsafe extern "system" {
    fn BCryptOpenAlgorithmProvider(handle: *mut *mut c_void, algorithm: *const u16, implementation: *const u16, flags: u32) -> i32;
    fn BCryptCloseAlgorithmProvider(handle: *mut c_void, flags: u32) -> i32;
}
fn wide(value:&str)->Vec<u16> { value.encode_utf16().chain(Some(0)).collect() }
unsafe fn name(object:*mut c_void)->String {
    let mut needed=0;
    unsafe { GetUserObjectInformationW(object,2,std::ptr::null_mut(),0,&mut needed); }
    assert!(needed>=2);
    let mut buffer=vec![0u16; (needed as usize).div_ceil(2)];
    assert_ne!(unsafe { GetUserObjectInformationW(object,2,buffer.as_mut_ptr().cast(),needed,&mut needed) },0);
    String::from_utf16_lossy(&buffer[..buffer.iter().position(|c|*c==0).unwrap()])
}
fn main() { unsafe {
    println!("main-started"); std::io::stdout().flush().unwrap();
    println!("station={}",name(GetProcessWindowStation()));
    println!("desktop={}",name(GetThreadDesktop(GetCurrentThreadId())));
    std::io::stdout().flush().unwrap();
    let window=CreateWindowExW(0,wide("STATIC").as_ptr(),wide("sandbox-initialization-probe").as_ptr(),0,
        0,0,1,1,std::ptr::null_mut(),std::ptr::null_mut(),GetModuleHandleW(std::ptr::null()),std::ptr::null());
    assert!(!window.is_null(),"CreateWindowExW error {}",GetLastError());
    assert_ne!(DestroyWindow(window),0);
    println!("user32-window=ok");
    let mut algorithm=std::ptr::null_mut();
    assert_eq!(BCryptOpenAlgorithmProvider(&mut algorithm,wide("SHA256").as_ptr(),std::ptr::null(),0),0);
    assert_eq!(BCryptCloseAlgorithmProvider(algorithm,0),0);
    println!("cng=ok");
    let mut flags=[0u32;3]; let mut size=0;
    assert_ne!(GetUserObjectInformationW(GetProcessWindowStation(),1,flags.as_mut_ptr().cast(),12,&mut size),0);
    assert_eq!(flags[2]&1,0,"refuse to attempt switching a visible station");
    let leaf=std::env::args().nth(1).unwrap();
    let switch=OpenDesktopW(wide(&leaf).as_ptr(),0,0,0x100); // DESKTOP_SWITCHDESKTOP
    if switch.is_null() { println!("switch-denied={}",GetLastError()); }
    else {
        assert_eq!(SwitchDesktop(switch),0,"noninteractive station unexpectedly switched");
        println!("switch-denied={}",GetLastError()); CloseDesktop(switch);
    }
} }
