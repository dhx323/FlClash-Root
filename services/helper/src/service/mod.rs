#[cfg(any(target_os = "android", test))]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub mod android;
#[cfg_attr(target_os = "android", allow(dead_code))]
pub mod hub;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(any(all(feature = "windows-service", target_os = "windows"), test))]
pub mod owner;
#[cfg(all(feature = "windows-service", target_os = "windows"))]
pub mod peer;
#[cfg(all(feature = "windows-service", target_os = "windows"))]
pub mod windows;
