//! Thin, safe wrapper over librtlsdr.
//!
//! Replaces the `rtlsdr_mt` / `rtlsdr_sys` crates, which do not expose every
//! call rtl_tcp needs (IF gain, test mode, RTL AGC on its own, direct sampling,
//! offset tuning, crystal frequencies, bias tee, tuner type).
//!
//! As in `rtlsdr_mt`, a device is split into a [`Controller`] and a [`Reader`]
//! sharing one handle, so samples can be read on one thread while another
//! changes settings. librtlsdr supports this; upstream rtl_tcp does the same.
//!
//! Requires librtlsdr 0.6.0 or newer (for `rtlsdr_set_bias_tee`).

use std::ffi::{c_int, c_uchar, c_void};
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

mod ffi {
    use std::ffi::{c_char, c_int, c_uchar, c_void};

    /// Opaque `rtlsdr_dev_t *`.
    pub type Dev = *mut c_void;
    pub type ReadAsyncCb = extern "C" fn(buf: *mut c_uchar, len: u32, ctx: *mut c_void);

    // build.rs checks the version and adds the search path. The attribute is
    // needed too: the binaries compile these modules themselves rather than
    // linking the library target, and build-script link flags only reach it.
    #[link(name = "rtlsdr")]
    extern "C" {
        pub fn rtlsdr_get_device_count() -> u32;
        pub fn rtlsdr_get_device_usb_strings(
            index: u32,
            manufact: *mut c_char,
            product: *mut c_char,
            serial: *mut c_char,
        ) -> c_int;
        pub fn rtlsdr_open(dev: *mut Dev, index: u32) -> c_int;
        pub fn rtlsdr_close(dev: Dev) -> c_int;
        pub fn rtlsdr_reset_buffer(dev: Dev) -> c_int;

        pub fn rtlsdr_set_center_freq(dev: Dev, freq: u32) -> c_int;
        pub fn rtlsdr_set_sample_rate(dev: Dev, rate: u32) -> c_int;
        pub fn rtlsdr_set_freq_correction(dev: Dev, ppm: c_int) -> c_int;

        pub fn rtlsdr_get_tuner_type(dev: Dev) -> c_int;
        pub fn rtlsdr_get_tuner_gains(dev: Dev, gains: *mut c_int) -> c_int;
        pub fn rtlsdr_set_tuner_gain(dev: Dev, gain: c_int) -> c_int;
        pub fn rtlsdr_set_tuner_gain_mode(dev: Dev, manual: c_int) -> c_int;
        pub fn rtlsdr_set_tuner_if_gain(dev: Dev, stage: c_int, gain: c_int) -> c_int;

        pub fn rtlsdr_set_testmode(dev: Dev, on: c_int) -> c_int;
        pub fn rtlsdr_set_agc_mode(dev: Dev, on: c_int) -> c_int;
        pub fn rtlsdr_set_direct_sampling(dev: Dev, on: c_int) -> c_int;
        pub fn rtlsdr_set_offset_tuning(dev: Dev, on: c_int) -> c_int;
        pub fn rtlsdr_set_xtal_freq(dev: Dev, rtl_freq: u32, tuner_freq: u32) -> c_int;
        pub fn rtlsdr_set_bias_tee(dev: Dev, on: c_int) -> c_int;

        pub fn rtlsdr_read_async(
            dev: Dev,
            cb: ReadAsyncCb,
            ctx: *mut c_void,
            buf_num: u32,
            buf_len: u32,
        ) -> c_int;
        pub fn rtlsdr_cancel_async(dev: Dev) -> c_int;
    }
}

/// A librtlsdr call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceError {
    /// The librtlsdr function that failed.
    pub op: &'static str,
    /// Its return code.
    pub code: i32,
}

impl fmt::Display for DeviceError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} failed (code {})", self.op, self.code)
    }
}

impl std::error::Error for DeviceError {}

pub type Result<T> = std::result::Result<T, DeviceError>;

fn check(op: &'static str, code: c_int) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(DeviceError { op, code })
    }
}

/// Tuner chip, numbered as librtlsdr's `enum rtlsdr_tuner` and as sent in the
/// rtl_tcp connect header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunerType {
    Unknown = 0,
    E4000 = 1,
    Fc0012 = 2,
    Fc0013 = 3,
    Fc2580 = 4,
    R820t = 5,
    R828d = 6,
}

impl TunerType {
    pub fn from_raw(raw: i32) -> Self {
        match raw {
            1 => Self::E4000,
            2 => Self::Fc0012,
            3 => Self::Fc0013,
            4 => Self::Fc2580,
            5 => Self::R820t,
            6 => Self::R828d,
            _ => Self::Unknown,
        }
    }
}

/// A connected RTL-SDR, as reported by its USB descriptor strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub index: u32,
    pub manufacturer: String,
    pub product: String,
    pub serial: String,
}

/// List connected RTL-SDR devices. Devices whose strings can't be read (for
/// example, one already opened by another process) have empty strings.
pub fn list_devices() -> Vec<DeviceInfo> {
    let count = unsafe { ffi::rtlsdr_get_device_count() };
    (0..count)
        .map(|index| {
            // librtlsdr writes at most 256 bytes (NUL included) to each.
            let mut m = [0 as std::ffi::c_char; 256];
            let mut p = [0 as std::ffi::c_char; 256];
            let mut s = [0 as std::ffi::c_char; 256];
            let ok = unsafe {
                ffi::rtlsdr_get_device_usb_strings(
                    index,
                    m.as_mut_ptr(),
                    p.as_mut_ptr(),
                    s.as_mut_ptr(),
                )
            } == 0;
            let text = |buf: &[std::ffi::c_char; 256]| {
                if !ok {
                    return String::new();
                }
                // SAFETY: zero-initialised, so NUL-terminated even if unwritten.
                unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }
                    .to_string_lossy()
                    .into_owned()
            };
            DeviceInfo {
                index,
                manufacturer: text(&m),
                product: text(&p),
                serial: text(&s),
            }
        })
        .collect()
}

/// Why [`select_device`] found no device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectError {
    NoDevices,
    NotFound(String),
    /// A serial prefix or suffix matched more than one device.
    Ambiguous(String, Vec<DeviceInfo>),
}

impl fmt::Display for SelectError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::NoDevices => write!(f, "no RTL-SDR devices found"),
            Self::NotFound(spec) => write!(
                f,
                "no RTL-SDR device with index or serial matching \"{spec}\""
            ),
            Self::Ambiguous(spec, devs) => {
                write!(f, "\"{spec}\" matches several devices:")?;
                for d in devs {
                    write!(f, " [{}] serial \"{}\";", d.index, d.serial)?;
                }
                write!(f, " give the full serial or the index")
            }
        }
    }
}

impl std::error::Error for SelectError {}

/// Pick a device from `--device`, the way upstream rtl_tcp's
/// `verbose_device_search` does, trying in order:
/// 1. a decimal index, if it is in range;
/// 2. an exact serial match (the first, if several devices share it);
/// 3. a serial prefix; 4. a serial suffix.
///
/// Unlike upstream, a prefix or suffix matching several devices is an error
/// rather than silently picking the first.
pub fn select_device(spec: &str, devices: &[DeviceInfo]) -> std::result::Result<u32, SelectError> {
    if devices.is_empty() {
        return Err(SelectError::NoDevices);
    }
    if !spec.is_empty() && spec.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(i) = spec.parse::<u32>() {
            if let Some(d) = devices.iter().find(|d| d.index == i) {
                return Ok(d.index);
            }
        }
    }
    if spec.is_empty() {
        return Err(SelectError::NotFound(String::new()));
    }
    if let Some(d) = devices.iter().find(|d| d.serial == spec) {
        return Ok(d.index);
    }
    let matchers: [fn(&str, &str) -> bool; 2] = [
        |serial, spec| serial.starts_with(spec),
        |serial, spec| serial.ends_with(spec),
    ];
    for matches in matchers {
        let found: Vec<_> = devices
            .iter()
            .filter(|d| !spec.is_empty() && !d.serial.is_empty() && matches(&d.serial, spec))
            .cloned()
            .collect();
        match found.len() {
            0 => continue,
            1 => return Ok(found[0].index),
            _ => return Err(SelectError::Ambiguous(spec.to_string(), found)),
        }
    }
    Err(SelectError::NotFound(spec.to_string()))
}

/// Owns the raw handle; closed when the last [`Controller`]/[`Reader`] drops.
struct Handle(ffi::Dev);

// librtlsdr serialises its own USB access; the handle may move between threads.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            ffi::rtlsdr_close(self.0);
        }
    }
}

/// Open device `index`, returning a controller and a sample reader.
pub fn open(index: u32) -> Result<(Controller, Reader)> {
    let mut dev: ffi::Dev = std::ptr::null_mut();
    check("rtlsdr_open", unsafe { ffi::rtlsdr_open(&mut dev, index) })?;
    let handle = Arc::new(Handle(dev));
    check("rtlsdr_reset_buffer", unsafe {
        ffi::rtlsdr_reset_buffer(dev)
    })?;
    Ok((Controller(handle.clone()), Reader(handle)))
}

/// Changes device settings.
pub struct Controller(Arc<Handle>);

impl Controller {
    fn dev(&self) -> ffi::Dev {
        self.0 .0
    }

    pub fn set_center_freq(&mut self, freq: u32) -> Result<()> {
        check("rtlsdr_set_center_freq", unsafe {
            ffi::rtlsdr_set_center_freq(self.dev(), freq)
        })
    }

    pub fn set_sample_rate(&mut self, rate: u32) -> Result<()> {
        check("rtlsdr_set_sample_rate", unsafe {
            ffi::rtlsdr_set_sample_rate(self.dev(), rate)
        })
    }

    pub fn set_ppm(&mut self, ppm: i32) -> Result<()> {
        match unsafe { ffi::rtlsdr_set_freq_correction(self.dev(), ppm) } {
            // -2: already set to this value
            0 | -2 => Ok(()),
            code => Err(DeviceError {
                op: "rtlsdr_set_freq_correction",
                code,
            }),
        }
    }

    pub fn tuner_type(&self) -> TunerType {
        TunerType::from_raw(unsafe { ffi::rtlsdr_get_tuner_type(self.dev()) })
    }

    /// Gains the tuner supports, ascending, in tenths of a dB. Empty if the
    /// tuner is unknown.
    pub fn tuner_gains(&self) -> Vec<i32> {
        let count = unsafe { ffi::rtlsdr_get_tuner_gains(self.dev(), std::ptr::null_mut()) };
        if count <= 0 {
            return Vec::new();
        }
        let mut gains = vec![0 as c_int; count as usize];
        let got = unsafe { ffi::rtlsdr_get_tuner_gains(self.dev(), gains.as_mut_ptr()) };
        gains.truncate(got.clamp(0, count) as usize);
        gains
    }

    pub fn set_tuner_gain_mode(&mut self, manual: bool) -> Result<()> {
        check("rtlsdr_set_tuner_gain_mode", unsafe {
            ffi::rtlsdr_set_tuner_gain_mode(self.dev(), manual as c_int)
        })
    }

    pub fn set_tuner_gain(&mut self, gain: i32) -> Result<()> {
        check("rtlsdr_set_tuner_gain", unsafe {
            ffi::rtlsdr_set_tuner_gain(self.dev(), gain)
        })
    }

    pub fn set_tuner_if_gain(&mut self, stage: i32, gain: i32) -> Result<()> {
        check("rtlsdr_set_tuner_if_gain", unsafe {
            ffi::rtlsdr_set_tuner_if_gain(self.dev(), stage, gain)
        })
    }

    pub fn set_testmode(&mut self, on: bool) -> Result<()> {
        check("rtlsdr_set_testmode", unsafe {
            ffi::rtlsdr_set_testmode(self.dev(), on as c_int)
        })
    }

    /// RTL2832 digital AGC (independent of the tuner gain mode).
    pub fn set_agc_mode(&mut self, on: bool) -> Result<()> {
        check("rtlsdr_set_agc_mode", unsafe {
            ffi::rtlsdr_set_agc_mode(self.dev(), on as c_int)
        })
    }

    /// 0 = off, 1 = I branch, 2 = Q branch.
    pub fn set_direct_sampling(&mut self, mode: i32) -> Result<()> {
        check("rtlsdr_set_direct_sampling", unsafe {
            ffi::rtlsdr_set_direct_sampling(self.dev(), mode)
        })
    }

    pub fn set_offset_tuning(&mut self, on: bool) -> Result<()> {
        check("rtlsdr_set_offset_tuning", unsafe {
            ffi::rtlsdr_set_offset_tuning(self.dev(), on as c_int)
        })
    }

    /// Crystal frequencies in Hz; 0 leaves that crystal unchanged.
    pub fn set_xtal_freq(&mut self, rtl_freq: u32, tuner_freq: u32) -> Result<()> {
        check("rtlsdr_set_xtal_freq", unsafe {
            ffi::rtlsdr_set_xtal_freq(self.dev(), rtl_freq, tuner_freq)
        })
    }

    pub fn set_bias_tee(&mut self, on: bool) -> Result<()> {
        check("rtlsdr_set_bias_tee", unsafe {
            ffi::rtlsdr_set_bias_tee(self.dev(), on as c_int)
        })
    }

    /// Make a running [`Reader::read_async`] return.
    pub fn cancel_async_read(&mut self) {
        unsafe {
            ffi::rtlsdr_cancel_async(self.dev());
        }
    }
}

/// Reads I/Q samples.
pub struct Reader(Arc<Handle>);

impl Reader {
    /// Discard samples buffered in the device.
    pub fn reset_buffer(&mut self) -> Result<()> {
        check("rtlsdr_reset_buffer", unsafe {
            ffi::rtlsdr_reset_buffer(self.0 .0)
        })
    }

    /// Read samples until cancelled, calling `cb` with each chunk. `buf_len`
    /// of 0 uses librtlsdr's default. Blocks the calling thread.
    pub fn read_async<F>(&mut self, buf_num: u32, buf_len: u32, mut cb: F) -> Result<()>
    where
        F: FnMut(&[u8]),
    {
        let ctx = &mut cb as *mut F as *mut c_void;
        check("rtlsdr_read_async", unsafe {
            ffi::rtlsdr_read_async(self.0 .0, trampoline::<F>, ctx, buf_num, buf_len)
        })
    }
}

extern "C" fn trampoline<F: FnMut(&[u8])>(buf: *mut c_uchar, len: u32, ctx: *mut c_void) {
    // SAFETY: ctx is the &mut F passed by read_async, which outlives the call.
    let cb = unsafe { &mut *(ctx as *mut F) };
    let data: &[u8] = if buf.is_null() || len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(buf, len as usize) }
    };
    // Unwinding into C is undefined behaviour.
    if catch_unwind(AssertUnwindSafe(|| cb(data))).is_err() {
        std::process::abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuner_type_matches_librtlsdr_enum() {
        assert_eq!(TunerType::from_raw(0), TunerType::Unknown);
        assert_eq!(TunerType::from_raw(1), TunerType::E4000);
        assert_eq!(TunerType::from_raw(5), TunerType::R820t);
        assert_eq!(TunerType::from_raw(6), TunerType::R828d);
        assert_eq!(TunerType::from_raw(42), TunerType::Unknown);
        assert_eq!(TunerType::R828d as u32, 6);
    }

    fn dev(index: u32, serial: &str) -> DeviceInfo {
        DeviceInfo {
            index,
            manufacturer: "Realtek".into(),
            product: "RTL2838UHIDIR".into(),
            serial: serial.into(),
        }
    }

    fn rig() -> Vec<DeviceInfo> {
        vec![dev(0, "00000001"), dev(1, "ADSB-1090"), dev(2, "AIS-162")]
    }

    #[test]
    fn select_by_index() {
        assert_eq!(select_device("0", &rig()), Ok(0));
        assert_eq!(select_device("2", &rig()), Ok(2));
    }

    #[test]
    fn select_by_exact_serial() {
        assert_eq!(select_device("ADSB-1090", &rig()), Ok(1));
    }

    #[test]
    fn index_takes_priority_over_numeric_serial() {
        // As upstream: "00000001" parses as index 1 while 1 is in range.
        assert_eq!(select_device("00000001", &rig()), Ok(1));
        // Out of range as an index, so it falls through to the serial.
        let devs = vec![dev(0, "00000001")];
        assert_eq!(select_device("00000001", &devs), Ok(0));
        assert_eq!(select_device("7", &[dev(0, "x"), dev(1, "SDR7")]), Ok(1));
    }

    #[test]
    fn select_by_prefix_and_suffix() {
        assert_eq!(select_device("ADSB", &rig()), Ok(1));
        assert_eq!(select_device("162", &rig()), Ok(2));
    }

    #[test]
    fn ambiguous_prefix_is_an_error() {
        let devs = vec![dev(0, "SDR-A"), dev(1, "SDR-B")];
        match select_device("SDR", &devs) {
            Err(SelectError::Ambiguous(_, m)) => assert_eq!(m.len(), 2),
            other => panic!("expected ambiguous, got {other:?}"),
        }
    }

    #[test]
    fn duplicate_exact_serial_picks_first() {
        let devs = vec![dev(0, "x"), dev(1, "00000001"), dev(2, "00000001")];
        assert_eq!(select_device("00000001", &devs), Ok(1));
    }

    #[test]
    fn not_found_and_no_devices() {
        assert_eq!(
            select_device("nope", &rig()),
            Err(SelectError::NotFound("nope".into()))
        );
        assert_eq!(
            select_device("9", &rig()),
            Err(SelectError::NotFound("9".into()))
        );
        assert_eq!(select_device("0", &[]), Err(SelectError::NoDevices));
        assert!(select_device("", &rig()).is_err());
        // A device whose strings couldn't be read has an empty serial.
        assert!(select_device("", &[dev(0, "")]).is_err());
    }

    #[test]
    fn device_error_display() {
        let e = DeviceError {
            op: "rtlsdr_set_bias_tee",
            code: -1,
        };
        assert_eq!(e.to_string(), "rtlsdr_set_bias_tee failed (code -1)");
    }
}
