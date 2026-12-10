use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::result::Result as StdResult;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use tracing::{info, warn};

use crate::device::{self, TunerType};
use crate::error::RtlTcpError;

/// RTL-TCP protocol command codes
pub const COMMAND_HEADER_SIZE: usize = 5;
pub const CMD_SET_FREQUENCY: u8 = 0x01;
pub const CMD_SET_SAMPLE_RATE: u8 = 0x02;
pub const CMD_SET_GAIN_MODE: u8 = 0x03;
pub const CMD_SET_TUNER_GAIN: u8 = 0x04;
pub const CMD_SET_PPM: u8 = 0x05;
pub const CMD_SET_IF_GAIN: u8 = 0x06;
pub const CMD_SET_TEST_MODE: u8 = 0x07;
pub const CMD_SET_AGC: u8 = 0x08;
pub const CMD_SET_DIRECT_SAMPLING: u8 = 0x09;
pub const CMD_SET_OFFSET_TUNING: u8 = 0x0a;
pub const CMD_SET_RTL_XTAL: u8 = 0x0b;
pub const CMD_SET_TUNER_XTAL: u8 = 0x0c;
pub const CMD_SET_GAIN_BY_INDEX: u8 = 0x0d;
pub const CMD_SET_BIAS_TEE: u8 = 0x0e;
pub const CMD_CHAIN_DETECT: u8 = 0xF0;

/// Valid frequency range for RTL-SDR devices (0 Hz to 2.2 GHz)
pub const FREQ_MIN: u32 = 0;
pub const FREQ_MAX: u32 = 2_200_000_000;
pub const FREQ_RANGE: RangeInclusive<u32> = FREQ_MIN..=FREQ_MAX;

/// Valid sample rate range (0 Hz to 3.2 MHz)
pub const SAMPLE_RATE_MIN: u32 = 0;
pub const SAMPLE_RATE_MAX: u32 = 3_200_000;
pub const SAMPLE_RATE_RANGE: RangeInclusive<u32> = SAMPLE_RATE_MIN..=SAMPLE_RATE_MAX;

/// Valid PPM correction range (-200 to 200)
pub const PPM_MIN: i32 = -200;
pub const PPM_MAX: i32 = 200;
pub const PPM_RANGE: RangeInclusive<i32> = PPM_MIN..=PPM_MAX;

/// Valid tuner gain range in tenths of a dB. Some tuners have negative gains
/// (the E4000's lowest is -1.0 dB); librtlsdr picks the nearest supported one.
pub const TUNER_GAIN_MIN: i32 = -100;
pub const TUNER_GAIN_MAX: i32 = 500;
pub const TUNER_GAIN_RANGE: RangeInclusive<i32> = TUNER_GAIN_MIN..=TUNER_GAIN_MAX;

/// Minimum spacing between commands applied to the device. Commands arriving
/// faster are delayed (never dropped), so a client's burst of setup commands
/// is always applied in full and in order.
pub const COMMAND_RATE_LIMIT_INTERVAL: Duration = Duration::from_millis(10);

/// Execute an operation on the device control handle, handling mutex poisoning gracefully.
pub fn with_control<T, F>(ctl: &std::sync::Mutex<T>, op: F)
where
    F: FnOnce(&mut T),
{
    match ctl.lock() {
        Ok(mut guard) => {
            op(&mut *guard);
        }
        Err(_) => {
            warn!("mutex poisoned in control thread");
        }
    }
}

/// Validate a frequency value, returning an error message if out of bounds.
pub fn validate_frequency(freq: u32) -> Result<(), String> {
    if !FREQ_RANGE.contains(&freq) {
        Err(format!(
            "frequency {freq} Hz out of range ({FREQ_MIN}-{FREQ_MAX})"
        ))
    } else {
        Ok(())
    }
}

/// Validate a sample rate value, returning an error message if out of bounds.
pub fn validate_sample_rate(rate: u32) -> Result<(), String> {
    if !SAMPLE_RATE_RANGE.contains(&rate) {
        Err(format!(
            "sample rate {rate} Hz out of range ({SAMPLE_RATE_MIN}-{SAMPLE_RATE_MAX})"
        ))
    } else {
        Ok(())
    }
}

/// Validate a PPM correction value, returning an error message if out of bounds.
pub fn validate_ppm(ppm: i32) -> Result<(), String> {
    if !PPM_RANGE.contains(&ppm) {
        Err(format!("ppm {ppm} out of range ({PPM_MIN}-{PPM_MAX})"))
    } else {
        Ok(())
    }
}

/// Validate a tuner gain value, returning an error message if out of bounds.
pub fn validate_tuner_gain(gain: i32) -> Result<(), String> {
    if !TUNER_GAIN_RANGE.contains(&gain) {
        Err(format!(
            "tuner gain {gain} out of range ({TUNER_GAIN_MIN}-{TUNER_GAIN_MAX})"
        ))
    } else {
        Ok(())
    }
}

/// Check if an IP address passes the whitelist, returning Ok if allowed, Err if rejected.
pub fn check_whitelist(client_ip: &str, whitelist: &[String]) -> StdResult<(), RtlTcpError> {
    if whitelist.is_empty() {
        return Ok(());
    }
    if is_ip_in_whitelist(client_ip, whitelist) {
        Ok(())
    } else {
        Err(RtlTcpError::Network(
            "connection rejected: IP not in whitelist".to_string(),
        ))
    }
}

/// Check if an IP address is in the whitelist
pub fn is_ip_in_whitelist(client_ip: &str, whitelist: &[String]) -> bool {
    // Parse the client IP, mapping IPv4-mapped IPv6 addresses to IPv4
    let client_ip: IpAddr = match client_ip.parse::<IpAddr>() {
        Ok(ip) => ip.to_canonical(),
        Err(_) => {
            warn!(target: "rtltcp", "Invalid client IP: {}", client_ip);
            return false;
        }
    };

    // Check if any whitelist entry contains the IP
    for cidr in whitelist {
        match cidr.parse::<IpNet>() {
            Ok(network) => {
                if network.contains(&client_ip) {
                    return true;
                }
            }
            Err(e) => {
                warn!(target: "rtltcp", "Invalid CIDR in whitelist: {} - {}", cidr, e);
            }
        }
    }

    false
}

/// The device operations the command handler needs: one per librtlsdr call
/// that rtl_tcp makes. Implemented for [`device::Controller`], and by mocks in
/// tests.
pub trait Tuner {
    fn set_center_freq(&mut self, freq: u32) -> device::Result<()>;
    fn set_sample_rate(&mut self, rate: u32) -> device::Result<()>;
    fn set_ppm(&mut self, ppm: i32) -> device::Result<()>;
    fn set_tuner_gain_mode(&mut self, manual: bool) -> device::Result<()>;
    fn set_tuner_gain(&mut self, gain: i32) -> device::Result<()>;
    fn tuner_gains(&self) -> Vec<i32>;
    fn set_tuner_if_gain(&mut self, stage: i32, gain: i32) -> device::Result<()>;
    fn set_testmode(&mut self, on: bool) -> device::Result<()>;
    fn set_agc_mode(&mut self, on: bool) -> device::Result<()>;
    fn set_direct_sampling(&mut self, mode: i32) -> device::Result<()>;
    fn set_offset_tuning(&mut self, on: bool) -> device::Result<()>;
    fn set_xtal_freq(&mut self, rtl_freq: u32, tuner_freq: u32) -> device::Result<()>;
    fn set_bias_tee(&mut self, on: bool) -> device::Result<()>;
}

impl Tuner for device::Controller {
    fn set_center_freq(&mut self, freq: u32) -> device::Result<()> {
        device::Controller::set_center_freq(self, freq)
    }
    fn set_sample_rate(&mut self, rate: u32) -> device::Result<()> {
        device::Controller::set_sample_rate(self, rate)
    }
    fn set_ppm(&mut self, ppm: i32) -> device::Result<()> {
        device::Controller::set_ppm(self, ppm)
    }
    fn set_tuner_gain_mode(&mut self, manual: bool) -> device::Result<()> {
        device::Controller::set_tuner_gain_mode(self, manual)
    }
    fn set_tuner_gain(&mut self, gain: i32) -> device::Result<()> {
        device::Controller::set_tuner_gain(self, gain)
    }
    fn tuner_gains(&self) -> Vec<i32> {
        device::Controller::tuner_gains(self)
    }
    fn set_tuner_if_gain(&mut self, stage: i32, gain: i32) -> device::Result<()> {
        device::Controller::set_tuner_if_gain(self, stage, gain)
    }
    fn set_testmode(&mut self, on: bool) -> device::Result<()> {
        device::Controller::set_testmode(self, on)
    }
    fn set_agc_mode(&mut self, on: bool) -> device::Result<()> {
        device::Controller::set_agc_mode(self, on)
    }
    fn set_direct_sampling(&mut self, mode: i32) -> device::Result<()> {
        device::Controller::set_direct_sampling(self, mode)
    }
    fn set_offset_tuning(&mut self, on: bool) -> device::Result<()> {
        device::Controller::set_offset_tuning(self, on)
    }
    fn set_xtal_freq(&mut self, rtl_freq: u32, tuner_freq: u32) -> device::Result<()> {
        device::Controller::set_xtal_freq(self, rtl_freq, tuner_freq)
    }
    fn set_bias_tee(&mut self, on: bool) -> device::Result<()> {
        device::Controller::set_bias_tee(self, on)
    }
}

/// The 12-byte header sent to each client on connect: "RTL0", then the tuner
/// type and the number of supported gains, both big-endian u32.
pub fn dongle_info(tuner: TunerType, gain_count: usize) -> [u8; 12] {
    let mut info = [0u8; 12];
    info[0..4].copy_from_slice(b"RTL0");
    info[4..8].copy_from_slice(&(tuner as u32).to_be_bytes());
    info[8..12].copy_from_slice(&(gain_count as u32).to_be_bytes());
    info
}

fn on_off(on: bool) -> &'static str {
    if on {
        "on"
    } else {
        "off"
    }
}

/// Outcome of [`handle_command`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandResult {
    /// The command is known (it may still have been rejected as invalid).
    Handled,
    /// The command code is not one this server implements.
    Unsupported,
}

/// Apply one rtl_tcp device command, each mapped to the same librtlsdr call
/// upstream rtl_tcp makes. Commands that are not device commands (such as
/// [`CMD_CHAIN_DETECT`]) are the caller's to handle before this.
pub fn handle_command<T: Tuner>(
    ctl: &std::sync::Mutex<T>,
    cmd: u8,
    payload: [u8; 4],
) -> CommandResult {
    let value_u = u32::from_be_bytes(payload);
    let value_i = i32::from_be_bytes(payload);
    let on = value_u != 0;

    let result = match cmd {
        CMD_SET_FREQUENCY => {
            if let Err(e) = validate_frequency(value_u) {
                warn!("invalid frequency: {e}");
                return CommandResult::Handled;
            }
            info!("setting center freq to {value_u}");
            run(ctl, |c| c.set_center_freq(value_u))
        }
        CMD_SET_SAMPLE_RATE => {
            if let Err(e) = validate_sample_rate(value_u) {
                warn!("invalid sample rate: {e}");
                return CommandResult::Handled;
            }
            info!("setting sample rate to {value_u}");
            run(ctl, |c| c.set_sample_rate(value_u))
        }
        CMD_SET_GAIN_MODE => {
            info!(
                "setting tuner gain mode to {}",
                if on { "manual" } else { "automatic" }
            );
            run(ctl, |c| c.set_tuner_gain_mode(on))
        }
        CMD_SET_TUNER_GAIN => {
            if let Err(e) = validate_tuner_gain(value_i) {
                warn!("invalid tuner gain: {e}");
                return CommandResult::Handled;
            }
            info!("setting tuner gain to {value_i}");
            run(ctl, |c| c.set_tuner_gain(value_i))
        }
        CMD_SET_PPM => {
            if let Err(e) = validate_ppm(value_i) {
                warn!("invalid ppm: {e}");
                return CommandResult::Handled;
            }
            info!("setting ppm to {value_i}");
            run(ctl, |c| c.set_ppm(value_i))
        }
        CMD_SET_IF_GAIN => {
            // Stage in the high 16 bits, signed gain in the low 16 bits.
            let stage = (value_u >> 16) as i32;
            let gain = (value_u & 0xffff) as u16 as i16 as i32;
            info!("setting IF stage {stage} gain to {gain}");
            run(ctl, |c| c.set_tuner_if_gain(stage, gain))
        }
        CMD_SET_TEST_MODE => {
            info!("setting test mode {}", on_off(on));
            run(ctl, |c| c.set_testmode(on))
        }
        CMD_SET_AGC => {
            info!("setting RTL AGC {}", on_off(on));
            run(ctl, |c| c.set_agc_mode(on))
        }
        CMD_SET_DIRECT_SAMPLING => {
            info!("setting direct sampling to {value_i}");
            run(ctl, |c| c.set_direct_sampling(value_i))
        }
        CMD_SET_OFFSET_TUNING => {
            info!("setting offset tuning {}", on_off(on));
            run(ctl, |c| c.set_offset_tuning(on))
        }
        CMD_SET_RTL_XTAL => {
            info!("setting RTL xtal to {value_u} Hz");
            run(ctl, |c| c.set_xtal_freq(value_u, 0))
        }
        CMD_SET_TUNER_XTAL => {
            info!("setting tuner xtal to {value_u} Hz");
            run(ctl, |c| c.set_xtal_freq(0, value_u))
        }
        CMD_SET_GAIN_BY_INDEX => run(ctl, |c| {
            let gains = c.tuner_gains();
            // As upstream rtl_tcp: an out-of-range index is ignored.
            let Some(&g) = gains.get(value_u as usize) else {
                warn!(
                    "gain index {value_u} out of range (tuner has {} gains)",
                    gains.len()
                );
                return Ok(());
            };
            info!("setting tuner gain to {g} (index {value_u})");
            c.set_tuner_gain(g)
        }),
        CMD_SET_BIAS_TEE => {
            info!("setting bias tee {}", on_off(on));
            run(ctl, |c| c.set_bias_tee(on))
        }
        _ => return CommandResult::Unsupported,
    };
    if let Some(Err(e)) = result {
        warn!("{e}");
    }
    CommandResult::Handled
}

/// Run `op` on the device; `None` if the mutex is poisoned.
fn run<T, R>(ctl: &std::sync::Mutex<T>, op: impl FnOnce(&mut T) -> R) -> Option<R> {
    let mut out = None;
    with_control(ctl, |c| out = Some(op(c)));
    out
}

/// Parse a frequency or rate in Hz, accepting an optional k/M/G suffix and a
/// decimal point, as upstream rtl_tcp does for `-f` and `-s`: "100M",
/// "162.4M", "2.048M", "2048000".
pub fn parse_hz(s: &str) -> Result<u32, String> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('k' | 'K') => (&s[..s.len() - 1], 1e3),
        Some('m' | 'M') => (&s[..s.len() - 1], 1e6),
        Some('g' | 'G') => (&s[..s.len() - 1], 1e9),
        _ => (s, 1.0),
    };
    let value: f64 = num
        .trim()
        .parse()
        .map_err(|_| format!("\"{s}\" is not a number of Hz (e.g. 100000000, 100M, 2.048M)"))?;
    let hz = (value * mult).round();
    if !(0.0..=u32::MAX as f64).contains(&hz) {
        return Err(format!("{s} is out of range"));
    }
    Ok(hz as u32)
}

/// Parse a tuner gain in dB ("29.7", "0" for automatic) into tenths of a dB.
pub fn parse_gain_db(s: &str) -> Result<i32, String> {
    let db: f64 = s
        .trim()
        .parse()
        .map_err(|_| format!("\"{s}\" is not a gain in dB (e.g. 29.7, or 0 for automatic)"))?;
    let tenths = (db * 10.0).round();
    if !(TUNER_GAIN_MIN as f64..=TUNER_GAIN_MAX as f64).contains(&tenths) {
        return Err(format!(
            "gain {db} dB out of range ({} to {} dB)",
            TUNER_GAIN_MIN / 10,
            TUNER_GAIN_MAX / 10
        ));
    }
    Ok(tenths as i32)
}

/// Sample rates librtlsdr accepts: 225001-300000 and 900001-3200000 Hz.
pub fn validate_device_sample_rate(rate: u32) -> Result<(), String> {
    if (225_001..=300_000).contains(&rate) || (900_001..=3_200_000).contains(&rate) {
        Ok(())
    } else {
        Err(format!(
            "sample rate {rate} Hz not supported (225001-300000 or 900001-3200000 Hz)"
        ))
    }
}

/// The supported gain closest to `tenths` (ties go to the lower one), or
/// `None` if the tuner reports no gains.
pub fn nearest_gain(gains: &[i32], tenths: i32) -> Option<i32> {
    gains
        .iter()
        .copied()
        .min_by_key(|g| ((*g - tenths).abs(), *g))
}

/// Device settings applied once at startup, from the command line, like
/// upstream rtl_tcp's `-f`, `-s`, `-g`, `-P` and `-T`.
#[derive(Debug, Clone, PartialEq)]
pub struct StartupSettings {
    pub frequency: u32,
    pub sample_rate: u32,
    /// Tenths of a dB; 0 = automatic gain.
    pub gain: i32,
    pub ppm: i32,
    pub bias_tee: bool,
}

impl StartupSettings {
    pub const DEFAULT_FREQUENCY: u32 = 100_000_000;
    pub const DEFAULT_SAMPLE_RATE: u32 = 2_048_000;

    /// Apply to the device. A failing call is logged and the rest still
    /// applied, as upstream does.
    pub fn apply<T: Tuner>(&self, ctl: &mut T) {
        let warn_err = |r: device::Result<()>| {
            if let Err(e) = r {
                warn!("{e}");
            }
        };
        if self.ppm != 0 {
            info!("setting frequency correction to {} ppm", self.ppm);
            warn_err(ctl.set_ppm(self.ppm));
        }
        info!("sampling at {} S/s", self.sample_rate);
        warn_err(ctl.set_sample_rate(self.sample_rate));
        info!("tuning to {} Hz", self.frequency);
        warn_err(ctl.set_center_freq(self.frequency));
        if self.gain == 0 {
            info!("tuner gain set to automatic");
            warn_err(ctl.set_tuner_gain_mode(false));
        } else {
            let gains = ctl.tuner_gains();
            let gain = nearest_gain(&gains, self.gain).unwrap_or(self.gain);
            info!(
                "tuner gain set to {:.1} dB (requested {:.1} dB)",
                gain as f64 / 10.0,
                self.gain as f64 / 10.0
            );
            warn_err(ctl.set_tuner_gain_mode(true));
            warn_err(ctl.set_tuner_gain(gain));
        }
        if self.bias_tee {
            info!("activating bias-T on GPIO pin 0");
        }
        warn_err(ctl.set_bias_tee(self.bias_tee));
    }
}

/// Spaces commands at least `min_interval` apart by waiting, never dropping.
pub struct RateLimiter {
    last_command: Instant,
    min_interval: Duration,
}

impl RateLimiter {
    pub fn new(min_interval: Duration) -> Self {
        Self {
            last_command: Instant::now()
                .checked_sub(min_interval)
                .unwrap_or(Instant::now()),
            min_interval,
        }
    }

    /// Block until the next command may run; returns how long it waited.
    pub fn wait(&mut self) -> Duration {
        let elapsed = self.last_command.elapsed();
        let waited = self.min_interval.saturating_sub(elapsed);
        if !waited.is_zero() {
            std::thread::sleep(waited);
        }
        self.last_command = Instant::now();
        waited
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn test_dongle_info_length() {
        assert_eq!(dongle_info(TunerType::R820t, 29).len(), 12);
    }

    #[test]
    fn test_command_constants() {
        assert_eq!(CMD_SET_FREQUENCY, 0x01);
        assert_eq!(CMD_SET_SAMPLE_RATE, 0x02);
        assert_eq!(CMD_SET_GAIN_MODE, 0x03);
        assert_eq!(CMD_SET_TUNER_GAIN, 0x04);
        assert_eq!(CMD_SET_PPM, 0x05);
        assert_eq!(CMD_SET_IF_GAIN, 0x06);
        assert_eq!(CMD_SET_TEST_MODE, 0x07);
        assert_eq!(CMD_SET_AGC, 0x08);
        assert_eq!(CMD_SET_DIRECT_SAMPLING, 0x09);
        assert_eq!(CMD_SET_OFFSET_TUNING, 0x0a);
        assert_eq!(CMD_SET_RTL_XTAL, 0x0b);
        assert_eq!(CMD_SET_TUNER_XTAL, 0x0c);
        assert_eq!(CMD_SET_GAIN_BY_INDEX, 0x0d);
        assert_eq!(CMD_SET_BIAS_TEE, 0x0e);
    }

    #[test]
    fn test_command_header_size() {
        assert_eq!(COMMAND_HEADER_SIZE, 5);
    }

    #[test]
    fn test_dongle_info_content() {
        // "RTL0" + tuner type + gain count, as upstream rtl_tcp
        assert_eq!(
            &dongle_info(TunerType::R820t, 29),
            b"RTL0\x00\x00\x00\x05\x00\x00\x00\x1d"
        );
        assert_eq!(
            &dongle_info(TunerType::E4000, 14),
            b"RTL0\x00\x00\x00\x01\x00\x00\x00\x0e"
        );
        assert_eq!(
            &dongle_info(TunerType::Unknown, 0),
            b"RTL0\x00\x00\x00\x00\x00\x00\x00\x00"
        );
    }

    #[test]
    fn test_parse_frequency_command() {
        // Command 0x01 with frequency 100.5 MHz (0x05FD8220 in big-endian)
        let buf: [u8; 5] = [0x01, 0x05, 0xFD, 0x82, 0x20];
        assert_eq!(buf[0], CMD_SET_FREQUENCY);
        let freq = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        assert_eq!(freq, 100_500_000);
    }

    #[test]
    fn test_parse_sample_rate_command() {
        // Command 0x02 with sample rate 2.048 MS/s (0x001F4000 in big-endian)
        let buf: [u8; 5] = [0x02, 0x00, 0x1F, 0x40, 0x00];
        assert_eq!(buf[0], CMD_SET_SAMPLE_RATE);
        let sample_rate = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        assert_eq!(sample_rate, 2_048_000);
    }

    #[test]
    fn test_parse_gain_mode_command() {
        // Command 0x03 with gain_mode=1 (manual)
        let buf: [u8; 5] = [0x03, 0x00, 0x00, 0x00, 0x01];
        assert_eq!(buf[0], CMD_SET_GAIN_MODE);
        let gain_mode = i32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        assert_eq!(gain_mode, 1);
    }

    #[test]
    fn test_parse_tuner_gain_command() {
        // Command 0x04 with tuner gain 30 (0x0000001E in big-endian)
        let buf: [u8; 5] = [0x04, 0x00, 0x00, 0x00, 0x1E];
        assert_eq!(buf[0], CMD_SET_TUNER_GAIN);
        let gain = i32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        assert_eq!(gain, 30);
    }

    #[test]
    fn test_parse_ppm_command() {
        // Command 0x05 with PPM error of 50 (0x00000032 in big-endian)
        let buf: [u8; 5] = [0x05, 0x00, 0x00, 0x00, 0x32];
        assert_eq!(buf[0], CMD_SET_PPM);
        let ppm = i32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        assert_eq!(ppm, 50);
    }

    #[test]
    fn test_parse_agc_command() {
        // Command 0x08 with AGC=1 (on)
        let buf: [u8; 5] = [0x08, 0x00, 0x00, 0x00, 0x01];
        assert_eq!(buf[0], CMD_SET_AGC);
        let agc = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        assert_eq!(agc, 1);
    }

    #[test]
    fn test_unknown_command_zero() {
        // Command byte 0x00 is unknown/unsupported
        let buf: [u8; 5] = [0x00, 0x00, 0x00, 0x00, 0x00];
        assert_ne!(buf[0], CMD_SET_FREQUENCY);
        assert_ne!(buf[0], CMD_SET_SAMPLE_RATE);
        assert_ne!(buf[0], CMD_SET_GAIN_MODE);
        assert_ne!(buf[0], CMD_SET_TUNER_GAIN);
        assert_ne!(buf[0], CMD_SET_PPM);
        assert_ne!(buf[0], CMD_SET_AGC);
    }

    #[test]
    fn test_unknown_command_ff() {
        // Command byte 0xFF is unknown/unsupported
        let buf: [u8; 5] = [0xFF, 0x00, 0x00, 0x00, 0x00];
        assert_ne!(buf[0], CMD_SET_FREQUENCY);
        assert_ne!(buf[0], CMD_SET_SAMPLE_RATE);
        assert_ne!(buf[0], CMD_SET_GAIN_MODE);
        assert_ne!(buf[0], CMD_SET_TUNER_GAIN);
        assert_ne!(buf[0], CMD_SET_PPM);
        assert_ne!(buf[0], CMD_SET_AGC);
    }

    // --- Input validation tests (1.2) ---

    #[test]
    fn test_validate_frequency_valid() {
        assert!(validate_frequency(0).is_ok());
        assert!(validate_frequency(100_000_000).is_ok());
        assert!(validate_frequency(2_200_000_000).is_ok());
    }

    #[test]
    fn test_validate_frequency_invalid() {
        // Frequencies above max (but since u32 wraps, we just check the max boundary)
        // u32::MAX is above FREQ_MAX
        assert!(validate_frequency(FREQ_MAX + 1).is_err());
        assert!(validate_frequency(u32::MAX).is_err());
    }

    #[test]
    fn test_validate_sample_rate_valid() {
        assert!(validate_sample_rate(0).is_ok());
        assert!(validate_sample_rate(2_048_000).is_ok());
        assert!(validate_sample_rate(3_200_000).is_ok());
    }

    #[test]
    fn test_validate_sample_rate_invalid() {
        assert!(validate_sample_rate(SAMPLE_RATE_MAX + 1).is_err());
        assert!(validate_sample_rate(u32::MAX).is_err());
    }

    #[test]
    fn test_validate_ppm_valid() {
        assert!(validate_ppm(0).is_ok());
        assert!(validate_ppm(-200).is_ok());
        assert!(validate_ppm(200).is_ok());
        assert!(validate_ppm(50).is_ok());
        assert!(validate_ppm(-100).is_ok());
    }

    #[test]
    fn test_validate_ppm_invalid() {
        assert!(validate_ppm(PPM_MIN - 1).is_err());
        assert!(validate_ppm(PPM_MAX + 1).is_err());
        assert!(validate_ppm(-300).is_err());
        assert!(validate_ppm(300).is_err());
    }

    #[test]
    fn test_validate_tuner_gain_valid() {
        assert!(validate_tuner_gain(0).is_ok());
        assert!(validate_tuner_gain(-10).is_ok()); // E4000 minimum
        assert!(validate_tuner_gain(30).is_ok());
        assert!(validate_tuner_gain(500).is_ok());
    }

    #[test]
    fn test_validate_tuner_gain_invalid() {
        assert!(validate_tuner_gain(TUNER_GAIN_MIN - 1).is_err());
        assert!(validate_tuner_gain(TUNER_GAIN_MAX + 1).is_err());
        assert!(validate_tuner_gain(-101).is_err());
        assert!(validate_tuner_gain(600).is_err());
    }

    // --- Rate limiter tests (1.3) ---

    #[test]
    fn test_rate_limiter_first_command_immediate() {
        let mut limiter = RateLimiter::new(Duration::from_millis(500));
        assert!(limiter.wait() < Duration::from_millis(50));
    }

    #[test]
    fn test_rate_limiter_delays_rapid_commands() {
        let mut limiter = RateLimiter::new(Duration::from_millis(30));
        limiter.wait();
        let start = Instant::now();
        limiter.wait();
        assert!(start.elapsed() >= Duration::from_millis(25));
    }

    #[test]
    fn test_rate_limiter_no_delay_after_interval() {
        let mut limiter = RateLimiter::new(Duration::from_millis(10));
        limiter.wait();
        std::thread::sleep(Duration::from_millis(15));
        assert!(limiter.wait().is_zero());
    }

    // --- Command handler tests ---

    /// Records each librtlsdr call it receives.
    #[derive(Default, Debug)]
    struct MockTuner {
        calls: Vec<String>,
        gains: Vec<i32>,
        fail: bool,
    }

    impl MockTuner {
        fn r820t() -> Self {
            Self {
                gains: vec![
                    0, 9, 14, 27, 37, 77, 87, 125, 144, 157, 166, 197, 207, 229, 254, 280, 297,
                    328, 338, 364, 372, 386, 402, 421, 434, 439, 445, 480, 496,
                ],
                ..Default::default()
            }
        }

        fn call(&mut self, op: &'static str, args: String) -> device::Result<()> {
            self.calls.push(format!("{op}({args})"));
            if self.fail {
                Err(device::DeviceError { op, code: -1 })
            } else {
                Ok(())
            }
        }
    }

    impl Tuner for MockTuner {
        fn set_center_freq(&mut self, f: u32) -> device::Result<()> {
            self.call("center_freq", f.to_string())
        }
        fn set_sample_rate(&mut self, r: u32) -> device::Result<()> {
            self.call("sample_rate", r.to_string())
        }
        fn set_ppm(&mut self, p: i32) -> device::Result<()> {
            self.call("ppm", p.to_string())
        }
        fn set_tuner_gain_mode(&mut self, m: bool) -> device::Result<()> {
            self.call("tuner_gain_mode", m.to_string())
        }
        fn set_tuner_gain(&mut self, g: i32) -> device::Result<()> {
            self.call("tuner_gain", g.to_string())
        }
        fn tuner_gains(&self) -> Vec<i32> {
            self.gains.clone()
        }
        fn set_tuner_if_gain(&mut self, s: i32, g: i32) -> device::Result<()> {
            self.call("if_gain", format!("{s},{g}"))
        }
        fn set_testmode(&mut self, on: bool) -> device::Result<()> {
            self.call("testmode", on.to_string())
        }
        fn set_agc_mode(&mut self, on: bool) -> device::Result<()> {
            self.call("agc_mode", on.to_string())
        }
        fn set_direct_sampling(&mut self, m: i32) -> device::Result<()> {
            self.call("direct_sampling", m.to_string())
        }
        fn set_offset_tuning(&mut self, on: bool) -> device::Result<()> {
            self.call("offset_tuning", on.to_string())
        }
        fn set_xtal_freq(&mut self, r: u32, t: u32) -> device::Result<()> {
            self.call("xtal_freq", format!("{r},{t}"))
        }
        fn set_bias_tee(&mut self, on: bool) -> device::Result<()> {
            self.call("bias_tee", on.to_string())
        }
    }

    /// Send one command; return the calls it made.
    fn send(ctl: &Mutex<MockTuner>, cmd: u8, v: u32) -> (CommandResult, Vec<String>) {
        let r = handle_command(ctl, cmd, v.to_be_bytes());
        (r, std::mem::take(&mut ctl.lock().unwrap().calls))
    }

    fn calls(cmd: u8, v: u32) -> Vec<String> {
        let ctl = Mutex::new(MockTuner::r820t());
        let (r, c) = send(&ctl, cmd, v);
        assert_eq!(r, CommandResult::Handled);
        c
    }

    #[test]
    fn test_every_command_maps_to_librtlsdr() {
        // (command, payload, expected librtlsdr call) — as upstream rtl_tcp.c
        let cases: &[(u8, u32, &str)] = &[
            (0x01, 100_500_000, "center_freq(100500000)"),
            (0x02, 2_048_000, "sample_rate(2048000)"),
            (0x03, 1, "tuner_gain_mode(true)"),
            (0x03, 0, "tuner_gain_mode(false)"),
            (0x04, 297, "tuner_gain(297)"),
            (0x05, (-5i32) as u32, "ppm(-5)"),
            (0x07, 1, "testmode(true)"),
            (0x08, 1, "agc_mode(true)"),
            (0x08, 0, "agc_mode(false)"),
            (0x09, 2, "direct_sampling(2)"),
            (0x0a, 1, "offset_tuning(true)"),
            (0x0b, 28_800_000, "xtal_freq(28800000,0)"),
            (0x0c, 16_000_000, "xtal_freq(0,16000000)"),
            (0x0e, 1, "bias_tee(true)"),
            (0x0e, 0, "bias_tee(false)"),
        ];
        for &(cmd, v, want) in cases {
            assert_eq!(calls(cmd, v), vec![want], "command {cmd:#04x} value {v}");
        }
    }

    #[test]
    fn test_if_gain_unpacks_stage_and_signed_gain() {
        assert_eq!(calls(0x06, (3 << 16) | 120), vec!["if_gain(3,120)"]);
        // gain -30 (0.1 dB) as a 16-bit two's complement value
        assert_eq!(
            calls(0x06, (1 << 16) | (-30i16 as u16 as u32)),
            vec!["if_gain(1,-30)"]
        );
    }

    #[test]
    fn test_gain_mode_and_rtl_agc_are_independent() {
        // Each touches only its own switch.
        assert_eq!(calls(CMD_SET_GAIN_MODE, 1), vec!["tuner_gain_mode(true)"]);
        assert_eq!(calls(CMD_SET_AGC, 1), vec!["agc_mode(true)"]);
    }

    #[test]
    fn test_handle_gain_by_index() {
        // The command from the bug report: [13, 0, 0, 0, 20]
        let ctl = Mutex::new(MockTuner::r820t());
        let r = handle_command(&ctl, 13, [0, 0, 0, 20]);
        assert_eq!(r, CommandResult::Handled);
        assert_eq!(ctl.lock().unwrap().calls, vec!["tuner_gain(372)"]);
    }

    #[test]
    fn test_gain_by_index_out_of_range_ignored() {
        assert!(calls(CMD_SET_GAIN_BY_INDEX, 29).is_empty());
        let ctl = Mutex::new(MockTuner::default()); // tuner with no gains
        assert!(send(&ctl, CMD_SET_GAIN_BY_INDEX, 0).1.is_empty());
    }

    #[test]
    fn test_invalid_values_not_sent_to_device() {
        assert!(calls(CMD_SET_TUNER_GAIN, 600).is_empty());
        assert!(calls(CMD_SET_FREQUENCY, u32::MAX).is_empty());
        assert!(calls(CMD_SET_PPM, 1000).is_empty());
    }

    #[test]
    fn test_device_failure_is_still_handled() {
        let ctl = Mutex::new(MockTuner {
            fail: true,
            ..MockTuner::r820t()
        });
        let (r, c) = send(&ctl, CMD_SET_BIAS_TEE, 1);
        assert_eq!(r, CommandResult::Handled);
        assert_eq!(c, vec!["bias_tee(true)"]);
    }

    #[test]
    fn test_unsupported_command() {
        let ctl = Mutex::new(MockTuner::r820t());
        assert_eq!(send(&ctl, 0x0f, 1).0, CommandResult::Unsupported);
        assert_eq!(send(&ctl, 0x00, 0).0, CommandResult::Unsupported);
    }

    // --- Startup settings (command-line flags) ---

    #[test]
    fn test_parse_hz() {
        assert_eq!(parse_hz("100000000"), Ok(100_000_000));
        assert_eq!(parse_hz("100M"), Ok(100_000_000));
        assert_eq!(parse_hz("162.4m"), Ok(162_400_000));
        assert_eq!(parse_hz("2.048M"), Ok(2_048_000));
        assert_eq!(parse_hz("1090000k"), Ok(1_090_000_000));
        assert_eq!(parse_hz("1.7G"), Ok(1_700_000_000));
        assert_eq!(parse_hz("100e6"), Ok(100_000_000));
        assert!(parse_hz("abc").is_err());
        assert!(parse_hz("").is_err());
        assert!(parse_hz("-5M").is_err());
        assert!(parse_hz("5G").is_err()); // > u32::MAX
    }

    #[test]
    fn test_parse_gain_db() {
        assert_eq!(parse_gain_db("0"), Ok(0));
        assert_eq!(parse_gain_db("29.7"), Ok(297));
        assert_eq!(parse_gain_db("-1"), Ok(-10));
        assert_eq!(parse_gain_db("49.6"), Ok(496));
        assert!(parse_gain_db("51").is_err());
        assert!(parse_gain_db("loud").is_err());
    }

    #[test]
    fn test_validate_device_sample_rate() {
        assert!(validate_device_sample_rate(2_048_000).is_ok());
        assert!(validate_device_sample_rate(3_200_000).is_ok());
        assert!(validate_device_sample_rate(250_000).is_ok());
        assert!(validate_device_sample_rate(225_000).is_err());
        assert!(validate_device_sample_rate(500_000).is_err());
        assert!(validate_device_sample_rate(900_000).is_err());
        assert!(validate_device_sample_rate(3_200_001).is_err());
    }

    #[test]
    fn test_nearest_gain() {
        let g = MockTuner::r820t().gains;
        assert_eq!(nearest_gain(&g, 300), Some(297));
        assert_eq!(nearest_gain(&g, 500), Some(496));
        assert_eq!(nearest_gain(&g, -10), Some(0));
        assert_eq!(nearest_gain(&[10, 20], 15), Some(10)); // tie -> lower
        assert_eq!(nearest_gain(&[], 100), None);
    }

    fn startup(gain: i32, ppm: i32, bias_tee: bool) -> Vec<String> {
        let mut t = MockTuner::r820t();
        StartupSettings {
            frequency: 162_400_000,
            sample_rate: 2_400_000,
            gain,
            ppm,
            bias_tee,
        }
        .apply(&mut t);
        t.calls
    }

    #[test]
    fn test_startup_defaults_auto_gain() {
        assert_eq!(
            startup(0, 0, false),
            vec![
                "sample_rate(2400000)",
                "center_freq(162400000)",
                "tuner_gain_mode(false)",
                "bias_tee(false)",
            ]
        );
    }

    #[test]
    fn test_startup_manual_gain_ppm_bias_tee() {
        assert_eq!(
            startup(300, -3, true),
            vec![
                "ppm(-3)",
                "sample_rate(2400000)",
                "center_freq(162400000)",
                "tuner_gain_mode(true)",
                "tuner_gain(297)", // nearest supported step
                "bias_tee(true)",
            ]
        );
    }

    #[test]
    fn test_startup_continues_after_device_error() {
        let mut t = MockTuner {
            fail: true,
            ..MockTuner::r820t()
        };
        StartupSettings {
            frequency: 1,
            sample_rate: 2,
            gain: 0,
            ppm: 0,
            bias_tee: false,
        }
        .apply(&mut t);
        assert_eq!(t.calls.len(), 4);
    }

    // --- check_whitelist tests ---

    #[test]
    fn test_check_whitelist_matching_ip_allows() {
        let whitelist = vec!["192.168.1.0/24".to_string()];
        let result = check_whitelist("192.168.1.50", &whitelist);
        assert!(result.is_ok());
    }

    #[test]
    fn test_check_whitelist_non_matching_rejects() {
        let whitelist = vec!["192.168.1.0/24".to_string()];
        let result = check_whitelist("10.0.0.1", &whitelist);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, RtlTcpError::Network(_)));
    }

    #[test]
    fn test_check_whitelist_empty_allows() {
        let whitelist: Vec<String> = vec![];
        let result = check_whitelist("10.0.0.1", &whitelist);
        assert!(result.is_ok());
    }

    // --- IP whitelist tests ---

    #[test]
    fn test_whitelist_ipv4_single() {
        let whitelist = vec!["192.168.1.100/32".to_string()];
        assert!(is_ip_in_whitelist("192.168.1.100", &whitelist));
        assert!(!is_ip_in_whitelist("192.168.1.101", &whitelist));
        assert!(!is_ip_in_whitelist("192.168.2.100", &whitelist));
    }

    #[test]
    fn test_whitelist_ipv4_cidr() {
        let whitelist = vec!["192.168.100.0/24".to_string()];
        assert!(is_ip_in_whitelist("192.168.100.1", &whitelist));
        assert!(is_ip_in_whitelist("192.168.100.255", &whitelist));
        assert!(!is_ip_in_whitelist("192.168.101.1", &whitelist));
        assert!(!is_ip_in_whitelist("10.0.0.1", &whitelist));
    }

    #[test]
    fn test_whitelist_ipv4_cidr_16() {
        let whitelist = vec!["10.0.0.0/16".to_string()];
        assert!(is_ip_in_whitelist("10.0.0.1", &whitelist));
        assert!(is_ip_in_whitelist("10.0.255.255", &whitelist));
        assert!(!is_ip_in_whitelist("10.1.0.1", &whitelist));
    }

    #[test]
    fn test_whitelist_multiple_entries() {
        let whitelist = vec!["192.168.1.0/24".to_string(), "10.0.0.0/8".to_string()];
        assert!(is_ip_in_whitelist("192.168.1.50", &whitelist));
        assert!(is_ip_in_whitelist("10.50.100.200", &whitelist));
        assert!(!is_ip_in_whitelist("172.16.0.1", &whitelist));
    }

    #[test]
    fn test_whitelist_empty() {
        let whitelist: Vec<String> = vec![];
        // Empty whitelist should allow all IPs (not deny all)
        // The calling code checks whitelist.is_empty() first
        assert!(!is_ip_in_whitelist("192.168.1.1", &whitelist));
    }

    #[test]
    fn test_whitelist_invalid_cidr() {
        let whitelist = vec!["invalid-cidr".to_string()];
        // Invalid CIDR should result in IP not being in whitelist
        assert!(!is_ip_in_whitelist("192.168.1.1", &whitelist));
    }

    #[test]
    fn test_whitelist_ipv6() {
        let whitelist = vec!["::1/128".to_string()];
        assert!(is_ip_in_whitelist("::1", &whitelist));
        assert!(!is_ip_in_whitelist("::2", &whitelist));
    }

    #[test]
    fn test_whitelist_ipv4_mapped() {
        let whitelist = vec!["10.4.10.0/24".to_string()];
        // IPv4-mapped IPv6 addresses should be normalized and match IPv4 CIDRs
        assert!(is_ip_in_whitelist("::ffff:10.4.10.71", &whitelist));
        assert!(is_ip_in_whitelist("::ffff:10.4.10.1", &whitelist));
        assert!(!is_ip_in_whitelist("::ffff:10.4.11.1", &whitelist));
        assert!(!is_ip_in_whitelist("::ffff:192.168.1.1", &whitelist));
    }

    #[test]
    fn test_chain_detect_ack_response() {
        let buf: [u8; 5] = [0xF0, 0x50, 0x52, 0x4F, 0x58];
        assert_eq!(buf[0], CMD_CHAIN_DETECT);
        let magic = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        assert_eq!(magic, 0x50524F58);
    }

    #[test]
    fn test_chain_detect_ack_format() {
        let ack: [u8; 5] = [0xF0, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(ack.len(), COMMAND_HEADER_SIZE);
        assert_eq!(ack[0], CMD_CHAIN_DETECT);
    }
}
