use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::result::Result as StdResult;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use tracing::{debug, info, warn};

use crate::error::RtlTcpError;

/// RTL-TCP protocol command codes
pub const COMMAND_HEADER_SIZE: usize = 5;
pub const CMD_SET_FREQUENCY: u8 = 0x01;
pub const CMD_SET_SAMPLE_RATE: u8 = 0x02;
pub const CMD_SET_GAIN_MODE: u8 = 0x03;
pub const CMD_SET_TUNER_GAIN: u8 = 0x04;
pub const CMD_SET_PPM: u8 = 0x05;
pub const CMD_SET_AGC: u8 = 0x08;
pub const CMD_SET_GAIN_BY_INDEX: u8 = 0x0d;
pub const CMD_CHAIN_DETECT: u8 = 0xF0;

/// Magic packet sent to client on connect:
/// "RTL0" (4 bytes) + tuner type 5 (4 bytes BE) + max gain value 0x1d (4 bytes BE)
pub const MAGIC_PACKET: &[u8] = b"RTL0\x00\x00\x00\x05\x00\x00\x00\x1d";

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

/// Valid tuner gain range (0 to 500, representing 0 to 50 dB in 0.1 dB steps)
pub const TUNER_GAIN_MIN: i32 = 0;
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

/// The device operations the command handler needs. Implemented for
/// `rtlsdr_mt::Controller`, and by mocks in tests.
#[allow(clippy::result_unit_err)]
pub trait Tuner {
    fn set_center_freq(&mut self, freq: u32) -> Result<(), ()>;
    fn set_sample_rate(&mut self, rate: u32) -> Result<(), ()>;
    fn set_ppm(&mut self, ppm: i32) -> Result<(), ()>;
    /// Tuner gain mode auto **and** RTL2832 digital AGC on.
    fn enable_agc(&mut self) -> Result<(), ()>;
    /// Tuner gain mode manual **and** RTL2832 digital AGC off.
    fn disable_agc(&mut self) -> Result<(), ()>;
    /// Switch the tuner to manual gain mode and set the gain (tenths of a dB).
    /// Leaves the RTL2832 digital AGC unchanged.
    fn set_tuner_gain(&mut self, gain: i32) -> Result<(), ()>;
    /// Current tuner gain in tenths of a dB.
    fn tuner_gain(&self) -> i32;
    /// Gains the tuner supports, ascending, in tenths of a dB.
    fn tuner_gains(&self) -> Vec<i32>;
}

impl Tuner for rtlsdr_mt::Controller {
    fn set_center_freq(&mut self, freq: u32) -> Result<(), ()> {
        rtlsdr_mt::Controller::set_center_freq(self, freq)
    }
    fn set_sample_rate(&mut self, rate: u32) -> Result<(), ()> {
        rtlsdr_mt::Controller::set_sample_rate(self, rate)
    }
    fn set_ppm(&mut self, ppm: i32) -> Result<(), ()> {
        rtlsdr_mt::Controller::set_ppm(self, ppm)
    }
    fn enable_agc(&mut self) -> Result<(), ()> {
        rtlsdr_mt::Controller::enable_agc(self)
    }
    fn disable_agc(&mut self) -> Result<(), ()> {
        rtlsdr_mt::Controller::disable_agc(self)
    }
    fn set_tuner_gain(&mut self, gain: i32) -> Result<(), ()> {
        rtlsdr_mt::Controller::set_tuner_gain(self, gain)
    }
    fn tuner_gain(&self) -> i32 {
        rtlsdr_mt::Controller::tuner_gain(self)
    }
    fn tuner_gains(&self) -> Vec<i32> {
        // rtlsdr_mt asserts that the tuner reports at least one gain; an
        // unknown tuner reports none. Don't let that panic poison the mutex.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut buf: rtlsdr_mt::TunerGains = [0; 32];
            rtlsdr_mt::Controller::tuner_gains(self, &mut buf).to_vec()
        }))
        .unwrap_or_default()
    }
}

/// The gain configuration the client has asked for.
///
/// In rtl_tcp, command 0x03 sets the tuner gain mode and command 0x08 sets the
/// RTL2832 digital AGC; the two are independent. `rtlsdr_mt` only offers calls
/// that change both at once, so this tracks what was requested and
/// [`GainState::apply`] replays it with the calls available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GainState {
    /// Tuner gain mode: true = manual, false = automatic.
    pub tuner_manual: bool,
    /// RTL2832 digital AGC.
    pub rtl_agc: bool,
    /// Last manual gain the client set, in tenths of a dB.
    pub manual_gain: Option<i32>,
}

impl Default for GainState {
    /// librtlsdr's state after open: tuner gain automatic, RTL AGC off.
    fn default() -> Self {
        Self {
            tuner_manual: false,
            rtl_agc: false,
            manual_gain: None,
        }
    }
}

impl GainState {
    /// Push this state to the device as closely as `rtlsdr_mt` allows.
    ///
    /// Tuner auto with RTL AGC off cannot be expressed: the tuner's
    /// automatic gain takes priority, and the RTL AGC is left on.
    pub fn apply<T: Tuner>(&self, ctl: &mut T) {
        if !self.tuner_manual {
            if !self.rtl_agc {
                debug!("tuner auto gain with RTL AGC off is not supported by the driver binding; RTL AGC stays on");
            }
            if ctl.enable_agc().is_err() {
                warn!("failed to set automatic gain mode");
            }
            return;
        }
        // Read before enable_agc(), which may change what the tuner reports.
        let current = ctl.tuner_gain();
        let mode = if self.rtl_agc {
            ctl.enable_agc()
        } else {
            ctl.disable_agc()
        };
        if mode.is_err() {
            warn!("failed to set RTL AGC {}", on_off(self.rtl_agc));
        }
        // disable_agc() already left the tuner in manual mode. enable_agc()
        // switched it to auto; set_tuner_gain() switches it back to manual
        // without touching the RTL AGC.
        let gain = match (self.rtl_agc, self.manual_gain) {
            (_, Some(g)) => g,
            (true, None) => current,
            (false, None) => return,
        };
        if ctl.set_tuner_gain(gain).is_err() {
            warn!("failed to set tuner gain {gain}");
        }
    }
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

/// Apply one rtl_tcp device command. Commands that are not device commands
/// (such as [`CMD_CHAIN_DETECT`]) are the caller's to handle before this.
pub fn handle_command<T: Tuner>(
    ctl: &std::sync::Mutex<T>,
    gain: &std::sync::Mutex<GainState>,
    cmd: u8,
    payload: [u8; 4],
) -> CommandResult {
    let value_u = u32::from_be_bytes(payload);
    let value_i = i32::from_be_bytes(payload);
    let mut gain = gain.lock().unwrap_or_else(|e| e.into_inner());

    match cmd {
        CMD_SET_FREQUENCY => {
            if let Err(e) = validate_frequency(value_u) {
                warn!("invalid frequency: {e}");
                return CommandResult::Handled;
            }
            info!("setting center freq to {value_u}");
            with_control(ctl, |c| {
                if c.set_center_freq(value_u).is_err() {
                    warn!("failed to set center freq");
                }
            });
        }
        CMD_SET_SAMPLE_RATE => {
            if let Err(e) = validate_sample_rate(value_u) {
                warn!("invalid sample rate: {e}");
                return CommandResult::Handled;
            }
            info!("setting sample rate to {value_u}");
            with_control(ctl, |c| {
                if c.set_sample_rate(value_u).is_err() {
                    warn!("failed to set sample rate");
                }
            });
        }
        CMD_SET_GAIN_MODE => {
            let manual = value_u != 0;
            if gain.tuner_manual != manual {
                info!(
                    "tuner gain mode set to {}",
                    if manual { "manual" } else { "automatic" }
                );
            }
            gain.tuner_manual = manual;
            with_control(ctl, |c| gain.apply(c));
        }
        CMD_SET_TUNER_GAIN => {
            if let Err(e) = validate_tuner_gain(value_i) {
                warn!("invalid tuner gain: {e}");
                return CommandResult::Handled;
            }
            info!("setting manual gain to {value_i}");
            gain.tuner_manual = true;
            gain.manual_gain = Some(value_i);
            with_control(ctl, |c| {
                if c.set_tuner_gain(value_i).is_err() {
                    warn!("failed to set tuner gain");
                }
            });
        }
        CMD_SET_PPM => {
            if let Err(e) = validate_ppm(value_i) {
                warn!("invalid ppm: {e}");
                return CommandResult::Handled;
            }
            info!("setting ppm to {value_i}");
            with_control(ctl, |c| {
                if c.set_ppm(value_i).is_err() {
                    warn!("failed to set ppm");
                }
            });
        }
        CMD_SET_AGC => {
            let on = value_u != 0;
            if gain.rtl_agc != on {
                info!("setting RTL AGC {}", on_off(on));
            }
            gain.rtl_agc = on;
            with_control(ctl, |c| gain.apply(c));
        }
        CMD_SET_GAIN_BY_INDEX => {
            with_control(ctl, |c| {
                let gains = c.tuner_gains();
                // As upstream rtl_tcp: an out-of-range index is ignored.
                let Some(&g) = gains.get(value_u as usize) else {
                    warn!(
                        "gain index {value_u} out of range (tuner has {} gains)",
                        gains.len()
                    );
                    return;
                };
                info!("setting manual gain to {g} (index {value_u})");
                gain.tuner_manual = true;
                gain.manual_gain = Some(g);
                if c.set_tuner_gain(g).is_err() {
                    warn!("failed to set tuner gain");
                }
            });
        }
        _ => return CommandResult::Unsupported,
    }
    CommandResult::Handled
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
    fn test_magic_packet_length() {
        assert_eq!(MAGIC_PACKET.len(), 12);
    }

    #[test]
    fn test_command_constants() {
        assert_eq!(CMD_SET_FREQUENCY, 0x01);
        assert_eq!(CMD_SET_SAMPLE_RATE, 0x02);
        assert_eq!(CMD_SET_GAIN_MODE, 0x03);
        assert_eq!(CMD_SET_TUNER_GAIN, 0x04);
        assert_eq!(CMD_SET_PPM, 0x05);
        assert_eq!(CMD_SET_AGC, 0x08);
        assert_eq!(CMD_SET_GAIN_BY_INDEX, 0x0d);
    }

    #[test]
    fn test_command_header_size() {
        assert_eq!(COMMAND_HEADER_SIZE, 5);
    }

    #[test]
    fn test_magic_packet_content() {
        // "RTL0" + 5 (tuner type) + 0x1d (max gain)
        assert_eq!(&MAGIC_PACKET[0..4], b"RTL0");
        assert_eq!(&MAGIC_PACKET[4..8], &5u32.to_be_bytes());
        assert_eq!(&MAGIC_PACKET[8..12], &0x1du32.to_be_bytes());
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
        assert!(validate_tuner_gain(30).is_ok());
        assert!(validate_tuner_gain(500).is_ok());
    }

    #[test]
    fn test_validate_tuner_gain_invalid() {
        assert!(validate_tuner_gain(TUNER_GAIN_MIN - 1).is_err());
        assert!(validate_tuner_gain(TUNER_GAIN_MAX + 1).is_err());
        assert!(validate_tuner_gain(-10).is_err());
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

    /// Models librtlsdr's two independent switches plus the tuner gain.
    #[derive(Default, Debug)]
    struct MockTuner {
        freq: u32,
        rate: u32,
        ppm: i32,
        tuner_manual: bool,
        rtl_agc: bool,
        gain: i32,
        gains: Vec<i32>,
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
    }

    impl Tuner for MockTuner {
        fn set_center_freq(&mut self, freq: u32) -> Result<(), ()> {
            self.freq = freq;
            Ok(())
        }
        fn set_sample_rate(&mut self, rate: u32) -> Result<(), ()> {
            self.rate = rate;
            Ok(())
        }
        fn set_ppm(&mut self, ppm: i32) -> Result<(), ()> {
            self.ppm = ppm;
            Ok(())
        }
        fn enable_agc(&mut self) -> Result<(), ()> {
            self.tuner_manual = false;
            self.rtl_agc = true;
            Ok(())
        }
        fn disable_agc(&mut self) -> Result<(), ()> {
            self.tuner_manual = true;
            self.rtl_agc = false;
            Ok(())
        }
        fn set_tuner_gain(&mut self, gain: i32) -> Result<(), ()> {
            self.tuner_manual = true;
            self.gain = gain;
            Ok(())
        }
        fn tuner_gain(&self) -> i32 {
            self.gain
        }
        fn tuner_gains(&self) -> Vec<i32> {
            self.gains.clone()
        }
    }

    fn setup() -> (Mutex<MockTuner>, Mutex<GainState>) {
        (
            Mutex::new(MockTuner::r820t()),
            Mutex::new(GainState::default()),
        )
    }

    fn send(ctl: &Mutex<MockTuner>, gs: &Mutex<GainState>, cmd: u8, v: u32) -> CommandResult {
        handle_command(ctl, gs, cmd, v.to_be_bytes())
    }

    #[test]
    fn test_handle_basic_commands() {
        let (ctl, gs) = setup();
        assert_eq!(
            send(&ctl, &gs, CMD_SET_FREQUENCY, 100_500_000),
            CommandResult::Handled
        );
        send(&ctl, &gs, CMD_SET_SAMPLE_RATE, 2_048_000);
        send(&ctl, &gs, CMD_SET_PPM, (-5i32) as u32);
        let t = ctl.lock().unwrap();
        assert_eq!((t.freq, t.rate, t.ppm), (100_500_000, 2_048_000, -5));
    }

    #[test]
    fn test_handle_gain_by_index() {
        // The command from the bug report: [13, 0, 0, 0, 20]
        let (ctl, gs) = setup();
        let r = handle_command(&ctl, &gs, 13, [0, 0, 0, 20]);
        assert_eq!(r, CommandResult::Handled);
        let t = ctl.lock().unwrap();
        assert_eq!(t.gain, 372);
        assert!(t.tuner_manual);
        assert_eq!(gs.lock().unwrap().manual_gain, Some(372));
    }

    #[test]
    fn test_handle_gain_by_index_out_of_range_ignored() {
        let (ctl, gs) = setup();
        send(&ctl, &gs, CMD_SET_TUNER_GAIN, 100);
        send(&ctl, &gs, CMD_SET_GAIN_BY_INDEX, 29);
        assert_eq!(ctl.lock().unwrap().gain, 100);
    }

    #[test]
    fn test_handle_gain_by_index_no_gains() {
        let ctl = Mutex::new(MockTuner::default());
        let gs = Mutex::new(GainState::default());
        assert_eq!(
            send(&ctl, &gs, CMD_SET_GAIN_BY_INDEX, 0),
            CommandResult::Handled
        );
        assert!(!ctl.lock().unwrap().tuner_manual);
    }

    #[test]
    fn test_rtl_agc_on_keeps_manual_gain() {
        // SDR#-style: manual tuner gain plus RTL AGC on.
        let (ctl, gs) = setup();
        send(&ctl, &gs, CMD_SET_GAIN_MODE, 1);
        send(&ctl, &gs, CMD_SET_TUNER_GAIN, 297);
        send(&ctl, &gs, CMD_SET_AGC, 1);
        let t = ctl.lock().unwrap();
        assert!(t.tuner_manual, "RTL AGC must not switch the tuner to auto");
        assert!(t.rtl_agc);
        assert_eq!(t.gain, 297);
    }

    #[test]
    fn test_rtl_agc_on_then_off_keeps_manual_gain() {
        let (ctl, gs) = setup();
        send(&ctl, &gs, CMD_SET_TUNER_GAIN, 297);
        send(&ctl, &gs, CMD_SET_AGC, 1);
        send(&ctl, &gs, CMD_SET_AGC, 0);
        let t = ctl.lock().unwrap();
        assert!(t.tuner_manual);
        assert!(!t.rtl_agc);
        assert_eq!(t.gain, 297);
    }

    #[test]
    fn test_gain_mode_manual_keeps_rtl_agc() {
        let (ctl, gs) = setup();
        send(&ctl, &gs, CMD_SET_AGC, 1);
        send(&ctl, &gs, CMD_SET_GAIN_MODE, 1);
        let t = ctl.lock().unwrap();
        assert!(t.tuner_manual);
        assert!(t.rtl_agc, "gain mode must not switch the RTL AGC off");
    }

    #[test]
    fn test_gain_mode_auto() {
        let (ctl, gs) = setup();
        send(&ctl, &gs, CMD_SET_TUNER_GAIN, 297);
        send(&ctl, &gs, CMD_SET_GAIN_MODE, 0);
        assert!(!ctl.lock().unwrap().tuner_manual);
    }

    #[test]
    fn test_gain_mode_manual_without_gain_does_not_set_gain() {
        let (ctl, gs) = setup();
        ctl.lock().unwrap().gain = 123;
        send(&ctl, &gs, CMD_SET_GAIN_MODE, 1);
        let t = ctl.lock().unwrap();
        assert!(t.tuner_manual);
        assert_eq!(t.gain, 123);
    }

    #[test]
    fn test_invalid_values_ignored() {
        let (ctl, gs) = setup();
        send(&ctl, &gs, CMD_SET_TUNER_GAIN, 600);
        assert_eq!(gs.lock().unwrap().manual_gain, None);
        assert!(!ctl.lock().unwrap().tuner_manual);
    }

    #[test]
    fn test_unsupported_command() {
        let (ctl, gs) = setup();
        assert_eq!(send(&ctl, &gs, 0x0e, 1), CommandResult::Unsupported);
        assert_eq!(send(&ctl, &gs, 0x00, 0), CommandResult::Unsupported);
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
