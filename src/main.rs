use std::io::prelude::*;
use std::io::BufWriter;
use std::io::ErrorKind;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::result::Result as StdResult;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use clap::Parser;
#[cfg(feature = "systemd")]
use listenfd::ListenFd;
use tracing::{error, info, warn};

type SharedController = Arc<Mutex<device::Controller>>;
type EncryptionNonces = Arc<Mutex<Option<([u8; 12], [u8; 12])>>>;
use tokio::sync::broadcast;

mod control;
mod device;
mod encryption;
mod error;
mod proxy;
pub mod stream;
use crate::control::*;
use crate::error::RtlTcpError;
use crate::stream::{is_disconnect_err, OpenClients};
use chacha20::cipher::{KeyIvInit, StreamCipher};

#[derive(Parser, Debug)]
#[clap(
    author,
    version = env!("RTLTCP_VERSION"),
    about = "an I/Q spectrum server for RTL2832 based DVB-T receivers",
    long_about = None
)]
struct Args {
    /// operating mode: "serve" (default) or "proxy"
    #[clap(long, default_value = "serve",
           value_parser = clap::builder::PossibleValuesParser::new(&["serve", "proxy"]))]
    mode: String,

    /// listen address
    #[clap(short, long, default_value = "127.0.0.1")]
    address: String,

    /// master port — accepts the driver connection (alias for --port)
    #[clap(
        short = 'p',
        long = "master-port",
        alias = "port",
        default_value_t = 1234
    )]
    master_port: u16,

    /// slave port — accepts read-only consumer connections
    #[clap(long)]
    slave_port: Option<u16>,

    /// maximum number of connected slaves
    #[clap(long, default_value_t = 10)]
    max_slaves: usize,

    /// upstream rtltcp server (host:port) for proxy mode
    #[clap(long)]
    upstream: Option<String>,

    /// hex-encoded 32-byte encryption key
    #[clap(long, conflicts_with = "key_file")]
    key: Option<String>,

    /// path to 32-byte raw encryption key file
    #[clap(long, conflicts_with = "key")]
    key_file: Option<String>,

    /// device index, or serial number (exact, or a unique prefix or suffix)
    #[clap(
        short = 'd',
        long = "device",
        visible_alias = "device-index",
        default_value = "0"
    )]
    device: String,

    /// number of decoding buffers
    #[clap(short, long, default_value_t = 15)]
    buffers: u32,

    /// tcp sending buffer size (bytes) [default: 512000, range: 1-10485760]
    #[clap(short = 's', long, default_value_t = 512000)]
    tcp_buffers: usize,

    /// socket read timeout in seconds
    #[clap(long, default_value_t = 30)]
    read_timeout: u64,

    /// socket write timeout in seconds
    #[clap(long, default_value_t = 30)]
    write_timeout: u64,

    /// IP whitelist (CIDR notation)
    #[clap(long)]
    whitelist: Vec<String>,

    /// frequency to tune to at startup, in Hz; k/M/G suffixes accepted
    /// (e.g. 162.4M) [default: 100M]
    #[clap(short = 'f', long, value_parser = parse_hz)]
    frequency: Option<u32>,

    /// sample rate in Hz; k/M/G suffixes accepted [default: 2048000]
    #[clap(long, alias = "sample-rate", value_parser = parse_hz)]
    samplerate: Option<u32>,

    /// tuner gain in dB, or 0 for automatic gain [default: 0]
    #[clap(short = 'g', long, value_parser = parse_gain_db, allow_hyphen_values = true)]
    gain: Option<i32>,

    /// frequency correction in ppm [default: 0]
    #[clap(short = 'P', long, allow_hyphen_values = true)]
    ppm: Option<i32>,

    /// enable bias-T on GPIO pin 0 (powers an active antenna or LNA)
    #[clap(short = 'T', long)]
    bias_tee: bool,
}

impl Args {
    /// Startup device settings, with upstream rtl_tcp's defaults.
    fn startup_settings(&self) -> StartupSettings {
        StartupSettings {
            frequency: self.frequency.unwrap_or(StartupSettings::DEFAULT_FREQUENCY),
            sample_rate: self
                .samplerate
                .unwrap_or(StartupSettings::DEFAULT_SAMPLE_RATE),
            gain: self.gain.unwrap_or(0),
            ppm: self.ppm.unwrap_or(0),
            bias_tee: self.bias_tee,
        }
    }
}

fn main() {
    tracing_subscriber::fmt::init();
    let args = Args::parse();
    if let Err(e) = run(args) {
        // stderr, like any CLI error (the log goes to stdout).
        eprintln!("rtltcp2026: {e}");
        std::process::exit(1);
    }
}

fn run(args: Args) -> StdResult<(), RtlTcpError> {
    validate_args(&args)?;

    match args.mode.as_str() {
        "proxy" => run_proxy_multi(args),
        "serve" => {
            if args.slave_port.is_some() {
                run_serve_multi(args)
            } else {
                run_serve_single(args)
            }
        }
        _ => Err(RtlTcpError::Config(format!("unknown mode: {}", args.mode))),
    }
}

/// Validate CLI argument ranges
fn validate_args(args: &Args) -> StdResult<(), RtlTcpError> {
    if args.buffers == 0 || args.buffers > 32 {
        return Err(RtlTcpError::Config(
            "buffers must be between 1 and 32".to_string(),
        ));
    }
    if args.tcp_buffers == 0 || args.tcp_buffers > 10_485_760 {
        return Err(RtlTcpError::Config(
            "tcp_buffers must be between 1 and 10485760 (10MB)".to_string(),
        ));
    }
    if args.read_timeout == 0 {
        return Err(RtlTcpError::Config(
            "read_timeout must be greater than 0".to_string(),
        ));
    }
    if args.write_timeout == 0 {
        return Err(RtlTcpError::Config(
            "write_timeout must be greater than 0".to_string(),
        ));
    }
    if args.mode == "proxy" {
        let device_flags = [
            ("--frequency", args.frequency.is_some()),
            ("--samplerate", args.samplerate.is_some()),
            ("--gain", args.gain.is_some()),
            ("--ppm", args.ppm.is_some()),
            ("--bias-tee", args.bias_tee),
        ];
        if let Some((flag, _)) = device_flags.iter().find(|(_, set)| *set) {
            return Err(RtlTcpError::Config(format!(
                "{flag} applies to serve mode only; in proxy mode the upstream server owns the device"
            )));
        }
    } else {
        let st = args.startup_settings();
        validate_frequency(st.frequency).map_err(RtlTcpError::Config)?;
        validate_device_sample_rate(st.sample_rate).map_err(RtlTcpError::Config)?;
        validate_ppm(st.ppm).map_err(RtlTcpError::Config)?;
    }
    if let Some(sp) = args.slave_port {
        if sp == args.master_port {
            return Err(RtlTcpError::Config(
                "slave-port must differ from master-port".to_string(),
            ));
        }
    }
    Ok(())
}

/// Bind master port with systemd socket activation support
fn bind_master_port(args: &Args) -> StdResult<TcpListener, RtlTcpError> {
    let addr = format!("{}:{}", args.address, args.master_port);
    #[cfg(feature = "systemd")]
    {
        let mut listenfd = ListenFd::from_env();
        if let Some(listener) = listenfd
            .take_tcp_listener(0)
            .map_err(|e| RtlTcpError::Config(format!("could not get fd from env: {e}")))?
        {
            systemd::daemon::notify(false, [(systemd::daemon::STATE_READY, "1")].iter())?;
            return Ok(listener);
        }
    }
    TcpListener::bind(addr).map_err(Into::into)
}

/// Single-client serve mode (original behavior)
fn run_serve_single(args: Args) -> StdResult<(), RtlTcpError> {
    // Warn when binding to all interfaces
    let is_all_interfaces = args.address == "0.0.0.0"
        || args.address == "::"
        || args.address == "[::]"
        || args.address.is_empty();
    if is_all_interfaces {
        warn!(
            "binding to all interfaces ({}) — this exposes the server to all network interfaces",
            args.address
        );
    }

    // Open the device before listening, so a wrong --device fails at startup.
    // It stays open across clients, as in upstream rtl_tcp.
    let (ctl, mut reader, dongle_info) = open_device(&args)?;
    let listener = bind_master_port(&args)?;
    // Non-blocking accept, so a signal between clients is noticed.
    listener.set_nonblocking(true)?;

    let should_exit = Arc::new(AtomicBool::new(false));
    // The connected client's stream, so the signal handler can interrupt it.
    let current_client: Arc<Mutex<Option<TcpStream>>> = Arc::new(Mutex::new(None));

    ctrlc::set_handler({
        let should_exit = should_exit.clone();
        let current_client = current_client.clone();
        // Weak: the handler lives until the process exits, and a strong
        // reference would keep the device from being closed (and the kernel
        // driver from being reattached) when the server returns.
        let ctl = Arc::downgrade(&ctl);
        move || {
            info!("received signal, shutting down");
            should_exit.store(true, Ordering::SeqCst);
            // Stop the sample stream and unblock the control thread's read.
            if let Some(ctl) = ctl.upgrade() {
                with_control(&ctl, |c| c.cancel_async_read());
            }
            if let Ok(client) = current_client.lock() {
                if let Some(ref stream) = *client {
                    let _ = stream.shutdown(Shutdown::Both);
                }
            }
        }
    })
    .map_err(|e| RtlTcpError::Config(format!("could not set signal handler: {e}")))?;

    let unknown_command_count = Arc::new(Mutex::new(0u64));

    while !should_exit.load(Ordering::SeqCst) {
        info!("waiting for connection…");
        let Some((stream, addr)) = accept_until_exit(&listener, &should_exit) else {
            break;
        };

        let client_ip = addr.ip().to_canonical().to_string();
        if check_whitelist(&client_ip, &args.whitelist).is_err() {
            warn!(target: "rtltcp", "Connection from {client_ip} refused — not in whitelist");
            continue;
        }
        info!("connection from {addr}");

        match serve_single_client(
            stream,
            &args,
            &ctl,
            &mut reader,
            &dongle_info,
            &should_exit,
            &current_client,
            &unknown_command_count,
        ) {
            // The device failed (e.g. unplugged): exit, so a supervisor can
            // restart us, rather than serve later clients a dead stream.
            Err(e @ RtlTcpError::Device(_)) => return Err(e),
            Err(e) => log_client_error("client", addr, &e),
            Ok(()) => {}
        }
        info!("client {addr} done");
    }

    info!("rtltcp shut down successfully");
    Ok(())
}

/// Log why a client's handling ended early: info for a client that simply
/// went away (e.g. reset before the header was sent), warn otherwise.
fn log_client_error(role: &str, addr: std::net::SocketAddr, e: &RtlTcpError) {
    if is_client_disconnect(e) {
        info!("{role} {addr} disconnected: {e}");
    } else {
        warn!("{role} {addr}: {e}");
    }
}

fn is_client_disconnect(e: &RtlTcpError) -> bool {
    matches!(e, RtlTcpError::Io(io) if is_disconnect_err(io))
}

/// Accept the next connection on a non-blocking listener; `None` once
/// `should_exit` is set.
fn accept_until_exit(
    listener: &TcpListener,
    should_exit: &AtomicBool,
) -> Option<(TcpStream, std::net::SocketAddr)> {
    while !should_exit.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok(conn) => return Some(conn),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(100))
            }
            Err(e) => {
                // e.g. a connection aborted before accept, or out of file
                // descriptors: keep serving rather than exiting.
                warn!("accept error: {e}");
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    None
}

/// Stream samples to one client and apply its commands, until it disconnects
/// or the server is asked to exit. The device stays open for the next client.
#[allow(clippy::too_many_arguments)]
fn serve_single_client(
    stream: TcpStream,
    args: &Args,
    ctl: &SharedController,
    reader: &mut device::Reader,
    dongle_info: &[u8; 12],
    should_exit: &Arc<AtomicBool>,
    current_client: &Arc<Mutex<Option<TcpStream>>>,
    unknown_command_count: &Arc<Mutex<u64>>,
) -> StdResult<(), RtlTcpError> {
    // Accepted sockets may inherit the listener's non-blocking mode.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(args.read_timeout)))?;
    stream.set_write_timeout(Some(Duration::from_secs(args.write_timeout)))?;
    *current_client.lock().unwrap_or_else(|e| e.into_inner()) = Some(stream.try_clone()?);

    // Set when the client is gone. The sample callback checks it, because a
    // cancel sent before read_async is running is ignored by librtlsdr.
    let client_gone = Arc::new(AtomicBool::new(false));

    let thread_ctl = std::thread::spawn({
        let ctl = ctl.clone();
        let client_gone = client_gone.clone();
        let should_exit = should_exit.clone();
        let unknown_command_count = unknown_command_count.clone();
        let mut stream = stream.try_clone()?;
        move || {
            let mut buf = [0u8; COMMAND_HEADER_SIZE];
            let mut rate_limiter = RateLimiter::new(COMMAND_RATE_LIMIT_INTERVAL);
            loop {
                match stream.read_exact(&mut buf) {
                    Ok(()) => {}
                    Err(e)
                        if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut =>
                    {
                        continue;
                    }
                    Err(e) if is_disconnect_err(&e) => {
                        info!("client disconnected: {e}");
                        break;
                    }
                    Err(e) => {
                        warn!("read error from client: {e}");
                        break;
                    }
                }

                if should_exit.load(Ordering::SeqCst) {
                    info!("exit flag set, stopping control thread");
                    break;
                }

                let cmd = buf[0];
                let payload: [u8; 4] = [buf[1], buf[2], buf[3], buf[4]];

                if cmd == CMD_CHAIN_DETECT {
                    info!("chain detection probe from downstream proxy");
                    if let Err(e) = stream.write_all(&[CMD_CHAIN_DETECT, 0x00, 0x00, 0x00, 0x00]) {
                        warn!("failed to send chain detect ack: {e}");
                    }
                    continue;
                }

                // Space device commands out; never drop them.
                rate_limiter.wait();
                if handle_command(&ctl, cmd, payload) == CommandResult::Unsupported {
                    let mut count = unknown_command_count.lock().unwrap();
                    *count += 1;
                    warn!("recv unsupported command {buf:?} (total unknown commands: {count})");
                }
            }
            // The client is gone: stop streaming to it.
            client_gone.store(true, Ordering::SeqCst);
            with_control(&ctl, |c| c.cancel_async_read());
            info!("control thread exiting");
        }
    });

    let stop = StopFlags {
        client_gone: &client_gone,
        should_exit,
    };
    let result = stream_to_client(&stream, args, ctl, reader, dongle_info, stop);

    // Unblock the control thread if the stream ended first, then wait for it.
    let _ = stream.shutdown(Shutdown::Both);
    *current_client.lock().unwrap_or_else(|e| e.into_inner()) = None;
    if let Err(e) = thread_ctl.join() {
        warn!("control thread panicked: {e:?}");
    }
    result
}

/// Send the connect header, then samples until the read is cancelled.
fn stream_to_client(
    stream: &TcpStream,
    args: &Args,
    ctl: &SharedController,
    reader: &mut device::Reader,
    dongle_info: &[u8; 12],
    stop: StopFlags,
) -> StdResult<(), RtlTcpError> {
    let mut out = BufWriter::with_capacity(args.tcp_buffers, stream.try_clone()?);
    out.write_all(dongle_info)?;
    out.flush()?;

    // Drop samples buffered while no client was connected, as upstream does.
    if let Err(e) = reader.reset_buffer() {
        warn!("{e}");
    }

    if stop.requested() {
        return Ok(());
    }

    let mut sent: u64 = 0;
    let mut cancelled = false;
    let read_result = reader.read_async(args.buffers, 0, |bytes| {
        if cancelled {
            return; // cancel requested; librtlsdr may deliver a few more buffers
        }
        if stop.requested() {
            // Cancelling from inside the callback can't be lost: read_async
            // is running, which an earlier cancel may have missed.
            cancelled = true;
            with_control(ctl, |c| c.cancel_async_read());
            return;
        }
        if let Err(e) = out.write_all(bytes).and_then(|()| out.flush()) {
            if is_disconnect_err(&e) {
                info!("client stopped receiving after {sent} bytes: {e}");
            } else {
                warn!("stream write failed after {sent} bytes: {e}");
            }
            cancelled = true;
            with_control(ctl, |c| c.cancel_async_read());
            return;
        }
        sent += bytes.len() as u64;
    });
    info!("sent {sent} bytes to client");
    read_outcome(read_result, cancelled || stop.requested())
}

/// Why a single-client stream should stop: the client left, or the server is
/// shutting down.
#[derive(Clone, Copy)]
struct StopFlags<'a> {
    client_gone: &'a AtomicBool,
    should_exit: &'a AtomicBool,
}

impl StopFlags<'_> {
    fn requested(&self) -> bool {
        self.client_gone.load(Ordering::SeqCst) || self.should_exit.load(Ordering::SeqCst)
    }
}

/// librtlsdr's read_async only returns once cancelled or when the device
/// fails, so ending with an error, or without a cancel, means the device is
/// gone.
fn read_outcome(
    read_result: device::Result<()>,
    cancel_requested: bool,
) -> StdResult<(), RtlTcpError> {
    match read_result {
        Err(e) => Err(RtlTcpError::Device(format!("sample stream failed: {e}"))),
        Ok(()) if !cancel_requested => Err(RtlTcpError::Device(
            "sample stream ended unexpectedly (device unplugged?)".to_string(),
        )),
        Ok(()) => Ok(()),
    }
}

/// Open the RTL-SDR named by `--device`, apply the startup settings
/// (`--frequency`, `--samplerate`, `--gain`, `--ppm`, `--bias-tee`), and build
/// the rtl_tcp connect header from its tuner.
fn open_device(
    args: &Args,
) -> StdResult<(SharedController, device::Reader, [u8; 12]), RtlTcpError> {
    let spec = args.device.as_str();
    let devices = device::list_devices();
    for d in &devices {
        info!(
            "found device {}: {} {}, serial \"{}\"",
            d.index, d.manufacturer, d.product, d.serial
        );
    }
    let index =
        device::select_device(spec, &devices).map_err(|e| RtlTcpError::Device(e.to_string()))?;
    if let Some(d) = devices.iter().find(|d| d.index == index) {
        info!("using device {index} (serial \"{}\")", d.serial);
    }
    let (mut ctl, reader) = device::open(index)
        .map_err(|e| RtlTcpError::Device(format!("could not open RTL-SDR device {index}: {e}")))?;
    let tuner = ctl.tuner_type();
    let gains = ctl.tuner_gains();
    info!("tuner {tuner:?}, {} gain steps", gains.len());
    if tuner == device::TunerType::Unknown {
        warn!("tuner type unknown; clients may not offer gain control");
    }
    args.startup_settings().apply(&mut ctl);
    Ok((
        Arc::new(Mutex::new(ctl)),
        reader,
        dongle_info(tuner, gains.len()),
    ))
}

/// Multi-client serve mode with master+slave ports and broadcast fan-out to slaves
fn run_serve_multi(args: Args) -> StdResult<(), RtlTcpError> {
    let read_timeout = Duration::from_secs(args.read_timeout);

    // Warn when binding to all interfaces
    let is_all = args.address == "0.0.0.0"
        || args.address == "::"
        || args.address == "[::]"
        || args.address.is_empty();
    if is_all {
        warn!(
            "binding to all interfaces ({}) — exposes server to all networks",
            args.address
        );
    }

    let (ctl, mut reader, dongle_info) = open_device(&args)?;
    let magic_packet = &dongle_info[..];

    let (tx, _rx) = stream::new_broadcast(stream::DEFAULT_BROADCAST_CAPACITY);
    let should_exit = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = sync_channel(1);
    let masters = OpenClients::default();
    let slaves = OpenClients::default();
    let encryption_key = parse_encryption_key(&args)?;
    let encryption_nonces: EncryptionNonces = Arc::new(Mutex::new(None));

    // Signal handler: sets the exit flag and closes client sockets, which
    // unblocks the master's command read.
    ctrlc::set_handler({
        let s = sender.clone();
        let exit = should_exit.clone();
        let masters = masters.clone();
        let slaves = slaves.clone();
        move || {
            info!("received signal, shutting down");
            // Set before cancelling, so the read thread sees a requested stop.
            exit.store(true, Ordering::SeqCst);
            let _ = s.try_send(());
            masters.shutdown_all();
            slaves.shutdown_all();
        }
    })
    .map_err(|e| RtlTcpError::Config(format!("could not set signal handler: {e}")))?;

    // Bind master port
    let master_listener = bind_master_port(&args)?;

    // Bind slave port
    let slave_port = args.slave_port.unwrap();
    let slave_listener = TcpListener::bind(format!("{}:{}", args.address, slave_port))?;
    info!("slave port listening on {slave_port}");

    // Start slave acceptor thread (runs for the life of the process)
    spawn_slave_acceptor(
        slave_listener,
        tx.clone(),
        magic_packet.to_vec(),
        args.whitelist.clone(),
        args.max_slaves,
        args.tcp_buffers,
        should_exit.clone(),
        slaves.clone(),
    );

    // Cancel thread (listens for shutdown signal)
    let thread_cancel = spawn_cancel_thread(ctl.clone(), receiver, should_exit.clone());

    // USB read callback → broadcast (on its own thread so master accept can loop)
    let btx = tx.clone();
    let s = sender.clone();
    let read_thread = thread::spawn({
        let should_exit = should_exit.clone();
        let masters = masters.clone();
        let slaves = slaves.clone();
        move || {
            let result = reader.read_async(args.buffers, 0, move |bytes| {
                if btx.send(bytes.to_vec()).is_err() {
                    let _ = s.try_send(());
                }
            });
            // Reads are only cancelled on shutdown; ending otherwise means
            // the device failed. Stop the server so a supervisor can restart it.
            let outcome = read_outcome(result, should_exit.load(Ordering::SeqCst));
            if let Err(ref e) = outcome {
                error!("{e}; shutting down");
                should_exit.store(true, Ordering::SeqCst);
                masters.shutdown_all();
                slaves.shutdown_all();
            }
            outcome
        }
    });

    // Master reconnection loop (non-blocking accept so Ctrl-C can interrupt)
    master_listener.set_nonblocking(true)?;
    while let Some((master_stream, addr)) = accept_until_exit(&master_listener, &should_exit) {
        let client_ip = addr.ip().to_canonical().to_string();
        if check_whitelist(&client_ip, &args.whitelist).is_err() {
            warn!(target: "rtltcp", "Connection from {client_ip} refused — not in whitelist");
            continue;
        }
        info!("master connected from {addr}");
        // A failure here concerns this client only: log it and keep serving.
        let served = (|| -> StdResult<(), RtlTcpError> {
            master_stream.set_nonblocking(false)?;
            master_stream.set_read_timeout(Some(read_timeout))?;
            master_stream.set_write_timeout(Some(Duration::from_secs(args.write_timeout)))?;

            let _registration = masters.add(&master_stream)?;

            // Subscribe master to broadcast for IQ data
            {
                let mrx = tx.subscribe();
                let mexit = should_exit.clone();
                let mstream = master_stream.try_clone()?;
                let enonces = encryption_nonces.clone();
                let ekey = encryption_key;
                thread::spawn(move || {
                    if let Some(key) = ekey {
                        loop {
                            if let Some((my_nonce, _)) = *enonces.lock().unwrap() {
                                let ew = encryption::EncryptedWriter::new(mstream, key, my_nonce);
                                return stream::write_client_loop(ew, mrx, &mexit);
                            }
                            thread::sleep(Duration::from_millis(10));
                        }
                    } else {
                        stream::write_client_loop(mstream, mrx, &mexit);
                    }
                });
            }

            // Send magic packet
            let mut bufw = BufWriter::with_capacity(args.tcp_buffers, master_stream.try_clone()?);
            bufw.write_all(magic_packet)?;
            bufw.flush()?;

            // Start master control thread
            let unknown_count = Arc::new(Mutex::new(0u64));
            let thread_ctl = spawn_master_control_thread(
                master_stream.try_clone()?,
                ctl.clone(),
                unknown_count,
                should_exit.clone(),
                read_timeout,
                encryption_key,
                encryption_nonces.clone(),
            );

            // Wait for control thread (exits on master disconnect)
            let _ = thread_ctl.join();
            Ok(())
        })();
        if let Err(e) = served {
            log_client_error("master", addr, &e);
        }
        info!("master disconnected, ready for reconnection");

        if should_exit.load(Ordering::SeqCst) {
            break;
        }
    }

    // Full shutdown
    let _ = sender.try_send(());
    let _ = thread_cancel.join();
    let read_result = read_thread
        .join()
        .unwrap_or_else(|_| Err(RtlTcpError::Device("sample read thread panicked".into())));

    masters.shutdown_all();
    slaves.shutdown_all();

    info!("multi-client serve shut down");
    read_result
}

/// Spawn the master command-reading control thread
#[allow(clippy::too_many_arguments)]
fn spawn_master_control_thread(
    stream: TcpStream,
    ctl: Arc<Mutex<device::Controller>>,
    unknown_command_count: Arc<Mutex<u64>>,
    should_exit: Arc<AtomicBool>,
    read_timeout: Duration,
    encryption_key: Option<[u8; 32]>,
    encryption_nonces: EncryptionNonces,
) -> thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut stream = stream;
        stream.set_read_timeout(Some(read_timeout)).ok();
        let mut read_cipher: Option<chacha20::ChaCha20> = None;
        let mut _write_cipher: Option<chacha20::ChaCha20> = None;
        let mut buf = [0u8; COMMAND_HEADER_SIZE];
        let mut rate_limiter = RateLimiter::new(COMMAND_RATE_LIMIT_INTERVAL);
        loop {
            match stream.read_exact(&mut buf) {
                Ok(()) => {
                    if let Some(ref mut cipher) = read_cipher {
                        cipher.apply_keystream(&mut buf);
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                    if should_exit.load(Ordering::SeqCst) {
                        break;
                    }
                    continue;
                }
                Err(e) if is_disconnect_err(&e) => {
                    info!("client disconnected: {e}");
                    break;
                }
                Err(e) => {
                    warn!("read error from client: {e}");
                    break;
                }
            }

            if should_exit.load(Ordering::SeqCst) {
                info!("exit flag set, stopping control thread");
                break;
            }

            let cmd = buf[0];
            let payload: [u8; 4] = [buf[1], buf[2], buf[3], buf[4]];

            if cmd == CMD_CHAIN_DETECT {
                info!("chain detection probe from downstream proxy");
                if let Err(e) = stream.write_all(&[CMD_CHAIN_DETECT, 0x00, 0x00, 0x00, 0x00]) {
                    warn!("failed to send chain detect ack: {e}");
                }
                if let Some(key) = encryption_key {
                    info!("performing encrypted handshake");
                    match encryption::server_nonce_exchange(&mut stream, key) {
                        Ok((my_nonce, peer_nonce)) => {
                            *encryption_nonces.lock().unwrap() = Some((my_nonce, peer_nonce));
                            read_cipher = Some(chacha20::ChaCha20::new(
                                chacha20::Key::from_slice(&key),
                                chacha20::Nonce::from_slice(&peer_nonce),
                            ));
                            _write_cipher = Some(chacha20::ChaCha20::new(
                                chacha20::Key::from_slice(&key),
                                chacha20::Nonce::from_slice(&my_nonce),
                            ));
                            info!("encrypted chain established");
                        }
                        Err(e) => warn!("encrypted handshake failed: {e}"),
                    }
                }
                continue;
            }

            // Space device commands out; never drop them.
            rate_limiter.wait();
            if handle_command(&ctl, cmd, payload) == CommandResult::Unsupported {
                let mut count = unknown_command_count.lock().unwrap();
                *count += 1;
                warn!("recv unsupported command {buf:?} (total unknown commands: {count})");
            }
        }
        info!("control thread exiting");
    })
}

/// Spawn the slave acceptor thread with non-blocking accept loop
#[allow(clippy::too_many_arguments)]
fn spawn_slave_acceptor(
    listener: TcpListener,
    tx: broadcast::Sender<Vec<u8>>,
    magic: Vec<u8>,
    whitelist: Vec<String>,
    max_slaves: usize,
    tcp_buffers: usize,
    should_exit: Arc<AtomicBool>,
    slaves: OpenClients,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        listener.set_nonblocking(true).ok();
        loop {
            if should_exit.load(Ordering::SeqCst) {
                break;
            }
            match listener.accept() {
                Ok((stream, addr)) => {
                    let ip = addr.ip().to_canonical().to_string();
                    if let Err(e) = check_whitelist(&ip, &whitelist) {
                        warn!("slave {ip} refused: {e}");
                        continue;
                    }
                    // Count connected slaves, not connections since startup.
                    // Over the limit, close the connection (dropping `stream`)
                    // so the client sees a refusal rather than a silent hang.
                    if slaves.len() >= max_slaves {
                        warn!("slave {addr} refused: {max_slaves} slaves already connected (--max-slaves)");
                        continue;
                    }
                    info!("slave connected from {addr}");
                    stream.set_write_timeout(Some(Duration::from_secs(30))).ok();
                    let registration = match slaves.add(&stream) {
                        Ok(r) => r,
                        Err(e) => {
                            warn!("slave {addr}: {e}");
                            continue;
                        }
                    };
                    let mut bw = BufWriter::with_capacity(tcp_buffers, stream.try_clone().unwrap());
                    let _ = bw.write_all(&magic);
                    let _ = bw.flush();
                    let rx = tx.subscribe();
                    let exit = should_exit.clone();
                    thread::spawn(move || {
                        stream::write_client_loop(stream, rx, &exit);
                        drop(registration);
                    });
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    warn!("slave accept error: {e}");
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    })
}

/// Spawn the cancel thread that listens for shutdown signal and cancels async reads
fn spawn_cancel_thread(
    ctl: Arc<Mutex<device::Controller>>,
    receiver: std::sync::mpsc::Receiver<()>,
    should_exit: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let _ = receiver.recv();
        info!("stopping read from device");
        // Set before cancelling, so the read thread sees a requested stop.
        should_exit.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = ctl.lock() {
            guard.cancel_async_read();
        }
    })
}

/// Proxy mode: connect upstream, accept local master+slaves, fan-out
fn run_proxy_multi(args: Args) -> StdResult<(), RtlTcpError> {
    let upstream = args
        .upstream
        .as_ref()
        .ok_or_else(|| RtlTcpError::Config("--upstream required in proxy mode".to_string()))?;
    let read_timeout = Duration::from_secs(args.read_timeout);

    let should_exit = Arc::new(AtomicBool::new(false));
    let (sender, _receiver) = sync_channel(1);
    let masters = OpenClients::default();
    let slaves = OpenClients::default();

    ctrlc::set_handler({
        let s = sender.clone();
        let e = should_exit.clone();
        let masters = masters.clone();
        let slaves = slaves.clone();
        move || {
            info!("received signal");
            let _ = s.try_send(());
            e.store(true, Ordering::SeqCst);
            masters.shutdown_all();
            slaves.shutdown_all();
        }
    })
    .map_err(|e| RtlTcpError::Config(format!("could not set signal handler: {e}")))?;

    let master_listener = bind_master_port(&args)?;
    let slave_listener = args
        .slave_port
        .map(|sp| TcpListener::bind(format!("{}:{}", args.address, sp)))
        .transpose()?;

    let (upstream_host, upstream_port_str) = upstream
        .rsplit_once(':')
        .ok_or_else(|| RtlTcpError::Config(format!("invalid upstream: {upstream}")))?;
    let upstream_port: u16 = upstream_port_str
        .parse()
        .map_err(|_| RtlTcpError::Config(format!("invalid upstream port: {upstream_port_str}")))?;

    let encryption_key = parse_encryption_key(&args)?;

    // Connect upstream once — survives master reconnections
    let upstream_conn = proxy::connect_upstream(
        upstream_host,
        upstream_port,
        encryption_key,
        Duration::from_millis(500),
    )?;
    let is_chain = upstream_conn.is_chain;
    let magic_packet = upstream_conn.magic_packet;
    let upstream_write_cipher = Arc::new(Mutex::new(upstream_conn.write_cipher));
    info!("connected to upstream, chain mode: {is_chain}");

    let mut upstream_reader_stream = upstream_conn.stream.try_clone()?;
    let upstream_ctl_stream = Arc::new(Mutex::new(upstream_conn.stream));

    let (tx, _rx) = stream::new_broadcast(stream::DEFAULT_BROADCAST_CAPACITY);

    // Start upstream reader thread → broadcast
    let utx = tx.clone();
    let uexit = should_exit.clone();
    let usender = sender.clone();
    let thread_upstream = thread::spawn(move || {
        let mut buf = vec![0u8; 512 * 1024];
        loop {
            if uexit.load(Ordering::SeqCst) {
                break;
            }
            match upstream_reader_stream.read(&mut buf) {
                Ok(0) => {
                    info!("upstream closed");
                    break;
                }
                Ok(n) => {
                    let _ = utx.send(buf[..n].to_vec());
                }
                Err(ref e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut =>
                {
                    continue
                }
                Err(e) => {
                    warn!("upstream read error: {e}");
                    let _ = usender.try_send(());
                    break;
                }
            }
        }
    });

    // Slave acceptor (runs for the life of the process)
    if let Some(sl) = slave_listener {
        spawn_slave_acceptor(
            sl,
            tx.clone(),
            magic_packet.to_vec(),
            args.whitelist.clone(),
            args.max_slaves,
            args.tcp_buffers,
            should_exit.clone(),
            slaves.clone(),
        );
    }

    master_listener.set_nonblocking(true)?;

    // Master reconnection loop
    while let Some((mut master_stream, addr)) = accept_until_exit(&master_listener, &should_exit) {
        let client_ip = addr.ip().to_canonical().to_string();
        if check_whitelist(&client_ip, &args.whitelist).is_err() {
            warn!(target: "rtltcp", "Connection from {client_ip} refused — not in whitelist");
            continue;
        }
        info!("master connected from {addr}");
        // A failure here concerns this client only: log it and keep serving.
        let served = (|| -> StdResult<(), RtlTcpError> {
            master_stream.set_nonblocking(false)?;
            master_stream.set_read_timeout(Some(read_timeout))?;
            master_stream.set_write_timeout(Some(Duration::from_secs(args.write_timeout)))?;
            let _registration = masters.add(&master_stream)?;

            // Send cached magic packet to local master
            let mut bufw = BufWriter::with_capacity(args.tcp_buffers, master_stream.try_clone()?);
            bufw.write_all(&magic_packet)?;
            bufw.flush()?;

            // Subscribe master to broadcast for IQ data
            {
                let mrx = tx.subscribe();
                let mexit = should_exit.clone();
                let mstream = master_stream.try_clone()?;
                thread::spawn(move || stream::write_client_loop(mstream, mrx, &mexit));
            }

            // Master control thread: forward commands upstream
            let cexit = should_exit.clone();
            let ustream = upstream_ctl_stream.clone();
            let write_cipher = upstream_write_cipher.clone();
            let thread_ctl = thread::spawn(move || {
                let mut buf = [0u8; control::COMMAND_HEADER_SIZE];
                let mut rl = control::RateLimiter::new(control::COMMAND_RATE_LIMIT_INTERVAL);
                loop {
                    match master_stream.read_exact(&mut buf) {
                        Ok(()) => {}
                        Err(ref e)
                            if e.kind() == ErrorKind::WouldBlock
                                || e.kind() == ErrorKind::TimedOut =>
                        {
                            if cexit.load(Ordering::SeqCst) {
                                break;
                            }
                            continue;
                        }
                        Err(ref e) if is_disconnect_err(e) => {
                            info!("master disconnected");
                            break;
                        }
                        Err(e) => {
                            warn!("master read error: {e}");
                            break;
                        }
                    }
                    if cexit.load(Ordering::SeqCst) {
                        break;
                    }
                    rl.wait();
                    let mut guard = write_cipher.lock().unwrap_or_else(|e| {
                        warn!("cipher lock poisoned, recovering");
                        e.into_inner()
                    });
                    if let Some(ref mut cipher) = *guard {
                        cipher.apply_keystream(&mut buf);
                    }
                    if let Ok(mut guard) = ustream.lock() {
                        if let Err(e) = guard.write_all(&buf) {
                            warn!("failed to forward command: {e}");
                            break;
                        }
                    } else {
                        break;
                    }
                }
            });

            // Wait for control thread (exits on master disconnect)
            let _ = thread_ctl.join();
            Ok(())
        })();
        if let Err(e) = served {
            log_client_error("master", addr, &e);
        }
        info!("master disconnected, ready for reconnection");

        if should_exit.load(Ordering::SeqCst) {
            break;
        }
    }

    // Full shutdown
    should_exit.store(true, Ordering::SeqCst);
    masters.shutdown_all();
    slaves.shutdown_all();
    let _ = sender.try_send(());
    let _ = thread_upstream.join();
    info!("proxy mode shut down");
    Ok(())
}

fn parse_encryption_key(args: &Args) -> Result<Option<[u8; 32]>, RtlTcpError> {
    if let Some(ref hex_key) = args.key {
        let bytes = hex::decode(hex_key)
            .map_err(|e| RtlTcpError::Config(format!("invalid hex key: {e}")))?;
        if bytes.len() != 32 {
            return Err(RtlTcpError::Config("key must be 32 bytes".into()));
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(&bytes);
        Ok(Some(k))
    } else if let Some(ref path) = args.key_file {
        let bytes = std::fs::read(path)
            .map_err(|e| RtlTcpError::Config(format!("failed to read key file {path}: {e}")))?;
        if bytes.len() != 32 {
            return Err(RtlTcpError::Config("key must be 32 bytes".into()));
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(&bytes);
        Ok(Some(k))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_disconnect_errors_are_recognised() {
        use std::io::Error;
        assert!(is_client_disconnect(&RtlTcpError::Io(Error::from(
            ErrorKind::ConnectionReset
        ))));
        assert!(is_client_disconnect(&RtlTcpError::Io(Error::from(
            ErrorKind::BrokenPipe
        ))));
        assert!(!is_client_disconnect(&RtlTcpError::Io(Error::from(
            ErrorKind::PermissionDenied
        ))));
        assert!(!is_client_disconnect(&RtlTcpError::Network(
            "connection reset".into()
        )));
    }

    #[test]
    fn read_outcome_cancelled_is_ok() {
        assert!(read_outcome(Ok(()), true).is_ok());
    }

    #[test]
    fn read_outcome_without_cancel_is_device_error() {
        // read_async returned on its own: the device went away.
        let r = read_outcome(Ok(()), false);
        assert!(matches!(r, Err(RtlTcpError::Device(_))), "{r:?}");
    }

    #[test]
    fn read_outcome_error_is_device_error_even_if_cancelled() {
        let err = || device::DeviceError {
            op: "rtlsdr_read_async",
            code: -1,
        };
        for cancelled in [false, true] {
            let r = read_outcome(Err(err()), cancelled);
            assert!(matches!(r, Err(RtlTcpError::Device(_))), "{r:?}");
        }
    }

    #[test]
    fn stop_flags_either_flag_requests_stop() {
        let gone = AtomicBool::new(false);
        let exit = AtomicBool::new(false);
        let stop = StopFlags {
            client_gone: &gone,
            should_exit: &exit,
        };
        assert!(!stop.requested());
        gone.store(true, Ordering::SeqCst);
        assert!(stop.requested());
        gone.store(false, Ordering::SeqCst);
        exit.store(true, Ordering::SeqCst);
        assert!(stop.requested());
    }

    fn device_arg(argv: &[&str]) -> String {
        Args::try_parse_from(argv).unwrap().device
    }

    #[test]
    fn device_flag_forms() {
        assert_eq!(device_arg(&["rtltcp2026"]), "0");
        assert_eq!(device_arg(&["rtltcp2026", "-d", "1"]), "1");
        assert_eq!(
            device_arg(&["rtltcp2026", "--device", "ADSB-1090"]),
            "ADSB-1090"
        );
        // Old flag name still accepted
        assert_eq!(device_arg(&["rtltcp2026", "--device-index", "2"]), "2");
    }

    fn parse(argv: &[&str]) -> Args {
        let mut full = vec!["rtltcp2026"];
        full.extend_from_slice(argv);
        Args::try_parse_from(full).unwrap()
    }

    #[test]
    fn startup_flag_defaults_match_upstream() {
        let st = parse(&[]).startup_settings();
        assert_eq!(st.frequency, 100_000_000);
        assert_eq!(st.sample_rate, 2_048_000);
        assert_eq!(st.gain, 0);
        assert_eq!(st.ppm, 0);
        assert!(!st.bias_tee);
    }

    #[test]
    fn startup_flags_long_and_short() {
        let long = parse(&[
            "--frequency",
            "162.4M",
            "--samplerate",
            "2.4M",
            "--gain",
            "29.7",
            "--ppm",
            "-3",
            "--bias-tee",
        ]);
        let short = parse(&[
            "-f",
            "162.4M",
            "--sample-rate",
            "2400000",
            "-g",
            "29.7",
            "-P",
            "-3",
            "-T",
        ]);
        for a in [long, short] {
            let st = a.startup_settings();
            assert_eq!(st.frequency, 162_400_000);
            assert_eq!(st.sample_rate, 2_400_000);
            assert_eq!(st.gain, 297);
            assert_eq!(st.ppm, -3);
            assert!(st.bias_tee);
            assert!(validate_args(&a).is_ok());
        }
    }

    #[test]
    fn startup_flag_errors() {
        let bad = |argv: &[&str]| {
            let mut full = vec!["rtltcp2026"];
            full.extend_from_slice(argv);
            match Args::try_parse_from(full) {
                Err(_) => true,
                Ok(a) => validate_args(&a).is_err(),
            }
        };
        assert!(bad(&["-f", "abc"]));
        assert!(bad(&["-f", "3G"])); // above the tuner range
        assert!(bad(&["--samplerate", "500k"])); // librtlsdr rejects 300k-900k
        assert!(bad(&["--samplerate", "4M"]));
        assert!(bad(&["-g", "60"]));
        assert!(bad(&["-P", "1000"]));
        assert!(bad(&["--mode", "proxy", "--upstream", "h:1", "-f", "100M"]));
        assert!(bad(&["--mode", "proxy", "--upstream", "h:1", "-T"]));
        assert!(!bad(&["--mode", "proxy", "--upstream", "h:1"]));
    }
}
