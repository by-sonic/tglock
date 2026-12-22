use crate::config::ListenConfig;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite;

pub const DEFAULT_PORT: u16 = 1080;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const INIT_LEN: usize = 64;
const SOCKS5_VERSION: u8 = 0x05;
/// How long to wait for a full MTProto init before treating an ambiguous first
/// byte as the start of a SOCKS5 greeting.
const PROTOCOL_PROBE_TIMEOUT: Duration = Duration::from_millis(250);
const PROTOCOL_PROBE_INTERVAL: Duration = Duration::from_millis(5);
/// Сколько неотвеченных Ping'ов держать, пока отправляющая половина занята.
const PONG_QUEUE: usize = 4;

pub struct Stats {
    pub running: AtomicBool,
    pub active: AtomicU32,
    pub total: AtomicU32,
    pub ws: AtomicU32,
    /// DC последнего разобранного соединения. Показывается, пока туннеля ещё
    /// нет: клиент уже понят, маршрут ещё не выбран.
    seen_dc: AtomicU16,
    pub ws_failures: AtomicU32,
    /// Сколько запросов отклонено политикой «только Telegram».
    ///
    /// В LAN-режиме это единственный признак, отличающий «телефон не дотянулся
    /// до компьютера» от «дотянулся, но попросил адрес, который мы не пускаем».
    /// Раньше отказ происходил молча, и снаружи оба случая выглядели одинаково
    /// (by-sonic/tglock#42).
    pub blocked: AtomicU32,
    /// Сколько клиентов дошло до прокси, но не сумело договориться.
    ///
    /// Почти всегда это несовпадение секрета: в Telegram вписана ссылка от
    /// прошлого запуска. Такое соединение закрывалось молча, и по диагностике
    /// отличить его от рабочего было нельзя.
    pub unknown_clients: AtomicU32,
    /// Сколько соединений открылось и ничего не прислало за `IO_TIMEOUT`.
    ///
    /// Такое соединение закрывается по таймауту и до сих пор не попадало ни в
    /// один счётчик: `unknown_clients` растёт, только когда запрос пришёл и не
    /// разобрался, а не когда его не дождались. По диагностике это выглядело
    /// как соединение без туннеля и ничего больше — а репортёр #42 видел, что
    /// его телефон переустанавливает соединение примерно раз в десять секунд,
    /// то есть ровно с этим периодом.
    pub silent_clients: AtomicU32,
    /// DC и маршрут последнего поднятого туннеля, упакованные в одно значение.
    ///
    /// Раньше это были два независимых поля: номер писало соединение при
    /// разборе init, маршрут — другое соединение после рукопожатия. При
    /// нескольких десятках одновременных соединений пара в строке статуса
    /// складывалась из разных из них, и читалась она как «до этого DC шли
    /// этим маршрутом», хотя означала совсем не это. У DC1, DC3, DC5 и DC203
    /// закреплённый адрес всего один, и «запасного» у них не бывает вовсе —
    /// а строки `DC5 · Запасной Telegram IP` в диагностике встречались
    /// (by-sonic/tglock#42).
    ///
    /// Формат: `dc << 8 | route`, где route — `transport::RouteKind::ui_code`.
    last_tunnel: AtomicU32,
    transport: crate::transport::TransportEngine,
    secret: [u8; 16],
    /// Почему секрет не удалось сохранить, если не удалось.
    secret_write_error: Option<String>,
    events: Mutex<Events>,
    shutdown: Mutex<Option<tokio::sync::watch::Sender<bool>>>,
}

/// Сообщения о подключениях со склейкой недавних повторов.
///
/// Склейка намеренна: отклонённый адрес повторяется десятки раз в минуту,
/// и без склейки журнал превратился бы в одну строку, повторённую сто раз.
/// Число повторов при этом не теряется — оно в счётчике `blocked`.
#[derive(Default)]
struct Events {
    /// С моментом события: окно забирает их позже, а после трея или фона на
    /// Android — намного позже.
    pending: VecDeque<(SystemTime, String)>,
    // FIFO of recent distinct messages, independent from the consumer queue.
    // Once full, evict the oldest entry rather than silencing all future logs.
    seen: VecDeque<String>,
}

/// Сколько разных событий помним, чтобы буфер не рос без границы.
const EVENT_LIMIT: usize = 64;

impl Stats {
    pub fn new() -> Arc<Self> {
        Self::with_stored_secret(initial_secret())
    }

    /// Построить с секретом, про который известно, сохранился он на диск или нет.
    ///
    /// Если не сохранился, при следующем запуске ссылка `tg://proxy` изменится и
    /// Telegram скажет «прокси настроен неверно и будет отключён». Раньше это
    /// происходило молча (by-sonic/tglock#37).
    pub fn with_stored_secret(stored: crate::mtproto::StoredSecret) -> Arc<Self> {
        Self::build(stored.value, stored.write_error)
    }

    /// Build with an explicit proxy secret.
    ///
    /// A daemon must pin this: the secret is half of the `tg://proxy` link, so
    /// generating a fresh one on restart breaks every configured client.
    pub fn with_secret(secret: [u8; 16]) -> Arc<Self> {
        Self::build(secret, None)
    }

    /// Сообщение о том, почему секрет не сохранён, если он не сохранён.
    pub fn secret_write_error(&self) -> Option<&str> {
        self.secret_write_error.as_deref()
    }

    fn build(secret: [u8; 16], secret_write_error: Option<String>) -> Arc<Self> {
        Arc::new(Self {
            running: AtomicBool::new(false),
            active: AtomicU32::new(0),
            total: AtomicU32::new(0),
            ws: AtomicU32::new(0),
            seen_dc: AtomicU16::new(0),
            ws_failures: AtomicU32::new(0),
            blocked: AtomicU32::new(0),
            unknown_clients: AtomicU32::new(0),
            silent_clients: AtomicU32::new(0),
            last_tunnel: AtomicU32::new(0),
            transport: crate::transport::TransportEngine::new(),
            secret,
            secret_write_error,
            events: Mutex::new(Events::default()),
            shutdown: Mutex::new(None),
        })
    }

    /// Запомнить событие, если его нет среди последних EVENT_LIMIT разных сообщений.
    pub fn note(&self, message: impl Into<String>) {
        let message = message.into();
        let mut events = self.events.lock().unwrap();
        if events.seen.contains(&message) {
            return;
        }
        if events.seen.len() == EVENT_LIMIT {
            events.seen.pop_front();
        }
        events.seen.push_back(message.clone());
        if events.pending.len() == EVENT_LIMIT {
            events.pending.pop_front();
        }
        events.pending.push_back((SystemTime::now(), message));
    }

    /// Забрать накопившиеся события. Показывает их GUI или CLI — тот, кто есть.
    pub fn drain_events(&self) -> Vec<String> {
        let events = self.drain_timed_events().into_iter();
        events.map(|(_, message)| message).collect()
    }

    /// То же вместе с моментом, когда событие случилось.
    pub fn drain_timed_events(&self) -> Vec<(SystemTime, String)> {
        self.events.lock().unwrap().pending.drain(..).collect()
    }

    fn note_blocked(&self, destination: &str, port: u16) {
        self.blocked.fetch_add(1, Ordering::Relaxed);
        self.note(format!(
            "Отклонено: {destination}:{port} — адрес не из сетей Telegram"
        ));
    }

    /// Клиент дошёл, но договориться с ним не удалось.
    ///
    /// Раньше такое соединение закрывалось молча: `active` дёргался вверх и
    /// обратно, и всё. По диагностике это неотличимо от «клиент подключился и
    /// работает», хотя означает противоположное (by-sonic/tglock#42).
    fn note_unknown_client(&self, peer: Option<SocketAddr>, reason: &str) {
        self.unknown_clients.fetch_add(1, Ordering::Relaxed);
        let who = match peer {
            Some(peer) => peer.ip().to_string(),
            None => "неизвестный адрес".to_owned(),
        };
        self.note(format!("Клиент {who}: {reason}"));
    }

    /// Клиент открыл соединение и не сказал ничего.
    ///
    /// Отличается от `note_unknown_client` тем, что там запрос пришёл и не
    /// разобрался, а здесь его не дождались. Для клиента, который открывает
    /// соединения про запас, это норма; для клиента, который переоткрывает их
    /// в такт с таймаутом, — нет, и разницу видно только по счётчику
    /// (by-sonic/tglock#42).
    fn note_silent_client(&self, peer: Option<SocketAddr>, reason: &str) {
        self.silent_clients.fetch_add(1, Ordering::Relaxed);
        let who = match peer {
            Some(peer) => peer.ip().to_string(),
            None => "неизвестный адрес".to_owned(),
        };
        self.note(format!(
            "Клиент {who}: {reason} за {} с — соединение закрыто",
            IO_TIMEOUT.as_secs()
        ));
    }

    /// Отметить, что до прокси дотянулось устройство из сети, а не с этой машины.
    ///
    /// Это первое, что нужно знать при разборе LAN-режима: если строки нет,
    /// телефон до компьютера не дошёл, и дело в сети, а не в TGLock.
    fn note_peer(&self, peer: SocketAddr) {
        if peer.ip().is_loopback() {
            return;
        }
        self.note(format!("Подключилось устройство из сети: {}", peer.ip()));
    }

    /// Запомнить DC, с которым пришёл клиент. Туннеля может ещё не быть.
    fn note_dc(&self, dc: u16) {
        self.seen_dc.store(dc, Ordering::Relaxed);
    }

    /// Запомнить, каким маршрутом поднялся туннель и до какого DC.
    ///
    /// Пишется одним значением, чтобы пара в диагностике всегда была из
    /// одного соединения.
    fn note_tunnel(&self, dc: u16, route: u8) {
        self.last_tunnel
            .store(u32::from(dc) << 8 | u32::from(route), Ordering::Relaxed);
    }

    /// Номер дата-центра для показа: из последнего поднятого туннеля, а пока
    /// туннеля не было — из последнего разобранного соединения.
    pub fn last_dc(&self) -> u16 {
        match self.last_tunnel.load(Ordering::Relaxed) {
            0 => self.seen_dc.load(Ordering::Relaxed),
            packed => (packed >> 8) as u16,
        }
    }

    /// Маршрут последнего поднятого туннеля. См. `transport::RouteKind::ui_code`.
    pub fn last_route(&self) -> u8 {
        (self.last_tunnel.load(Ordering::Relaxed) & 0xff) as u8
    }

    pub fn telegram_secret(&self) -> String {
        crate::mtproto::telegram_secret(&self.secret)
    }

    /// Сколько отдельных маршрутов не ответило.
    ///
    /// Отличается от `ws_failures`: тот растёт только когда упали все маршруты
    /// и соединение не состоялось. Этот показывает перебор, который прошёл
    /// незаметно — например, когда закреплённый адрес мёртв, а запасной
    /// работает (by-sonic/tglock#32).
    pub fn route_failures(&self) -> u32 {
        self.transport.route_failures()
    }

    pub fn set_worker_domain(&self, domain: &str) {
        let result = self
            .transport
            .set_worker_domains(&crate::transport::domain_list(domain));
        // Молчание здесь неотличимо от «воркер работает»: пока строка не
        // попадала в список маршрутов, об этом не сообщалось ничем, и человек
        // считал резервный маршрут настроенным (by-sonic/tglock#50).
        for rejected in &result.rejected {
            self.note(format!(
                "Cloudflare Worker «{rejected}» не похож на имя хоста — маршрут не добавлен. Нужно только имя, без https:// и без косой черты: example.workers.dev"
            ));
        }
        for accepted in &result.accepted {
            self.note(format!("Cloudflare Worker в списке маршрутов: {accepted}"));
        }
    }

    /// Свои домены на Cloudflare для CF-прокси (`kwsN.<домен>`, docs/CF_PROXY.md).
    pub fn set_cf_proxy_domain(&self, domain: &str) {
        let result = self
            .transport
            .set_cf_proxy_domains(&crate::transport::domain_list(domain));
        for rejected in &result.rejected {
            self.note(format!(
                "CF-прокси «{rejected}» не похож на имя домена — маршрут не добавлен. Нужен только домен, без https:// и без kws: example.com"
            ));
        }
        for accepted in &result.accepted {
            self.note(format!(
                "CF-прокси в списке маршрутов: kws1.{accepted} … kws5.{accepted}, kws203.{accepted}"
            ));
        }
    }

    pub fn stop(&self) {
        if let Some(sender) = self.shutdown.lock().unwrap().take() {
            let _ = sender.send(true);
        }
    }
}

#[cfg(not(test))]
fn initial_secret() -> crate::mtproto::StoredSecret {
    crate::mtproto::load_or_create_secret()
}

#[cfg(test)]
fn initial_secret() -> crate::mtproto::StoredSecret {
    crate::mtproto::StoredSecret {
        value: crate::mtproto::generate_secret(),
        write_error: None,
    }
}

/// Claim the local port.
///
/// Separated from [`serve`] so a caller can report a port conflict before it
/// tells the user the proxy is running.
pub async fn bind(listen: ListenConfig) -> Result<TcpListener, String> {
    TcpListener::bind(listen.addr)
        .await
        .map_err(|error| format!("Cannot listen on {}: {}", listen.addr, error))
}

/// Bind and serve until [`Stats::stop`] is called.
pub async fn run(stats: Arc<Stats>, listen: ListenConfig) -> Result<(), String> {
    let listener = bind(listen).await?;
    serve(stats, listener, listen.allow_direct).await
}

/// Accept clients on an already bound listener.
pub async fn serve(
    stats: Arc<Stats>,
    listener: TcpListener,
    allow_direct: bool,
) -> Result<(), String> {
    serve_with_accept(stats, allow_direct, || listener.accept()).await
}

async fn serve_with_accept<F>(
    stats: Arc<Stats>,
    allow_direct: bool,
    mut accept: impl FnMut() -> F,
) -> Result<(), String>
where
    F: std::future::Future<Output = std::io::Result<(TcpStream, SocketAddr)>>,
{
    use std::io::ErrorKind;

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    *stats.shutdown.lock().unwrap() = Some(shutdown_tx);
    // A Stop immediately after observing running=true must reach this listener.
    stats.running.store(true, Ordering::SeqCst);
    let mut tasks = tokio::task::JoinSet::new();

    const FIRST_RETRY: Duration = Duration::from_millis(50);
    let mut retry_delay = FIRST_RETRY;
    let result = loop {
        tokio::select! {
            result = accept() => {
                match result {
                    Ok((stream, peer)) => {
                        retry_delay = FIRST_RETRY;
                        let s = stats.clone();
                        s.note_peer(peer);
                        s.active.fetch_add(1, Ordering::Relaxed);
                        s.total.fetch_add(1, Ordering::Relaxed);
                        tasks.spawn(async move {
                            let _ = handle(stream, &s, allow_direct).await;
                            s.active.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                    // The socket itself is unusable; retrying cannot help.
                    Err(error) if error.kind() == ErrorKind::InvalidInput => {
                        break Err(format!("Accept failed: {error}"));
                    }
                    // Everything else passes: a queued client disappeared, the
                    // network went down, or the process ran out of descriptors
                    // (EMFILE has no ErrorKind of its own, so an allow-list
                    // missed it). Ending the listener here switches the proxy
                    // off for everyone and stops Android's foreground service.
                    Err(error) => {
                        stats.note(format!("Временная ошибка приёма подключения, повторяем: {error}"));
                        // Bound retry frequency even if the OS keeps returning errors.
                        tokio::select! {
                            _ = shutdown_rx.changed() => break Ok(()),
                            _ = tokio::time::sleep(retry_delay) => {
                                retry_delay = (retry_delay * 2).min(Duration::from_secs(2));
                            }
                        }
                    }
                }
            }
            _ = shutdown_rx.changed() => break Ok(()),
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    };

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    stats.active.store(0, Ordering::Relaxed);
    stats.ws.store(0, Ordering::Relaxed);
    *stats.shutdown.lock().unwrap() = None;
    stats.running.store(false, Ordering::SeqCst);
    result
}

// -- SOCKS5 -----------------------------------------------------------------

#[derive(Debug, Eq, PartialEq)]
enum Protocol {
    Socks5,
    MtProto,
    Empty,
}

async fn handle(
    s: TcpStream,
    stats: &Stats,
    allow_direct: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    match detect_protocol(&s, stats).await? {
        Protocol::Socks5 => handle_socks5(s, stats, allow_direct).await,
        Protocol::MtProto => handle_mtproto(s, stats).await,
        Protocol::Empty => Ok(()),
    }
}

/// Decide which protocol a fresh client is speaking without consuming anything.
///
/// A SOCKS5 greeting starts with `0x05` — but so does one in every 256 MTProto
/// init packets, because the client fills those 64 bytes at random and
/// `mtproto::is_reserved_opening` only avoids `0xef`, `0xee`, `0xdd`, HTTP verbs
/// and the TLS record header. Deciding on the first byte alone therefore sends
/// roughly one connection in 256 down the SOCKS5 path, where it dies. From the
/// outside that looks exactly like Telegram sending messages every other try.
///
/// When the first byte is ambiguous, wait briefly: a real SOCKS5 client sends a
/// short greeting and then blocks on our reply, so only MTProto produces a full
/// 64-byte init that decodes under our secret.
async fn detect_protocol(
    stream: &TcpStream,
    stats: &Stats,
) -> Result<Protocol, Box<dyn std::error::Error + Send + Sync>> {
    let mut probe = [0; INIT_LEN];
    let peeked = match tokio::time::timeout(IO_TIMEOUT, stream.peek(&mut probe[..1])).await {
        Ok(peeked) => peeked?,
        Err(_) => {
            stats.note_silent_client(stream.peer_addr().ok(), "не прислал ни байта");
            return Err("client protocol detection timeout".into());
        }
    };
    if peeked == 0 {
        return Ok(Protocol::Empty);
    }
    if probe[0] != SOCKS5_VERSION {
        return Ok(Protocol::MtProto);
    }

    let deadline = tokio::time::Instant::now() + PROTOCOL_PROBE_TIMEOUT;
    loop {
        if stream.peek(&mut probe).await? == INIT_LEN {
            return Ok(
                if crate::mtproto::parse_client_init(&probe, &stats.secret).is_some() {
                    Protocol::MtProto
                } else {
                    Protocol::Socks5
                },
            );
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(Protocol::Socks5);
        }
        tokio::time::sleep(PROTOCOL_PROBE_INTERVAL).await;
    }
}

/// Куда просится SOCKS5-клиент и что с этим делать.
#[derive(Debug, Eq, PartialEq)]
enum Destination {
    /// Адрес дата-центра Telegram: дальше идёт MTProto, его заворачиваем в
    /// WebSocket — ради этого TGLock и существует.
    DataCentre(IpAddr),
    /// Имя из веб-инфраструктуры Telegram. Это обычный HTTPS, а не MTProto:
    /// клиент ходит сюда за конфигурацией, превью и файлами CDN. Заворачивать
    /// такое соединение в MTProto-туннель нельзя, его нужно пропустить как есть.
    ///
    /// На телефоне эти запросы идут через тот же прокси, поэтому в LAN-режиме
    /// они разрешены — иначе клиент не может даже дочитать свою конфигурацию.
    TelegramWeb,
    /// Всё остальное. На loopback пропускается напрямую, на сетевом адресе —
    /// отклоняется, иначе LAN-режим стал бы открытым прокси.
    Elsewhere,
}

fn classify(address: &str) -> Destination {
    match address.parse::<IpAddr>() {
        Ok(ip) if crate::telegram_net::is_telegram(ip) => Destination::DataCentre(ip),
        Ok(_) => Destination::Elsewhere,
        Err(_) if crate::telegram_net::is_telegram_host(address) => Destination::TelegramWeb,
        Err(_) => Destination::Elsewhere,
    }
}

async fn handle_socks5(
    mut s: TcpStream,
    stats: &Stats,
    allow_direct: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    s.set_nodelay(true)?;
    let peer = s.peer_addr().ok();

    let request = tokio::time::timeout(IO_TIMEOUT, read_socks5_request(&mut s))
        .await
        .map_err(|_| "SOCKS5 handshake timeout".to_owned())
        .and_then(|result| result.map_err(|error| error.to_string()));
    let (addr, port) = match request {
        Ok(request) => request,
        Err(error) => {
            stats.note_unknown_client(peer, &format!("SOCKS5-приветствие не разобрано ({error})"));
            return Err(error.into());
        }
    };
    let destination = classify(&addr);
    if destination == Destination::Elsewhere && !allow_direct {
        stats.note_blocked(&addr, port);
        write_socks_reply(&mut s, 0x02).await?;
        return Err("LAN mode only permits Telegram destinations".into());
    }

    let Destination::DataCentre(ip) = destination else {
        // Connect first: a success reply sent in advance would turn a refused
        // destination into a connection that opens and then breaks.
        let remote = match connect_direct(&addr, port, allow_direct).await {
            Ok(remote) => remote,
            Err(error) => {
                write_socks_reply(&mut s, 0x04).await?;
                return Err(error);
            }
        };
        write_socks_reply(&mut s, 0x00).await?;
        tcp_relay(s, remote).await;
        return Ok(());
    };

    // What the client speaks is only known once it has been told to go ahead.
    write_socks_reply(&mut s, 0x00).await?;
    let init = match tokio::time::timeout(IO_TIMEOUT, read_opening(&mut s)).await {
        Ok(opening) => match opening? {
            Opening::Init(init) => init,
            Opening::Other(start) => {
                let mut remote = connect_direct(&addr, port, allow_direct).await?;
                remote.write_all(&start).await?;
                tcp_relay(s, remote).await;
                return Ok(());
            }
        },
        Err(_) => {
            stats.note_silent_client(peer, "открыл SOCKS5 и не прислал MTProto-init");
            return Err("MTProto init timeout".into());
        }
    };

    let (dc, media) = dc_from_init(&init)
        .unwrap_or_else(|| (crate::telegram_net::dc_from_ip(ip).unwrap_or(2), false));
    stats.note_dc(dc);
    let result = ws_tunnel(s, dc, media, &init, None, stats).await;
    if result.is_err() {
        stats.ws_failures.fetch_add(1, Ordering::Relaxed);
    }
    result
}

/// Первые байты SOCKS5-клиента, который попросил адрес Telegram.
#[derive(Debug, Eq, PartialEq)]
enum Opening {
    /// obfuscated2: заворачивается в туннель.
    Init([u8; INIT_LEN]),
    /// Что-то другое. На адресах Telegram живёт и обычный HTTPS (t.me,
    /// telegram.org), и браузер с SOCKS5 просит их по IP. В туннеле такой поток
    /// ломался и заодно отправлял на паузу рабочий маршрут дата-центра.
    Other(Vec<u8>),
}

async fn read_opening<S>(stream: &mut S) -> std::io::Result<Opening>
where
    S: AsyncRead + Unpin,
{
    let mut opening = [0; INIT_LEN];
    let mut length = 0;
    while length < INIT_LEN {
        match stream.read(&mut opening[length..]).await? {
            0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            read => length += read,
        }
        // Другие протоколы не обязаны прислать 64 байта сразу, поэтому они
        // узнаются по началу, с которого init начинаться не может.
        if crate::mtproto::is_reserved_opening(&opening[..length]) {
            return Ok(Opening::Other(opening[..length].to_vec()));
        }
    }
    Ok(if crate::mtproto::is_transport_init(&opening) {
        Opening::Init(opening)
    } else {
        Opening::Other(opening.to_vec())
    })
}

/// Открыть прямое соединение по адресу, который назвал клиент.
///
/// В ограниченном режиме имя разрешается заранее и проверяется, куда оно
/// указывает: список доменов принадлежит Telegram, но DNS-ответ приходит извне,
/// а адрес назначения выбирает чужое устройство. Без проверки ответ вида
/// `127.0.0.1` или `192.168.0.1` сделал бы TGLock дверью во внутреннюю сеть
/// этой машины.
async fn connect_direct(
    address: &str,
    port: u16,
    allow_direct: bool,
) -> Result<TcpStream, Box<dyn std::error::Error + Send + Sync>> {
    let remote = tokio::time::timeout(IO_TIMEOUT, dial_direct(address, port, allow_direct))
        .await
        .map_err(|_| "direct connection timeout")??;
    let _ = remote.set_nodelay(true);
    Ok(remote)
}

async fn dial_direct(
    address: &str,
    port: u16,
    allow_direct: bool,
) -> Result<TcpStream, Box<dyn std::error::Error + Send + Sync>> {
    if allow_direct {
        return Ok(TcpStream::connect((address, port)).await?);
    }

    let mut last = None;
    for candidate in tokio::net::lookup_host((address, port)).await? {
        if is_private(candidate.ip()) {
            continue;
        }
        match TcpStream::connect(candidate).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Some(error),
        }
    }
    Err(match last {
        Some(error) => Box::new(error) as Box<dyn std::error::Error + Send + Sync>,
        None => format!("{address} resolves only to addresses inside this network").into(),
    })
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_unspecified()
                || ip.octets()[0] == 0
                // 100.64.0.0/10, операторский NAT
                || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                // fc00::/7 — уникальные локальные, fe80::/10 — link-local
                || (ip.segments()[0] & 0xfe00) == 0xfc00
                || (ip.segments()[0] & 0xffc0) == 0xfe80
                || ip.to_ipv4_mapped().is_some_and(|ip| is_private(IpAddr::V4(ip)))
        }
    }
}

async fn handle_mtproto(
    mut stream: TcpStream,
    stats: &Stats,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    stream.set_nodelay(true)?;
    let peer = stream.peer_addr().ok();
    let mut init = [0; 64];
    match tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut init)).await {
        Ok(result) => {
            result?;
        }
        Err(_) => {
            stats.note_silent_client(peer, "начал MTProto-init и не дослал его");
            return Err("MTProto init timeout".into());
        }
    }
    let parsed = match crate::mtproto::parse_client_init(&init, &stats.secret) {
        Some(parsed) => parsed,
        None => {
            // Секрет — половина ссылки `tg://proxy`. Клиент с сохранённой
            // ссылкой от прошлого запуска попадает ровно сюда, и Telegram
            // показывает ему «прокси настроен неверно».
            stats.note_unknown_client(
                peer,
                "MTProto-init не разобран. Скорее всего в Telegram вписан другой \
                 секрет — сверьте ссылку tg://proxy с той, что показана сейчас",
            );
            return Err("invalid MTProto init or secret".into());
        }
    };

    stats.note_dc(parsed.dc);
    let result = ws_tunnel(
        stream,
        parsed.dc,
        parsed.media,
        &parsed.relay_init,
        Some(parsed.crypto),
        stats,
    )
    .await;
    if result.is_err() {
        stats.ws_failures.fetch_add(1, Ordering::Relaxed);
    }
    result
}

async fn read_socks5_request<S>(
    stream: &mut S,
) -> Result<(String, u16), Box<dyn std::error::Error + Send + Sync>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let version = stream.read_u8().await?;
    let method_count = stream.read_u8().await? as usize;
    if version != 0x05 || method_count == 0 {
        return Err("invalid SOCKS5 greeting".into());
    }

    let mut methods = vec![0; method_count];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        stream.write_all(&[0x05, 0xff]).await?;
        return Err("SOCKS5 client does not support no-auth mode".into());
    }
    stream.write_all(&[0x05, 0x00]).await?;

    let version = stream.read_u8().await?;
    let command = stream.read_u8().await?;
    let reserved = stream.read_u8().await?;
    let address_type = stream.read_u8().await?;
    if version != 0x05 || reserved != 0 {
        return Err("invalid SOCKS5 request".into());
    }
    if command != 0x01 {
        write_socks_reply(stream, 0x07).await?;
        return Err("unsupported SOCKS5 command".into());
    }

    let address = match address_type {
        0x01 => {
            let mut octets = [0; 4];
            stream.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        0x03 => {
            let length = stream.read_u8().await? as usize;
            if length == 0 {
                return Err("empty SOCKS5 domain".into());
            }
            let mut domain = vec![0; length];
            stream.read_exact(&mut domain).await?;
            String::from_utf8(domain)?
        }
        0x04 => {
            let mut octets = [0; 16];
            stream.read_exact(&mut octets).await?;
            std::net::Ipv6Addr::from(octets).to_string()
        }
        _ => {
            write_socks_reply(stream, 0x08).await?;
            return Err("unsupported SOCKS5 address type".into());
        }
    };
    let port = stream.read_u16().await?;
    Ok((address, port))
}

async fn write_socks_reply<S>(stream: &mut S, status: u8) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream
        .write_all(&[0x05, status, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .await
}

// -- DC detection -----------------------------------------------------------

fn dc_from_init(init: &[u8; 64]) -> Option<(u16, bool)> {
    use aes::Aes256;
    use cipher::{KeyIvInit, StreamCipher};
    type Ctr = ctr::Ctr128BE<Aes256>;

    let mut dec = *init;
    let mut c = Ctr::new(init[8..40].into(), init[40..56].into());
    c.apply_keystream(&mut dec);

    let id = i16::from_le_bytes([dec[60], dec[61]]);
    let dc = id.unsigned_abs();
    matches!(dc, 1..=5 | 203).then_some((dc, id < 0))
}

// -- WebSocket tunnel -------------------------------------------------------

/// Counts opened upstream transports, not pending connection attempts.
/// WebSocket routes have completed their upgrade; native CDN routes have an
/// open TCP socket. Neither alone proves a successful Telegram protocol reply.
struct EstablishedTunnel<'a>(&'a Stats);

impl<'a> EstablishedTunnel<'a> {
    fn new(stats: &'a Stats) -> Self {
        stats.ws.fetch_add(1, Ordering::Relaxed);
        Self(stats)
    }
}

impl Drop for EstablishedTunnel<'_> {
    fn drop(&mut self) {
        self.0.ws.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Что делать, если провайдер не пускает к адресам Telegram совсем. В
/// by-sonic/tglock#76 у Ростелекома отвечал только фронт DC2 и DC4, а до DC1,
/// DC3 и DC5 не доходил ни один TCP-пакет; без Cloudflare туда дороги нет.
const CLOUDFLARE_HINT: &str = "Если туннели не поднимаются постоянно, провайдер режет \
     адреса Telegram. Обойти это можно через Cloudflare: свой домен (Настройки → Свой \
     домен на Cloudflare, docs/CF_PROXY.md) или Cloudflare Worker (docs/CLOUDFLARE_WORKER.md)";

async fn ws_tunnel(
    tcp: TcpStream,
    dc: u16,
    media: bool,
    init: &[u8; 64],
    crypto: Option<crate::mtproto::CryptoContext>,
    stats: &Stats,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use futures_util::{SinkExt, StreamExt};

    let (connection, connected) = match stats.transport.connect(dc, media).await {
        Ok(connected) => connected,
        Err(error) => {
            // Единственное место, где известно, ПОЧЕМУ туннеля нет. Раньше
            // текст уходил в `Err` и там пропадал: оставался счётчик сбоев без
            // причины, и отличить «провайдер режет адреса» от «воркер отвечает
            // отказом» было нечем (by-sonic/tglock#50).
            stats.note(error.clone());
            if !stats.transport.has_cloudflare_routes() {
                // Одна и та же строка попадает в журнал один раз.
                stats.note(CLOUDFLARE_HINT);
            }
            return Err(error.into());
        }
    };
    let _tunnel = EstablishedTunnel::new(stats);
    stats.note_tunnel(dc, connected.route.kind.ui_code());

    let ws = match connection {
        crate::transport::TelegramConnection::WebSocket(ws) => *ws,
        crate::transport::TelegramConnection::Tcp(remote) => {
            return cdn_tcp_tunnel(tcp, remote, init, crypto, stats, &connected, dc).await;
        }
    };

    let (mut tcp_r, mut tcp_w) = tokio::io::split(tcp);
    let (mut ws_w, mut ws_r) = ws.split();
    let (upstream_crypto, downstream_crypto) = match crypto.map(|crypto| crypto.split()) {
        Some((upstream, downstream)) => (Some(upstream), Some(downstream)),
        None => (None, None),
    };

    // Send buffered init as first frame
    ws_w.send(tungstenite::Message::Binary(init.to_vec()))
        .await
        .map_err(|error| tunnel_route_error(stats, &connected, dc, &error.to_string()))?;
    let health = TunnelHealth::new();

    // Ping приходит в половину, которая читает, а отвечать на него должна та,
    // которая пишет: владелец у отправляющей половины строго один.
    let (pong_tx, mut pong_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(PONG_QUEUE);

    // Направления работают независимо друг от друга. Раньше это был один
    // `select!`, и любое ожидание внутри него останавливало вторую половину:
    // непрерывная загрузка не давала опросить клиента вообще, а клиент,
    // который не успевал разбирать входящий поток, замораживал заодно и свою
    // отправку. Telegram при этом ждёт от клиента подтверждений — без них
    // сессия встаёт при живом туннеле (by-sonic/tglock#42, #32).
    let downstream = async {
        let mut crypto = downstream_crypto;
        while let Some(message) = ws_r.next().await {
            match message {
                Ok(tungstenite::Message::Binary(mut data)) => {
                    if !data.is_empty() {
                        health.note_reply();
                    }
                    if let Some(crypto) = &mut crypto {
                        crypto.apply(data.as_mut());
                    }
                    tcp_w.write_all(data.as_ref()).await?;
                    tcp_w.flush().await?;
                }
                Ok(tungstenite::Message::Ping(payload)) => {
                    if pong_tx.send(payload).await.is_err() {
                        break;
                    }
                }
                Ok(tungstenite::Message::Close(frame)) => {
                    // Telegram may send code 1000 even for transport errors;
                    // the actual error is a signed decimal in the reason.
                    // https://core.telegram.org/mtproto/transports#websocket
                    let transport_error = frame.as_ref().is_some_and(|frame| {
                        frame
                            .reason
                            .trim()
                            .parse::<i32>()
                            .is_ok_and(|code| code != 0)
                            || frame.code != tungstenite::protocol::frame::coding::CloseCode::Normal
                    });
                    if !health.replied() || transport_error {
                        let reason = match frame {
                            Some(frame) => describe_ws_close(frame.code.into(), &frame.reason),
                            None => "WebSocket закрыт без ответа Telegram".to_owned(),
                        };
                        return Err(tunnel_route_error(stats, &connected, dc, &reason));
                    }
                    return Ok(());
                }
                Err(error) => {
                    return Err(tunnel_broke(
                        stats,
                        &connected,
                        dc,
                        &error.to_string(),
                        &health,
                    ));
                }
                Ok(_) => {}
            }
        }
        if !health.replied() {
            return Err(tunnel_route_error(
                stats,
                &connected,
                dc,
                "WebSocket завершён без ответа Telegram",
            ));
        }
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    };

    let upstream = async {
        let mut crypto = upstream_crypto;
        // Worker пишет кадры в обычный TCP до Telegram, там они ничего не значат.
        // Отдельный кадр на пакет нужен только WebSocket Telegram, на 443 и на 80.
        let mut splitter = (connected.route.kind != crate::transport::RouteKind::CloudflareWorker)
            .then(|| crate::mtproto::PacketSplitter::from_init(init));
        let mut buf = vec![0u8; 65536];
        loop {
            tokio::select! {
                read = tcp_r.read(&mut buf) => match read {
                    Ok(0) => {
                        if let Some(tail) = splitter.as_mut().and_then(|splitter| splitter.finish()) {
                            let _ = ws_w.send(tungstenite::Message::Binary(tail)).await;
                        }
                        break;
                    }
                    Err(error) => return Err(error.into()),
                    Ok(read) => {
                        health.note_request();
                        if let Some(crypto) = &mut crypto {
                            crypto.apply(&mut buf[..read]);
                        }
                        let packets = match &mut splitter {
                            Some(splitter) => splitter.push(&buf[..read]),
                            None => vec![buf[..read].to_vec()],
                        };
                        for packet in packets {
                            ws_w.feed(tungstenite::Message::Binary(packet)).await.map_err(|error| {
                                tunnel_broke(stats, &connected, dc, &error.to_string(), &health)
                            })?;
                        }
                        ws_w.flush().await.map_err(|error| {
                            tunnel_broke(stats, &connected, dc, &error.to_string(), &health)
                        })?;
                    }
                },
                payload = pong_rx.recv() => match payload {
                    Some(payload) => {
                        ws_w.send(tungstenite::Message::Pong(payload)).await.map_err(|error| {
                            tunnel_broke(stats, &connected, dc, &error.to_string(), &health)
                        })?;
                    }
                    None => break,
                },
            }
        }
        let _ = ws_w.close().await;
        if health.went_silent() {
            return Err(tunnel_route_error(stats, &connected, dc, SILENT_ROUTE));
        }
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    };

    tokio::pin!(downstream, upstream);
    tokio::select! {
        result = &mut downstream => result?,
        result = &mut upstream => result?,
    }
    Ok(())
}

/// DC203's pinned CDN endpoint speaks obfuscated MTProto over TCP. Preserve the
/// same generated init and independent CTR streams used for a WebSocket route.
/// The transport engine restricts this connection to the exact CDN destination.
async fn cdn_tcp_tunnel(
    client: TcpStream,
    mut remote: TcpStream,
    init: &[u8; 64],
    crypto: Option<crate::mtproto::CryptoContext>,
    stats: &Stats,
    connected: &crate::transport::ConnectedRoute,
    dc: u16,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    remote
        .write_all(init)
        .await
        .map_err(|error| tunnel_route_error(stats, connected, dc, &error.to_string()))?;
    let (mut client_r, mut client_w) = client.into_split();
    let (mut remote_r, mut remote_w) = remote.into_split();
    let (upstream_crypto, downstream_crypto) = match crypto.map(|crypto| crypto.split()) {
        Some((upstream, downstream)) => (Some(upstream), Some(downstream)),
        None => (None, None),
    };
    let health = TunnelHealth::new();
    let upstream = async {
        let mut crypto = upstream_crypto;
        let mut buffer = vec![0; 65536];
        loop {
            let read = client_r.read(&mut buffer).await?;
            if read == 0 {
                if health.went_silent() {
                    return Err(tunnel_route_error(stats, connected, dc, SILENT_ROUTE));
                }
                return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(());
            }
            health.note_request();
            if let Some(crypto) = &mut crypto {
                crypto.apply(&mut buffer[..read]);
            }
            remote_w
                .write_all(&buffer[..read])
                .await
                .map_err(|error| tunnel_broke(stats, connected, dc, &error.to_string(), &health))?;
        }
    };
    let downstream = async {
        let mut crypto = downstream_crypto;
        let mut buffer = vec![0; 65536];
        loop {
            let read = remote_r
                .read(&mut buffer)
                .await
                .map_err(|error| tunnel_broke(stats, connected, dc, &error.to_string(), &health))?;
            if read == 0 {
                return if health.replied() {
                    Ok(())
                } else {
                    Err(tunnel_route_error(
                        stats,
                        connected,
                        dc,
                        "MTProto TCP закрыт без ответа Telegram",
                    ))
                };
            }
            health.note_reply();
            if let Some(crypto) = &mut crypto {
                crypto.apply(&mut buffer[..read]);
            }
            client_w.write_all(&buffer[..read]).await?;
        }
    };
    tokio::select! {
        result = upstream => result,
        result = downstream => result,
    }
}

/// Текст для журнала, когда WebSocket закрыла другая сторона.
///
/// `1003 binary messages required` отвечает только старый скрипт Worker'а: с
/// compatibility date 2026-03-17 Cloudflare отдаёт бинарные кадры как Blob, и
/// такой скрипт рвал каждый туннель сразу после рукопожатия (by-sonic/tglock#61).
/// Обновление TGLock код в чужом Cloudflare-аккаунте не меняет, поэтому
/// пользователю надо сказать прямо, что делать.
fn describe_ws_close(code: u16, reason: &str) -> String {
    let mut text = format!("WebSocket закрыт: {code} {reason}");
    if code == 1003 && reason.contains("binary messages required") {
        text.push_str(
            " — скрипт Cloudflare Worker устарел: опубликуйте заново \
             worker/tglock-worker.js из репозитория",
        );
    }
    text
}

fn tunnel_route_error(
    stats: &Stats,
    connected: &crate::transport::ConnectedRoute,
    dc: u16,
    reason: &str,
) -> Box<dyn std::error::Error + Send + Sync> {
    stats.transport.report_route_failure(connected);
    let message = format!(
        "Сбой туннеля DC{dc} через {}: {reason}",
        connected.route.connect_host
    );
    stats.note(message.clone());
    message.into()
}

const SILENT_ROUTE: &str = "Telegram не ответил на запрос, клиент ушёл сам";

/// Сколько туннель должен проработать, чтобы его обрыв не считался поломкой
/// маршрута. Один ответ ничего не доказывает: DPI режет и после первых байт.
const PROVEN_TUNNEL: Duration = if cfg!(test) {
    Duration::from_millis(500)
} else {
    Duration::from_secs(15)
};

/// Сколько Telegram может молчать в ответ на запрос. Он отвечает за доли секунды.
const SILENT_TUNNEL: Duration = if cfg!(test) {
    Duration::from_millis(500)
} else {
    Duration::from_secs(5)
};

/// Что туннель показал о своём маршруте.
struct TunnelHealth {
    opened: std::time::Instant,
    requested: AtomicBool,
    replied: AtomicBool,
}

impl TunnelHealth {
    fn new() -> Self {
        Self {
            opened: std::time::Instant::now(),
            requested: AtomicBool::new(false),
            replied: AtomicBool::new(false),
        }
    }

    fn note_request(&self) {
        self.requested.store(true, Ordering::Relaxed);
    }

    fn note_reply(&self) {
        self.replied.store(true, Ordering::Relaxed);
    }

    fn replied(&self) -> bool {
        self.replied.load(Ordering::Relaxed)
    }

    /// Маршрут работал по-настоящему: Telegram отвечал, и не один миг.
    fn proven(&self) -> bool {
        self.replied() && self.opened.elapsed() >= PROVEN_TUNNEL
    }

    /// Клиент спросил, Telegram промолчал, и клиент сдался.
    ///
    /// Раньше такой маршрут оставался предпочтительным: TCP открылся, значит
    /// успех, а отказа никто не зафиксировал. Запасные маршруты до очереди так
    /// и не доходили. Быстрый уход не считается: клиент сам закрывает лишние
    /// соединения из своей гонки.
    fn went_silent(&self) -> bool {
        self.requested.load(Ordering::Relaxed)
            && !self.replied()
            && self.opened.elapsed() >= SILENT_TUNNEL
    }
}

/// Соединение оборвалось на полпути.
///
/// Обрыв долгоживущего туннеля обычен, и пауза на рабочем маршруте оставила бы
/// весь дата-центр без связи. Клиент сам откроет новое соединение. Маршрут
/// наказывается, если он не успел доказать, что работает.
fn tunnel_broke(
    stats: &Stats,
    connected: &crate::transport::ConnectedRoute,
    dc: u16,
    reason: &str,
    health: &TunnelHealth,
) -> Box<dyn std::error::Error + Send + Sync> {
    if !health.proven() {
        return tunnel_route_error(stats, connected, dc, reason);
    }
    let message = format!(
        "Обрыв туннеля DC{dc} через {}: {reason}",
        connected.route.connect_host
    );
    stats.note(message.clone());
    message.into()
}

/// Each direction ends on its own: a client that has finished sending still
/// waits for the answer.
async fn tcp_relay(mut a: TcpStream, mut b: TcpStream) {
    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
    use tokio_tungstenite::tungstenite::Message;

    #[test]
    fn an_outdated_worker_close_says_to_redeploy_it() {
        let outdated = describe_ws_close(1003, "binary messages required");
        assert!(outdated.starts_with("WebSocket закрыт: 1003 binary messages required"));
        assert!(outdated.contains("worker/tglock-worker.js"));
        assert_eq!(
            describe_ws_close(1011, "Telegram socket failed"),
            "WebSocket закрыт: 1011 Telegram socket failed"
        );
    }

    /// Start the proxy on a kernel-assigned port.
    ///
    /// Binding first and reading the port back removes the reserve-then-rebind
    /// race that a `port 0` helper would otherwise introduce.
    async fn start_proxy(
        stats: Arc<Stats>,
        allow_direct: bool,
    ) -> (u16, tokio::task::JoinHandle<Result<(), String>>) {
        let listener = bind(ListenConfig::loopback(0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move { serve(stats, listener, allow_direct).await });
        (port, server)
    }

    async fn wait_until(label: &str, mut condition: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {label}"));
    }

    /// Perform a SOCKS5 greeting, send `request`, return the 10-byte reply.
    async fn socks5_exchange(port: u16, request: &[u8]) -> (TcpStream, [u8; 10]) {
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greeting = [0; 2];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x00]);
        client.write_all(request).await.unwrap();
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        (client, reply)
    }

    fn socks5_ipv4_request(command: u8, ip: [u8; 4], port: u16) -> Vec<u8> {
        let mut request = vec![0x05, command, 0x00, 0x01];
        request.extend_from_slice(&ip);
        request.extend_from_slice(&port.to_be_bytes());
        request
    }

    /// A client init whose first byte is not the SOCKS5 version, so the test
    /// exercises the unambiguous detection path.
    fn unambiguous_client_init(secret: &[u8; 16], dc_index: i16) -> [u8; INIT_LEN] {
        loop {
            let init = crate::mtproto::test_client_init(secret, dc_index);
            if init[0] != SOCKS5_VERSION {
                return init;
            }
        }
    }

    fn ambiguous_client_init(secret: &[u8; 16], dc_index: i16) -> [u8; INIT_LEN] {
        loop {
            let init = crate::mtproto::test_client_init(secret, dc_index);
            if init[0] == SOCKS5_VERSION {
                return init;
            }
        }
    }

    /// Stand-in for `kwsN.web.telegram.org`: a plaintext WebSocket that behaves
    /// like an obfuscated2 relay.
    ///
    /// Returns the URI it was asked for, the raw init frame it was handed and
    /// the plaintext it recovered, so a test can assert on what Telegram — or a
    /// Cloudflare Worker standing in for it — would really have seen.
    // The handshake callback's error type is tungstenite's own `ErrorResponse`,
    // whose size is not ours to change.
    #[allow(clippy::result_large_err)]
    async fn mock_relay(
        listener: TcpListener,
        response: Vec<u8>,
    ) -> Result<(String, Vec<u8>, Vec<u8>), String> {
        use futures_util::{SinkExt, StreamExt};

        let (tcp, _) = listener.accept().await.map_err(|e| e.to_string())?;
        let requested = Arc::new(Mutex::new(String::new()));
        let seen = requested.clone();
        // Telegram confirms the `binary` subprotocol the proxy asks for, and
        // tungstenite refuses a handshake that silently drops it. A mock that
        // does not answer it would only ever test the failure path.
        let mut websocket = tokio_tungstenite::accept_hdr_async(
            tcp,
            move |request: &Request, mut response: Response| {
                *seen.lock().unwrap() = request.uri().to_string();
                response.headers_mut().insert(
                    "Sec-WebSocket-Protocol",
                    "binary".parse().expect("static header value"),
                );
                Ok(response)
            },
        )
        .await
        .map_err(|e| e.to_string())?;
        let requested = requested.lock().unwrap().clone();

        let init = match websocket.next().await {
            Some(Ok(Message::Binary(data))) => data,
            other => return Err(format!("expected an init frame, got {other:?}")),
        };
        let header: [u8; INIT_LEN] = init
            .as_slice()
            .try_into()
            .map_err(|_| format!("init frame is {} bytes, not {INIT_LEN}", init.len()))?;
        let mut relay = crate::mtproto::test_relay_peer(&header);

        let mut request = Vec::new();
        while request.is_empty() {
            match websocket.next().await {
                Some(Ok(Message::Binary(mut data))) => {
                    relay.decrypt(&mut data);
                    request.extend_from_slice(&data);
                }
                Some(Ok(_)) => {}
                _ => break,
            }
        }

        let mut wire = response;
        relay.encrypt(&mut wire);
        websocket
            .send(Message::Binary(wire))
            .await
            .map_err(|e| e.to_string())?;
        websocket.close(None).await.map_err(|e| e.to_string())?;
        Ok((requested, init, request))
    }

    #[tokio::test]
    async fn parses_fragmented_ipv4_socks5_handshake() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let server_task =
            tokio::spawn(async move { read_socks5_request(&mut server).await.unwrap() });

        for part in [&[0x05][..], &[0x01, 0x00]] {
            client.write_all(part).await.unwrap();
            tokio::task::yield_now().await;
        }
        let mut method_reply = [0; 2];
        client.read_exact(&mut method_reply).await.unwrap();
        assert_eq!(method_reply, [0x05, 0x00]);

        for byte in [0x05, 0x01, 0x00, 0x01, 149, 154, 167, 50, 0x01, 0xbb] {
            client.write_all(&[byte]).await.unwrap();
            tokio::task::yield_now().await;
        }

        assert_eq!(
            server_task.await.unwrap(),
            ("149.154.167.50".to_owned(), 443)
        );
    }

    #[tokio::test]
    async fn rejects_auth_only_clients() {
        let (mut client, mut server) = tokio::io::duplex(16);
        let server_task =
            tokio::spawn(async move { read_socks5_request(&mut server).await.is_err() });
        client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut reply = [0; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [0x05, 0xff]);
        assert!(server_task.await.unwrap());
    }

    /// Что именно решает судьбу соединения в LAN-режиме.
    ///
    /// Принадлежность адреса сетям Telegram проверяется в `telegram_net`;
    /// здесь важно, что из неё следует для каждой из трёх веток.
    #[test]
    fn destinations_are_sorted_into_three_kinds() {
        assert_eq!(
            classify("149.154.167.51"),
            Destination::DataCentre("149.154.167.51".parse().unwrap())
        );
        assert_eq!(
            classify("2001:67c:4e8:f002::a"),
            Destination::DataCentre("2001:67c:4e8:f002::a".parse().unwrap()),
            "IPv6-адрес дата-центра — такой же Telegram (by-sonic/tglock#42)"
        );
        assert_eq!(classify("web.telegram.org"), Destination::TelegramWeb);
        assert_eq!(classify("1.1.1.1"), Destination::Elsewhere);
        assert_eq!(
            classify("185.76.150.1"),
            Destination::Elsewhere,
            "соседний адрес вне опубликованного блока Telegram"
        );
        assert_eq!(classify("telegram.org.example.com"), Destination::Elsewhere);
    }

    #[test]
    fn a_refused_destination_is_counted_and_named_once() {
        let stats = Stats::new();
        for _ in 0..3 {
            stats.note_blocked("1.1.1.1", 443);
        }
        stats.note_blocked("8.8.8.8", 443);

        assert_eq!(
            stats.blocked.load(Ordering::Relaxed),
            4,
            "счётчик считает все отказы"
        );
        let events = stats.drain_events();
        assert_eq!(events.len(), 2, "а журнал называет каждый адрес один раз");
        assert!(events[0].contains("1.1.1.1:443"), "{events:?}");
        assert!(
            stats.drain_events().is_empty(),
            "забранное событие не приходит повторно"
        );
    }

    #[test]
    fn diagnostics_keep_new_events_after_the_first_sixty_four() {
        let stats = Stats::with_secret([0; 16]);
        for index in 0..=EVENT_LIMIT {
            stats.note(format!("route failure {index}"));
        }
        {
            let events = stats.events.lock().unwrap();
            assert_eq!(events.seen.len(), EVENT_LIMIT);
            assert_eq!(events.pending.len(), EVENT_LIMIT);
        }
        let events = stats.drain_events();
        assert_eq!(events.first().unwrap(), "route failure 1");
        assert_eq!(
            events.last().unwrap(),
            &format!("route failure {EVENT_LIMIT}")
        );

        // Draining must not discard deduplication history, but must not stop
        // the next new error from reaching the operator either.
        stats.note(format!("route failure {EVENT_LIMIT}"));
        stats.note("a new upstream error");
        assert_eq!(stats.drain_events(), vec!["a new upstream error"]);
    }

    #[test]
    fn an_evicted_event_can_be_reported_again_without_repeating_recent_events() {
        let stats = Stats::with_secret([0; 16]);
        stats.note("original error");
        assert_eq!(stats.drain_events(), vec!["original error"]);
        stats.note("original error");
        assert!(stats.drain_events().is_empty());

        // More distinct events than the retained history used to silence
        // diagnostics permanently, even when the frontend drained every one.
        for index in 0..EVENT_LIMIT * 2 {
            let message = format!("error {index}");
            stats.note(message.clone());
            assert_eq!(stats.drain_events(), vec![message]);
        }
        stats.note("original error");
        stats.note("original error");
        assert_eq!(stats.drain_events(), vec!["original error"]);
        assert_eq!(stats.events.lock().unwrap().seen.len(), EVENT_LIMIT);
    }

    /// Диагностика обязана показывать пару из одного соединения.
    ///
    /// Пока это были два независимых поля, при десятках одновременных
    /// соединений в строку статуса попадали номер от одного и маршрут от
    /// другого. Читалось это как «до DC5 шли запасным адресом», хотя у DC5
    /// закреплённый адрес всего один и запасного не бывает вовсе
    /// (by-sonic/tglock#42).
    #[test]
    fn the_reported_data_centre_and_route_come_from_the_same_tunnel() {
        let stats = Stats::new();
        assert_eq!(stats.last_dc(), 0, "до соединений показывать нечего");
        assert_eq!(stats.last_route(), 0);

        stats.note_dc(2);
        assert_eq!(stats.last_dc(), 2, "клиент разобран, номер известен");
        assert_eq!(stats.last_route(), 0, "а маршрут ещё не выбран");

        stats.note_tunnel(4, 2);
        assert_eq!((stats.last_dc(), stats.last_route()), (4, 2));

        // Ещё одно соединение до другого DC, туннеля у него пока нет.
        stats.note_dc(203);
        assert_eq!(
            (stats.last_dc(), stats.last_route()),
            (4, 2),
            "пара обязана остаться от соединения, у которого туннель был"
        );
    }

    /// Клиент с сохранённой ссылкой от прошлого запуска. Раньше его соединение
    /// закрывалось молча, и по диагностике это было неотличимо от рабочего.
    #[tokio::test]
    async fn a_client_with_the_wrong_secret_gets_named_instead_of_dropped_in_silence() {
        let stats = Stats::new();
        let (port, server) = start_proxy(stats.clone(), true).await;

        let stranger = crate::mtproto::generate_secret();
        let init = unambiguous_client_init(&stranger, 2);
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(&init).await.unwrap();

        wait_until("отказ по секрету", || {
            stats.unknown_clients.load(Ordering::Relaxed) > 0
        })
        .await;
        let events = stats.drain_events();
        assert!(
            events
                .iter()
                .any(|event| event.contains("MTProto-init не разобран")),
            "в журнале должно быть сказано, что init не разобран: {events:?}"
        );

        stats.stop();
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn a_client_that_speaks_neither_protocol_is_counted_too() {
        let stats = Stats::new();
        let (port, server) = start_proxy(stats.clone(), true).await;

        // Приветствие SOCKS5 с нулём методов: разбор обязан провалиться.
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(&[0x05, 0x00]).await.unwrap();

        wait_until("отказ по рукопожатию", || {
            stats.unknown_clients.load(Ordering::Relaxed) > 0
        })
        .await;
        assert!(stats
            .drain_events()
            .iter()
            .any(|event| event.contains("SOCKS5-приветствие не разобрано")));

        stats.stop();
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn aborted_accept_keeps_the_listener_available_for_the_next_client() {
        let listener = bind(ListenConfig::loopback(0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stats = Stats::new();
        let server_stats = stats.clone();
        let server = tokio::spawn(async move {
            let mut failure = Some(std::io::ErrorKind::ConnectionAborted);
            let listener = &listener;
            serve_with_accept(server_stats, false, || {
                let failure = failure.take();
                async move {
                    match failure {
                        Some(kind) => Err(kind.into()),
                        None => listener.accept().await,
                    }
                }
            })
            .await
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut reply = [0; 2];
        tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, [0x05, 0x00]);
        assert!(stats.running.load(Ordering::SeqCst));
        assert_eq!(stats.total.load(Ordering::Relaxed), 1);
        assert!(stats
            .drain_events()
            .iter()
            .any(|event| event.contains("Временная ошибка приёма")));

        stats.stop();
        server.await.unwrap().unwrap();
        assert_eq!(stats.active.load(Ordering::Relaxed), 0);
    }

    /// macOS gives an application started from Finder 256 descriptors. When they
    /// run out, `accept` fails until some connection closes; treating that as
    /// fatal switched the proxy off for everyone, for good.
    #[cfg(unix)]
    #[tokio::test]
    async fn running_out_of_descriptors_does_not_stop_the_listener() {
        const EMFILE: i32 = 24;
        const ENFILE: i32 = 23;
        let listener = bind(ListenConfig::loopback(0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stats = Stats::new();
        let server_stats = stats.clone();
        let server = tokio::spawn(async move {
            let mut failures = vec![EMFILE, ENFILE];
            let listener = &listener;
            serve_with_accept(server_stats, false, || {
                let failure = failures.pop();
                async move {
                    match failure {
                        Some(code) => Err(std::io::Error::from_raw_os_error(code)),
                        None => listener.accept().await,
                    }
                }
            })
            .await
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut reply = [0; 2];
        tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut reply))
            .await
            .expect("the listener must outlive a descriptor shortage")
            .unwrap();
        assert_eq!(reply, [0x05, 0x00]);

        stats.stop();
        server.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn stop_interrupts_the_accept_retry_delay() {
        let stats = Stats::new();
        let server_stats = stats.clone();
        let server = tokio::spawn(serve_with_accept(server_stats, false, || {
            std::future::ready(Err(std::io::ErrorKind::ConnectionReset.into()))
        }));
        while !stats.running.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        stats.stop();
        tokio::time::timeout(Duration::from_millis(1), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!stats.running.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn fatal_accept_errors_still_report_failure_and_clean_up_clients() {
        let listener = bind(ListenConfig::loopback(0)).await.unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let mut pending = Some(listener.accept().await.unwrap());
        let stats = Stats::new();
        let result = serve_with_accept(stats.clone(), false, || {
            std::future::ready(
                pending
                    .take()
                    .ok_or_else(|| std::io::ErrorKind::InvalidInput.into()),
            )
        })
        .await;
        assert!(result.unwrap_err().starts_with("Accept failed:"));
        assert_eq!(stats.total.load(Ordering::Relaxed), 1);
        assert_eq!(stats.active.load(Ordering::Relaxed), 0);
        assert!(!stats.running.load(Ordering::SeqCst));
        assert!(stats.shutdown.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn stops_listener_and_active_tasks_cleanly() {
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);

        let stats = Stats::new();
        let server_stats = stats.clone();
        let server =
            tokio::spawn(async move { run(server_stats, ListenConfig::loopback(port)).await });

        tokio::time::timeout(Duration::from_secs(2), async {
            while !stats.running.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        stats.stop();
        assert!(tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap()
            .is_ok());
        assert!(!stats.running.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn parses_domain_and_ipv6_socks5_targets() {
        let domain = "web.telegram.org";
        let mut domain_payload = vec![u8::try_from(domain.len()).unwrap()];
        domain_payload.extend_from_slice(domain.as_bytes());

        for (address_type, payload, expected) in
            [(0x03_u8, domain_payload, domain), (0x04, vec![0; 16], "::")]
        {
            let (mut client, mut server) = tokio::io::duplex(256);
            let task = tokio::spawn(async move { read_socks5_request(&mut server).await.unwrap() });

            client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut greeting = [0; 2];
            client.read_exact(&mut greeting).await.unwrap();

            let mut request = vec![0x05, 0x01, 0x00, address_type];
            request.extend_from_slice(&payload);
            request.extend_from_slice(&443_u16.to_be_bytes());
            client.write_all(&request).await.unwrap();

            assert_eq!(task.await.unwrap(), (expected.to_owned(), 443));
        }
    }

    #[tokio::test]
    async fn rejects_malformed_and_unsupported_socks5_requests() {
        // (request after the greeting, expected reply status, why)
        let cases: [(Vec<u8>, Option<u8>, &str); 5] = [
            (
                vec![0x05, 0x03, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb],
                Some(0x07),
                "UDP ASSOCIATE is not implemented, so it must be refused rather than half-served",
            ),
            (
                vec![0x05, 0x02, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb],
                Some(0x07),
                "BIND is not implemented",
            ),
            (
                vec![0x05, 0x01, 0x00, 0x09, 1, 1, 1, 1, 0x01, 0xbb],
                Some(0x08),
                "unknown address type",
            ),
            (
                vec![0x05, 0x01, 0x00, 0x03, 0x00, 0x01, 0xbb],
                None,
                "empty domain",
            ),
            (
                vec![0x04, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb],
                None,
                "wrong protocol version in the request",
            ),
        ];

        for (request, expected_status, reason) in cases {
            let (mut client, mut server) = tokio::io::duplex(256);
            let task = tokio::spawn(async move { read_socks5_request(&mut server).await.is_err() });

            client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut greeting = [0; 2];
            client.read_exact(&mut greeting).await.unwrap();
            client.write_all(&request).await.unwrap();

            if let Some(status) = expected_status {
                let mut reply = [0; 10];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply[0], 0x05, "{reason}");
                assert_eq!(reply[1], status, "{reason}");
            }
            assert!(task.await.unwrap(), "{reason}");
        }
    }

    #[tokio::test]
    async fn reports_a_busy_port_instead_of_pretending_to_run() {
        let taken = bind(ListenConfig::loopback(0)).await.unwrap();
        let port = taken.local_addr().unwrap().port();

        let error = bind(ListenConfig::loopback(port)).await.unwrap_err();
        assert!(
            error.contains(&port.to_string()),
            "the error must name the port that is busy, got {error:?}"
        );
    }

    #[tokio::test]
    async fn mtproto_init_beginning_with_the_socks5_version_is_not_misrouted() {
        // One init in 256 starts with 0x05. Routing it to the SOCKS5 handler is
        // what makes Telegram work only every other attempt.
        let stats = Stats::new();
        let init = ambiguous_client_init(&stats.secret, 2);
        let (port, server) = start_proxy(stats.clone(), true).await;
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(&init).await.unwrap();

        // Detection must land on MTProto, which records the data centre. The
        // SOCKS5 path would instead answer with a handshake reply.
        wait_until("the MTProto data centre to be recorded", || {
            stats.last_dc() == 2
        })
        .await;

        stats.stop();
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn fragmented_socks5_greeting_is_still_detected() {
        let stats = Stats::new();
        let (port, server) = start_proxy(stats.clone(), true).await;

        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        // Byte-at-a-time, the way a small greeting can actually arrive.
        for byte in [0x05, 0x01, 0x00] {
            client.write_all(&[byte]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let mut greeting = [0; 2];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut greeting))
            .await
            .expect("the proxy must answer the greeting")
            .unwrap();
        assert_eq!(greeting, [0x05, 0x00]);

        stats.stop();
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn network_listener_refuses_non_telegram_destinations() {
        let stats = Stats::new();
        let (port, server) = start_proxy(stats.clone(), false).await;

        let (_client, reply) =
            socks5_exchange(port, &socks5_ipv4_request(0x01, [1, 1, 1, 1], 443)).await;
        assert_eq!(
            reply[1], 0x02,
            "a shared listener must not relay arbitrary destinations"
        );
        assert_eq!(
            stats.blocked.load(Ordering::Relaxed),
            1,
            "отказ должен быть виден в диагностике, а не только клиенту"
        );
        assert!(
            stats
                .drain_events()
                .iter()
                .any(|event| event.contains("1.1.1.1:443")),
            "в журнале должен быть назван адрес, из-за которого отказали"
        );

        stats.stop();
        let _ = server.await.unwrap();
    }

    /// Ровно то, на чём ломался LAN-режим: телефон просит адрес дата-центра по
    /// IPv6, а прокси отвечает «не Telegram» (by-sonic/tglock#42).
    #[tokio::test]
    async fn network_listener_accepts_a_telegram_ipv6_data_centre() {
        let stats = Stats::new();
        let (port, server) = start_proxy(stats.clone(), false).await;

        let mut request = vec![0x05, 0x01, 0x00, 0x04];
        request.extend_from_slice(
            &"2001:67c:4e8:f002::a"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        request.extend_from_slice(&443_u16.to_be_bytes());

        let (_client, reply) = socks5_exchange(port, &request).await;
        assert_eq!(reply[1], 0x00, "адрес Telegram по IPv6 нельзя отклонять");
        assert_eq!(stats.blocked.load(Ordering::Relaxed), 0);

        stats.stop();
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn loopback_listener_relays_direct_destinations() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut buffer = [0; 5];
            stream.read_exact(&mut buffer).await.unwrap();
            stream.write_all(&buffer).await.unwrap();
        });

        let stats = Stats::new();
        let (port, server) = start_proxy(stats.clone(), true).await;

        let (mut client, reply) =
            socks5_exchange(port, &socks5_ipv4_request(0x01, [127, 0, 0, 1], echo_port)).await;
        assert_eq!(reply[1], 0x00);

        client.write_all(b"hello").await.unwrap();
        let mut echoed = [0; 5];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"hello");

        stats.stop();
        let _ = server.await.unwrap();
    }

    /// A client may finish sending and still wait for the answer.
    #[tokio::test]
    async fn a_direct_relay_delivers_the_answer_after_the_client_stops_sending() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            stream.write_all(b"answer to ").await.unwrap();
            stream.write_all(&request).await.unwrap();
        });

        let stats = Stats::new();
        let (port, server) = start_proxy(stats.clone(), true).await;
        let request = socks5_ipv4_request(0x01, [127, 0, 0, 1], origin_port);
        let (mut client, _) = socks5_exchange(port, &request).await;
        client.write_all(b"hello").await.unwrap();
        client.shutdown().await.unwrap();
        let mut answer = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut answer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(answer, b"answer to hello");

        stats.stop();
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn a_failed_direct_connection_is_not_reported_as_success() {
        // Bound and dropped: nothing listens on this port.
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);

        let stats = Stats::new();
        let (port, server) = start_proxy(stats.clone(), true).await;
        let request = socks5_ipv4_request(0x01, [127, 0, 0, 1], closed_port);
        let (_client, reply) = socks5_exchange(port, &request).await;
        assert_ne!(reply[1], 0x00, "the destination refused the connection");

        stats.stop();
        let _ = server.await.unwrap();
    }

    /// t.me and telegram.org live on Telegram addresses too, and a browser asks
    /// for them by IP. Only obfuscated2 may enter the tunnel.
    #[tokio::test]
    async fn only_an_mtproto_init_is_taken_for_mtproto() {
        async fn opening(parts: &[&[u8]]) -> Opening {
            let (mut client, mut server) = tokio::io::duplex(1024);
            let reader = tokio::spawn(async move { read_opening(&mut server).await });
            for part in parts {
                client.write_all(part).await.unwrap();
                tokio::task::yield_now().await;
            }
            // The client keeps the connection open and waits for an answer.
            let opening = tokio::time::timeout(Duration::from_secs(5), reader).await;
            opening
                .expect("a short request must not stall")
                .unwrap()
                .unwrap()
        }

        let init = crate::mtproto::test_relay_init(-4);
        assert_eq!(opening(&[&init]).await, Opening::Init(init));
        assert_eq!(
            opening(&[&init[..3], &init[3..]]).await,
            Opening::Init(init)
        );

        let http = b"GET / HTTP/1.1\r\nHost: t.me\r\n\r\n";
        assert!(http.len() < INIT_LEN);
        assert_eq!(opening(&[http]).await, Opening::Other(http.to_vec()));

        let mut tls = [0x5a; INIT_LEN];
        tls[..5].copy_from_slice(&[0x16, 0x03, 0x01, 0x00, 0xf5]);
        assert_eq!(opening(&[&tls]).await, Opening::Other(tls.to_vec()));
    }

    /// The MTProto path has always given up on such a client; the SOCKS5 path
    /// kept the connection for ever.
    #[tokio::test]
    async fn a_socks5_client_that_never_sends_its_init_is_let_go() {
        let stats = Stats::new();
        let (port, server) = start_proxy(stats.clone(), false).await;
        let request = socks5_ipv4_request(0x01, [149, 154, 167, 51], 443);
        let (mut client, reply) = socks5_exchange(port, &request).await;
        assert_eq!(reply[1], 0x00);
        // Only now: with the clock paused earlier, the handshake itself expires.
        tokio::time::pause();

        let mut rest = [0; 1];
        let closed = tokio::time::timeout(IO_TIMEOUT * 3, client.read(&mut rest)).await;
        assert_eq!(closed.expect("a silent client must be dropped").unwrap(), 0);
        assert_eq!(stats.silent_clients.load(Ordering::Relaxed), 1);

        stats.stop();
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn tunnels_mtproto_through_a_websocket_relay() {
        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay_listener.local_addr().unwrap().port();
        let response = b"a reply that only Telegram could have sent".to_vec();
        let relay = tokio::spawn(mock_relay(relay_listener, response.clone()));

        let stats = Stats::new();
        stats.transport.force_local_route(relay_port);
        let (port, server) = start_proxy(stats.clone(), false).await;

        let init = unambiguous_client_init(&stats.secret, -4);
        let mut peer = crate::mtproto::test_client_peer(&init, &stats.secret);
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(&init).await.unwrap();

        let request = b"a request that must reach Telegram unchanged".to_vec();
        let mut wire = request.clone();
        peer.encrypt(&mut wire);
        client.write_all(&wire).await.unwrap();

        let mut received = vec![0; response.len()];
        tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut received))
            .await
            .expect("the relay's answer must come back through the tunnel")
            .unwrap();
        peer.decrypt(&mut received);
        assert_eq!(
            received, response,
            "the client must see Telegram's plaintext"
        );

        let (_, init_frame, relayed) = relay.await.unwrap().unwrap();
        assert_eq!(init_frame.len(), INIT_LEN);
        assert_ne!(
            init_frame.as_slice(),
            init.as_slice(),
            "the upstream init must be freshly generated, not the client's own"
        );
        assert_eq!(
            relayed, request,
            "Telegram must receive exactly the client's plaintext"
        );

        assert_eq!(stats.last_dc(), 4);
        assert_eq!(
            stats.last_route(),
            crate::transport::RouteKind::TelegramIp.ui_code()
        );
        assert_eq!(stats.ws_failures.load(Ordering::Relaxed), 0);

        stats.stop();
        let _ = server.await.unwrap();
    }

    #[allow(clippy::result_large_err)]
    #[tokio::test]
    async fn post_handshake_failures_are_reported_and_penalize_the_route() {
        use futures_util::{SinkExt, StreamExt};
        use tungstenite::protocol::{frame::coding::CloseCode, CloseFrame};

        // No reply, abrupt socket loss, and a Telegram transport error carried
        // in a nominally normal WebSocket close all used to disappear silently.
        for mode in 0..4 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let relay_port = listener.local_addr().unwrap().port();
            let relay = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_hdr_async(
                    tcp,
                    |_: &Request, mut response: Response| {
                        response
                            .headers_mut()
                            .insert("Sec-WebSocket-Protocol", "binary".parse().unwrap());
                        Ok(response)
                    },
                )
                .await
                .unwrap();
                assert!(matches!(ws.next().await, Some(Ok(Message::Binary(_)))));
                if mode >= 2 {
                    ws.send(Message::Binary(vec![1, 2, 3, 4])).await.unwrap();
                }
                if mode != 1 {
                    ws.close(Some(CloseFrame {
                        code: CloseCode::Normal,
                        reason: if mode == 2 { " -404 " } else { "" }.into(),
                    }))
                    .await
                    .unwrap();
                }
            });
            let stats = Stats::new();
            stats.transport.force_local_route(relay_port);
            let (port, server) = start_proxy(stats.clone(), false).await;
            let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            client
                .write_all(&unambiguous_client_init(&stats.secret, 2))
                .await
                .unwrap();
            let mut received = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut received))
                .await
                .unwrap()
                .unwrap();
            relay.await.unwrap();
            wait_until("connection task finished", || {
                stats.active.load(Ordering::Relaxed) == 0
            })
            .await;
            let failed = u32::from(mode != 3);
            assert_eq!(
                stats.ws_failures.load(Ordering::Relaxed),
                failed,
                "mode {mode}"
            );
            assert_eq!(stats.transport.route_failures(), failed, "mode {mode}");
            let events = stats.drain_events();
            assert_eq!(
                events
                    .iter()
                    .any(|event| event.contains("Сбой туннеля DC2 через 127.0.0.1")),
                mode != 3
            );
            if mode == 2 {
                assert!(events.iter().any(|event| event.contains("-404")));
            }
            stats.stop();
            server.await.unwrap().unwrap();
        }
    }

    /// Точка фронта Telegram: принять WebSocket и вернуть его вместе с `init`.
    #[allow(clippy::result_large_err)]
    async fn accept_relay(
        listener: TcpListener,
    ) -> (
        tokio_tungstenite::WebSocketStream<TcpStream>,
        [u8; INIT_LEN],
    ) {
        use futures_util::StreamExt;
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws =
            tokio_tungstenite::accept_hdr_async(tcp, |_: &Request, mut response: Response| {
                response
                    .headers_mut()
                    .insert("Sec-WebSocket-Protocol", "binary".parse().unwrap());
                Ok(response)
            })
            .await
            .unwrap();
        let init = match ws.next().await.unwrap().unwrap() {
            Message::Binary(init) => init,
            other => panic!("expected init: {other:?}"),
        };
        (ws, init.try_into().unwrap())
    }

    async fn check_packets_per_frame(kind: crate::transport::RouteKind, expected_frames: usize) {
        use futures_util::StreamExt;
        let first = [&44_u32.to_le_bytes()[..], &[1; 44]].concat();
        let second = [&300_u32.to_le_bytes()[..], &[2; 300]].concat();
        let request = [first.clone(), second.clone()].concat();
        let total = request.len();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = listener.local_addr().unwrap().port();
        let relay = tokio::spawn(async move {
            let (mut ws, init) = accept_relay(listener).await;
            let mut peer = crate::mtproto::test_relay_peer(&init);
            let mut frames = Vec::new();
            let mut received = 0;
            while received < total {
                if let Message::Binary(mut data) = ws.next().await.unwrap().unwrap() {
                    peer.decrypt(&mut data);
                    received += data.len();
                    frames.push(data);
                }
            }
            frames
        });

        let stats = Stats::new();
        stats
            .transport
            .force_local_route_with(relay_port, kind, "/apiws".to_owned());
        let (port, server) = start_proxy(stats.clone(), false).await;
        let init = unambiguous_client_init(&stats.secret, 2);
        let mut peer = crate::mtproto::test_client_peer(&init, &stats.secret);
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(&init).await.unwrap();
        // Одна запись TCP: так клиент отправляет msgs_ack вместе с запросом.
        let mut wire = request.clone();
        peer.encrypt(&mut wire);
        client.write_all(&wire).await.unwrap();

        let frames = tokio::time::timeout(Duration::from_secs(5), relay)
            .await
            .expect("every packet must reach the relay")
            .unwrap();
        assert_eq!(frames.len(), expected_frames);
        assert_eq!(frames.concat(), request);
        if expected_frames == 2 {
            assert_eq!(frames, vec![first, second]);
        }
        stats.stop();
        drop(client);
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn websocket_frontend_gets_one_packet_per_frame() {
        // Фронт разбирает один пакет на кадр, остальное застревает до следующего.
        check_packets_per_frame(crate::transport::RouteKind::TelegramIp, 2).await;
        check_packets_per_frame(crate::transport::RouteKind::TelegramPlainWs, 2).await;
    }

    #[tokio::test]
    async fn cloudflare_worker_needs_no_splitting() {
        check_packets_per_frame(crate::transport::RouteKind::CloudflareWorker, 1).await;
    }

    /// Туннель, который ответил и через `lifetime` оборвался без закрывающего
    /// кадра: так выглядит «Connection reset without closing handshake».
    async fn break_tunnel_after(lifetime: Duration) -> Arc<Stats> {
        use futures_util::SinkExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = listener.local_addr().unwrap().port();
        let relay = tokio::spawn(async move {
            let (mut ws, _) = accept_relay(listener).await;
            ws.send(Message::Binary(vec![1, 2, 3, 4])).await.unwrap();
            tokio::time::sleep(lifetime).await;
            drop(ws);
        });
        let stats = Stats::new();
        stats.transport.force_local_route(relay_port);
        let (port, server) = start_proxy(stats.clone(), false).await;
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client
            .write_all(&unambiguous_client_init(&stats.secret, 2))
            .await
            .unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut reply))
            .await
            .unwrap()
            .unwrap();
        relay.await.unwrap();
        wait_until("connection task finished", || {
            stats.active.load(Ordering::Relaxed) == 0
        })
        .await;
        stats.stop();
        server.await.unwrap().unwrap();
        stats
    }

    #[tokio::test]
    async fn a_tunnel_that_proved_itself_does_not_penalize_its_route_when_it_breaks() {
        // Иначе один обрыв рабочего туннеля ставил маршрут на паузу, и DC
        // оставался без связи.
        let stats = break_tunnel_after(PROVEN_TUNNEL + Duration::from_millis(100)).await;
        assert_eq!(stats.transport.route_failures(), 0);
        assert_eq!(stats.ws_failures.load(Ordering::Relaxed), 1);
        assert!(stats
            .drain_events()
            .iter()
            .any(|event| event.contains("Обрыв туннеля DC2")));
    }

    #[tokio::test]
    async fn a_route_that_answers_once_and_dies_is_still_penalized() {
        // Иначе он навсегда оставался бы предпочтительным: DPI режет и после
        // первых байт, и запасные маршруты до очереди не доходили.
        let stats = break_tunnel_after(Duration::ZERO).await;
        assert_eq!(stats.transport.route_failures(), 1);
        assert!(stats
            .drain_events()
            .iter()
            .any(|event| event.contains("Сбой туннеля DC2")));
    }

    /// Telegram молчит, клиент спрашивает и уходит через `patience`.
    async fn leave_silent_route_after(patience: Duration, raw_tcp: bool) -> Arc<Stats> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let relay = tokio::spawn(async move {
            // Соединение держится открытым и без ответа, пока клиент не уйдёт.
            if raw_tcp {
                let (stream, _) = listener.accept().await.unwrap();
                let _ = done_rx.await;
                drop(stream);
            } else {
                let (ws, _) = accept_relay(listener).await;
                let _ = done_rx.await;
                drop(ws);
            }
        });
        let stats = Stats::new();
        if raw_tcp {
            stats.transport.force_local_route_with(
                relay_port,
                crate::transport::RouteKind::TelegramTcp,
                String::new(),
            );
        } else {
            stats.transport.force_local_route(relay_port);
        }
        let (port, server) = start_proxy(stats.clone(), false).await;
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let init = unambiguous_client_init(&stats.secret, if raw_tcp { 203 } else { 2 });
        client.write_all(&init).await.unwrap();
        client.write_all(&[0; 16]).await.unwrap();
        tokio::time::sleep(patience).await;
        drop(client);
        wait_until("connection task finished", || {
            stats.active.load(Ordering::Relaxed) == 0
        })
        .await;
        let _ = done_tx.send(());
        relay.await.unwrap();
        stats.stop();
        server.await.unwrap().unwrap();
        stats
    }

    #[tokio::test]
    async fn a_silent_route_is_penalized_when_the_client_gives_up() {
        // Иначе CDN, который принял TCP и молчит, оставался первым в списке, и
        // запасной маршрут через порт 80 не получал ни одного шанса.
        for raw_tcp in [true, false] {
            let wait = SILENT_TUNNEL + Duration::from_millis(100);
            let stats = leave_silent_route_after(wait, raw_tcp).await;
            assert_eq!(stats.transport.route_failures(), 1, "raw_tcp {raw_tcp}");
            assert!(stats
                .drain_events()
                .iter()
                .any(|event| event.contains(SILENT_ROUTE)));
        }
    }

    #[tokio::test]
    async fn a_client_that_leaves_at_once_does_not_penalize_the_route() {
        // Клиент сам закрывает лишние соединения из своей гонки.
        for raw_tcp in [true, false] {
            let stats = leave_silent_route_after(Duration::ZERO, raw_tcp).await;
            assert_eq!(stats.transport.route_failures(), 0, "raw_tcp {raw_tcp}");
        }
    }

    #[tokio::test]
    async fn fragmented_encrypted_upload_and_download_preserve_both_streams() {
        check_fragmented_encrypted_duplex(false).await;
    }

    #[tokio::test]
    async fn cdn_tcp_preserves_fragmented_encrypted_duplex_and_clean_close() {
        check_fragmented_encrypted_duplex(true).await;
    }

    #[tokio::test]
    async fn cdn_tcp_closing_before_a_reply_is_reported_as_a_route_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = listener.local_addr().unwrap().port();
        let relay = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut init = [0; INIT_LEN];
            stream.read_exact(&mut init).await.unwrap();
        });
        let stats = Stats::new();
        stats.transport.force_local_route_with(
            relay_port,
            crate::transport::RouteKind::TelegramTcp,
            String::new(),
        );
        let (port, server) = start_proxy(stats.clone(), false).await;
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client
            .write_all(&unambiguous_client_init(&stats.secret, 203))
            .await
            .unwrap();
        wait_until("CDN failure is counted", || {
            stats.ws_failures.load(Ordering::Relaxed) == 1
        })
        .await;
        assert_eq!(stats.transport.route_failures(), 1);
        assert!(stats
            .drain_events()
            .iter()
            .any(|event| event.contains("MTProto TCP закрыт без ответа")));
        relay.await.unwrap();
        stats.stop();
        server.await.unwrap().unwrap();
    }

    #[allow(clippy::result_large_err)]
    async fn check_fragmented_encrypted_duplex(raw_tcp: bool) {
        use futures_util::{SinkExt, StreamExt};
        let request: Vec<u8> = (0..131_072).map(|i| (i % 251) as u8).collect();
        let response: Vec<u8> = (0..262_144).map(|i| (i % 239) as u8).collect();
        let expected_request = request.clone();
        let relay_response = response.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = listener.local_addr().unwrap().port();
        let relay = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            if raw_tcp {
                let mut init = [0; INIT_LEN];
                tcp.read_exact(&mut init).await.unwrap();
                let mut peer = crate::mtproto::test_relay_peer(&init);
                let mut download = relay_response;
                peer.encrypt(&mut download);
                let (mut reader, mut writer) = tcp.into_split();
                let send = async {
                    for chunk in download.chunks(8191) {
                        writer.write_all(chunk).await.unwrap();
                        tokio::task::yield_now().await;
                    }
                };
                let receive = async {
                    let mut received = vec![0; expected_request.len()];
                    reader.read_exact(&mut received).await.unwrap();
                    peer.decrypt(&mut received);
                    assert_eq!(received, expected_request);
                };
                tokio::join!(send, receive);
                writer.shutdown().await.unwrap();
                return;
            }
            let mut ws =
                tokio_tungstenite::accept_hdr_async(tcp, |_: &Request, mut response: Response| {
                    response
                        .headers_mut()
                        .insert("Sec-WebSocket-Protocol", "binary".parse().unwrap());
                    Ok(response)
                })
                .await
                .unwrap();
            let init = match ws.next().await.unwrap().unwrap() {
                Message::Binary(init) => init,
                other => panic!("expected init: {other:?}"),
            };
            let mut peer = crate::mtproto::test_relay_peer(&init.try_into().unwrap());
            let mut download = relay_response;
            peer.encrypt(&mut download);
            let (mut sink, mut stream) = ws.split();
            let send = async {
                for chunk in download.chunks(8191) {
                    sink.send(Message::Binary(chunk.to_vec())).await.unwrap();
                }
            };
            let receive = async {
                let mut received = Vec::new();
                while received.len() < expected_request.len() {
                    if let Message::Binary(mut chunk) = stream.next().await.unwrap().unwrap() {
                        peer.decrypt(&mut chunk);
                        received.extend_from_slice(&chunk);
                    }
                }
                assert_eq!(received, expected_request);
            };
            tokio::join!(send, receive);
            sink.close().await.unwrap();
        });
        let stats = Stats::new();
        if raw_tcp {
            stats.transport.force_local_route_with(
                relay_port,
                crate::transport::RouteKind::TelegramTcp,
                String::new(),
            );
        } else {
            stats.transport.force_local_route(relay_port);
        }
        let (port, server) = start_proxy(stats.clone(), false).await;
        let init = unambiguous_client_init(&stats.secret, if raw_tcp { 203 } else { -4 });
        let mut peer = crate::mtproto::test_client_peer(&init, &stats.secret);
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        // A mobile TCP stream can split the 64-byte init and subsequent data
        // at arbitrary boundaries. WebSocket boundaries need not match these.
        for chunk in init.chunks(7) {
            client.write_all(chunk).await.unwrap();
            tokio::task::yield_now().await;
        }
        let mut upload = request;
        peer.encrypt(&mut upload);
        let (mut reader, mut writer) = client.into_split();
        let send = async {
            for chunk in upload.chunks(137) {
                writer.write_all(chunk).await.unwrap();
                tokio::task::yield_now().await;
            }
        };
        let receive = async {
            let mut received = vec![0; response.len()];
            reader.read_exact(&mut received).await.unwrap();
            peer.decrypt(&mut received);
            assert_eq!(received, response);
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(send, receive);
            relay.await.unwrap();
        })
        .await
        .expect("both encrypted directions must make progress");
        assert_eq!(stats.ws_failures.load(Ordering::Relaxed), 0);
        if raw_tcp {
            assert_eq!(
                stats.last_route(),
                crate::transport::RouteKind::TelegramTcp.ui_code()
            );
            assert_eq!(stats.last_dc(), 203);
        }
        stats.stop();
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn connects_through_the_documented_worker_contract() {
        // Locks the contract in docs/CLOUDFLARE_WORKER.md: a server that
        // implements exactly what is documented there must carry a working
        // tunnel, and must be asked for exactly the documented URI.
        let dc = 2;
        let path = crate::transport::worker_path(dc).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let worker_port = listener.local_addr().unwrap().port();
        let response = b"an answer relayed by the worker".to_vec();
        let worker = tokio::spawn(mock_relay(listener, response.clone()));

        let stats = Stats::new();
        stats.transport.force_local_route_with(
            worker_port,
            crate::transport::RouteKind::CloudflareWorker,
            path.clone(),
        );
        let (port, server) = start_proxy(stats.clone(), false).await;

        let init = unambiguous_client_init(&stats.secret, dc as i16);
        let mut peer = crate::mtproto::test_client_peer(&init, &stats.secret);
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(&init).await.unwrap();

        let request = b"a request relayed to the worker".to_vec();
        let mut wire = request.clone();
        peer.encrypt(&mut wire);
        client.write_all(&wire).await.unwrap();

        let mut received = vec![0; response.len()];
        tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut received))
            .await
            .expect("the worker's answer must come back through the tunnel")
            .unwrap();
        peer.decrypt(&mut received);
        assert_eq!(received, response);

        let (requested, _, relayed) = worker.await.unwrap().unwrap();
        assert_eq!(
            requested, path,
            "a deployed worker must serve exactly the documented path and query"
        );
        assert_eq!(relayed, request);
        assert_eq!(
            stats.last_route(),
            crate::transport::RouteKind::CloudflareWorker.ui_code()
        );

        stats.stop();
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn a_tunnel_counts_only_after_the_handshake_succeeds() {
        // Accepts TCP and then stays silent, so the WebSocket handshake never
        // completes: the proxy is mid-attempt and no tunnel exists.
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = silent.local_addr().unwrap().port();
        let held = tokio::spawn(async move {
            let accepted = silent.accept().await;
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(accepted);
        });

        let stats = Stats::new();
        stats.transport.force_local_route(relay_port);
        let (port, server) = start_proxy(stats.clone(), false).await;

        let init = unambiguous_client_init(&stats.secret, 2);
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(&init).await.unwrap();

        wait_until("the init to be parsed", || stats.last_dc() == 2).await;
        tokio::time::sleep(Duration::from_millis(300)).await;

        assert_eq!(
            stats.ws.load(Ordering::Relaxed),
            0,
            "a handshake still in flight must not be reported as a working tunnel"
        );
        assert_eq!(
            stats.last_route(),
            0,
            "no route may be announced before a tunnel is established"
        );

        stats.stop();
        held.abort();
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn counts_a_failure_when_no_route_answers() {
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);

        let stats = Stats::new();
        stats.transport.force_local_route(dead_port);
        let (port, server) = start_proxy(stats.clone(), false).await;

        let init = unambiguous_client_init(&stats.secret, 2);
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(&init).await.unwrap();

        wait_until("the failed tunnel to be counted", || {
            stats.ws_failures.load(Ordering::Relaxed) > 0
        })
        .await;
        assert_eq!(
            stats.last_route(),
            0,
            "a route must not be reported as working when every attempt failed"
        );
        assert_eq!(stats.ws.load(Ordering::Relaxed), 0);

        stats.stop();
        let _ = server.await.unwrap();
    }

    /// Диагностика обязана называть причину, а не только считать сбои.
    ///
    /// При `туннелей 0` счётчик сбоев говорит, что не получилось, и молчит о
    /// том, почему. Текст ошибки собирался и выбрасывался, и разобрать
    /// «провайдер режет адреса» против «воркер отвечает отказом» было нечем
    /// (by-sonic/tglock#50).
    #[tokio::test]
    async fn a_cascade_that_failed_says_why_in_the_log() {
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);

        let stats = Stats::new();
        stats.transport.force_local_route(dead_port);
        let (port, server) = start_proxy(stats.clone(), false).await;

        let init = unambiguous_client_init(&stats.secret, 2);
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(&init).await.unwrap();

        wait_until("сбой засчитан", || {
            stats.ws_failures.load(Ordering::Relaxed) > 0
        })
        .await;

        let events = stats.drain_events();
        let named = events
            .iter()
            .find(|event| event.contains("Не поднялся туннель до DC2"))
            .unwrap_or_else(|| panic!("причина отказа не попала в журнал: {events:?}"));
        assert!(
            named.contains("127.0.0.1"),
            "в журнале должен быть назван адрес, до которого не дошли: {named}"
        );

        stats.stop();
        let _ = server.await.unwrap();
    }

    /// Строка, не похожая на имя хоста, отбрасывалась молча, и «воркер
    /// настроен» ничем не отличалось от «воркера нет» (by-sonic/tglock#50).
    #[test]
    fn a_worker_domain_is_confirmed_or_named_as_rejected() {
        let stats = Stats::new();
        stats.set_worker_domain("https://mine.workers.dev/, spare.workers.dev");
        let events = stats.drain_events();

        assert!(
            events
                .iter()
                .any(|event| event.contains("https://mine.workers.dev/")
                    && event.contains("не похож на имя хоста")),
            "отвергнутый домен должен быть назван вместе с причиной: {events:?}"
        );
        assert!(
            events
                .iter()
                .any(|event| event.contains("в списке маршрутов: spare.workers.dev")),
            "принятый домен нужно подтвердить, иначе проверить нечем: {events:?}"
        );
    }

    /// Ping от той стороны обязан получить Pong, и туннель обязан это пережить.
    ///
    /// Ping приходит в читающую половину, а отвечать на него должна пишущая.
    /// Единственный маршрут, где Ping вообще бывает, — Cloudflare Worker:
    /// у Telegram его нет. Поэтому поломка на этом пути видна только тем, у
    /// кого настроен воркер (by-sonic/tglock#42).
    #[allow(clippy::result_large_err)]
    #[tokio::test]
    async fn a_ping_is_answered_and_the_tunnel_survives_it() {
        use futures_util::{SinkExt, StreamExt};

        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay_listener.local_addr().unwrap().port();
        let (report_tx, report_rx) = tokio::sync::oneshot::channel::<Result<Vec<u8>, String>>();

        tokio::spawn(async move {
            let (tcp, _) = relay_listener.accept().await.unwrap();
            let mut websocket =
                tokio_tungstenite::accept_hdr_async(tcp, |_: &Request, mut response: Response| {
                    response.headers_mut().insert(
                        "Sec-WebSocket-Protocol",
                        "binary".parse().expect("static header value"),
                    );
                    Ok(response)
                })
                .await
                .unwrap();

            let init = match websocket.next().await {
                Some(Ok(Message::Binary(data))) => data,
                other => {
                    let _ = report_tx.send(Err(format!("ожидался init, пришло {other:?}")));
                    return;
                }
            };
            let header: [u8; INIT_LEN] = init.as_slice().try_into().unwrap();
            let mut relay = crate::mtproto::test_relay_peer(&header);

            websocket
                .send(Message::Ping(b"keepalive".to_vec()))
                .await
                .unwrap();

            let mut answered = false;
            let mut payload = Vec::new();
            while payload.is_empty() {
                match websocket.next().await {
                    Some(Ok(Message::Pong(pong))) => {
                        answered = pong == b"keepalive";
                    }
                    Some(Ok(Message::Binary(mut data))) => {
                        relay.decrypt(&mut data);
                        payload.extend_from_slice(&data);
                    }
                    Some(Ok(_)) => {}
                    other => {
                        let _ = report_tx.send(Err(format!(
                            "туннель закрылся до полезных данных: {other:?}"
                        )));
                        return;
                    }
                }
            }
            let _ = report_tx.send(if answered {
                Ok(payload)
            } else {
                Err("Pong не пришёл".to_owned())
            });
        });

        let stats = Stats::new();
        stats.transport.force_local_route(relay_port);
        let (port, server) = start_proxy(stats.clone(), false).await;

        let init = unambiguous_client_init(&stats.secret, -4);
        let mut peer = crate::mtproto::test_client_peer(&init, &stats.secret);
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(&init).await.unwrap();

        // Клиент шлёт после Ping'а: если ответ на Ping ломает пишущую половину,
        // это не дойдёт.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let request = b"a request sent after the ping".to_vec();
        let mut wire = request.clone();
        peer.encrypt(&mut wire);
        client.write_all(&wire).await.unwrap();

        let report = tokio::time::timeout(Duration::from_secs(5), report_rx)
            .await
            .expect("реле должно доложить о результате")
            .unwrap();
        assert_eq!(report, Ok(request), "Ping не должен ломать туннель");

        stats.stop();
        let _ = server.await.unwrap();
    }

    /// Клиент, открывший соединение и промолчавший, обязан быть посчитан.
    ///
    /// До этого он не попадал никуда: `не опознано` растёт только когда запрос
    /// пришёл и не разобрался. Репортёр #42 видел, что телефон переоткрывает
    /// соединение примерно раз в десять секунд — ровно период `IO_TIMEOUT`, —
    /// и проверить это по диагностике было нечем.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_says_nothing_is_counted_and_named() {
        let stats = Stats::new();
        let (port, server) = start_proxy(stats.clone(), false).await;

        // Соединение открыто и молчит. Время в тесте идёт само, как только
        // рантайму больше нечего делать.
        let _client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

        // Бюджет ожидания должен быть больше `IO_TIMEOUT`: время в тесте
        // виртуальное и прыгает к ближайшему сроку, поэтому пятисекундный
        // предел `wait_until` сработал бы первым.
        tokio::time::timeout(Duration::from_secs(60), async {
            while stats.silent_clients.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("молчащий клиент должен быть посчитан");
        assert_eq!(
            stats.unknown_clients.load(Ordering::Relaxed),
            0,
            "молчание — не то же самое, что неразобранный запрос"
        );

        let events = stats.drain_events();
        assert!(
            events
                .iter()
                .any(|event| event.contains("не прислал ни байта")),
            "в журнале должно быть сказано, что клиент молчал: {events:?}"
        );

        stats.stop();
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires live Telegram network access"]
    async fn accepts_mtproto_and_builds_live_media_tunnel() {
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);

        let stats = Stats::new();
        let server_stats = stats.clone();
        let server =
            tokio::spawn(async move { run(server_stats, ListenConfig::loopback(port)).await });
        while !stats.running.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }

        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let init = crate::mtproto::test_client_init(&stats.secret, -4);
        client.write_all(&init).await.unwrap();

        tokio::time::timeout(Duration::from_secs(10), async {
            while stats.last_route() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(stats.last_dc(), 4);
        assert_eq!(stats.ws_failures.load(Ordering::Relaxed), 0);

        stats.stop();
        server.await.unwrap().unwrap();
    }

    /// Скачивание не должно затыкать отправку.
    ///
    /// В `ws_tunnel` цикл `select!` помечен `biased`, то есть сначала всегда
    /// опрашивается ветка чтения из WebSocket. Пока Telegram присылает данные
    /// непрерывно — а именно так выглядит загрузка медиа или первичная
    /// синхронизация телефона — ветка чтения из клиента не опрашивается
    /// вообще, и исходящие пакеты клиента наверх не уходят.
    #[allow(clippy::result_large_err)]
    #[tokio::test]
    async fn a_download_in_flight_must_not_stop_the_client_from_sending() {
        use futures_util::{SinkExt, StreamExt};

        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay_listener.local_addr().unwrap().port();
        let uploads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let relay_uploads = uploads.clone();

        tokio::spawn(async move {
            let (tcp, _) = relay_listener.accept().await.unwrap();
            let websocket =
                tokio_tungstenite::accept_hdr_async(tcp, |_: &Request, mut response: Response| {
                    response.headers_mut().insert(
                        "Sec-WebSocket-Protocol",
                        "binary".parse().expect("static header value"),
                    );
                    Ok(response)
                })
                .await
                .unwrap();
            let (mut sink, mut stream) = websocket.split();

            match stream.next().await {
                Some(Ok(Message::Binary(_))) => {}
                other => panic!("expected an init frame, got {other:?}"),
            }

            tokio::spawn(async move {
                while let Some(message) = stream.next().await {
                    if let Ok(Message::Binary(data)) = message {
                        relay_uploads.fetch_add(data.len(), Ordering::Relaxed);
                    }
                }
            });

            // Непрерывный поток вниз — так выглядит загрузка медиа.
            while sink.send(Message::Binary(vec![0; 32 * 1024])).await.is_ok() {}
        });

        let stats = Stats::new();
        stats.transport.force_local_route(relay_port);
        let (port, server) = start_proxy(stats.clone(), false).await;

        let init = unambiguous_client_init(&stats.secret, -4);
        let client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (mut client_r, mut client_w) = client.into_split();
        client_w.write_all(&init).await.unwrap();

        // Клиент исправно читает загрузку, иначе он затыкал бы туннель сам.
        let downloaded = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = downloaded.clone();
        tokio::spawn(async move {
            let mut drain = vec![0; 64 * 1024];
            while let Ok(read) = client_r.read(&mut drain).await {
                if read == 0 {
                    break;
                }
                counted.fetch_add(read, Ordering::Relaxed);
            }
        });

        wait_until("загрузка пошла", || {
            downloaded.load(Ordering::Relaxed) > 1024 * 1024
        })
        .await;

        // Telegram ждёт от клиента подтверждений и запросов. Без них сессия
        // встаёт: «Подключено», а сообщения висят с часиками.
        tokio::spawn(async move {
            while client_w.write_all(&[0x42; 128]).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });

        tokio::time::timeout(Duration::from_secs(5), async {
            while uploads.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("пока идёт загрузка, клиент должен доставить наверх хоть один байт");

        stats.stop();
        let _ = server.await.unwrap();
    }

    /// Медленный клиент не должен останавливать весь туннель.
    ///
    /// `ws_tunnel` читает и пишет в одной задаче: пока `tcp_w.write_all` ждёт,
    /// когда клиент разберёт присланное, ветка чтения из клиента не
    /// опрашивается, и наверх не уходит ничего. Телефон по Wi-Fi разбирает
    /// поток медленнее, чем десктоп на той же машине по loopback — отсюда
    /// асимметрия «на компьютере работает, на телефоне нет».
    #[allow(clippy::result_large_err)]
    #[tokio::test]
    async fn a_slow_client_must_not_freeze_its_own_uploads() {
        use futures_util::{SinkExt, StreamExt};

        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay_listener.local_addr().unwrap().port();
        let uploads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let relay_uploads = uploads.clone();

        tokio::spawn(async move {
            let (tcp, _) = relay_listener.accept().await.unwrap();
            let websocket =
                tokio_tungstenite::accept_hdr_async(tcp, |_: &Request, mut response: Response| {
                    response.headers_mut().insert(
                        "Sec-WebSocket-Protocol",
                        "binary".parse().expect("static header value"),
                    );
                    Ok(response)
                })
                .await
                .unwrap();
            let (mut sink, mut stream) = websocket.split();

            match stream.next().await {
                Some(Ok(Message::Binary(_))) => {}
                other => panic!("expected an init frame, got {other:?}"),
            }

            tokio::spawn(async move {
                while let Some(message) = stream.next().await {
                    if let Ok(Message::Binary(data)) = message {
                        relay_uploads.fetch_add(data.len(), Ordering::Relaxed);
                    }
                }
            });

            while sink.send(Message::Binary(vec![0; 32 * 1024])).await.is_ok() {}
        });

        let stats = Stats::new();
        stats.transport.force_local_route(relay_port);
        let (port, server) = start_proxy(stats.clone(), false).await;

        let init = unambiguous_client_init(&stats.secret, -4);
        let client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (client_r, mut client_w) = client.into_split();
        client_w.write_all(&init).await.unwrap();

        // Клиент занят и не разбирает входящий поток: его приёмное окно
        // закрывается, и запись в него встаёт.
        wait_until("туннель поднялся", || {
            stats.last_route() != 0
        })
        .await;
        tokio::time::sleep(Duration::from_secs(2)).await;

        tokio::spawn(async move {
            while client_w.write_all(&[0x42; 128]).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });

        let result = tokio::time::timeout(Duration::from_secs(5), async {
            while uploads.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;

        drop(client_r);
        stats.stop();
        let _ = server.await.unwrap();
        result.expect("клиент, который не успевает читать, всё равно должен отправлять");
    }
}
