#![forbid(unsafe_code)]
//! `feather-bridge` — Independent Rust/WASM client-bridge plugin implementing the
//! Feather Server API wire protocol (protocol v6): Discord Rich Presence, mod
//! blocking/disabling, miss-penalty toggle, and world-change sync.
//!
//! Wire protocol (`feather:client` / `feather:client/frag`, protocol v6):
//! - Channels: `feather:client` (incoming + outgoing), `feather:client/frag` (fragmented outgoing > 32766 B).
//! - Handshake: C2S `0` (`C2SHandshake(VarInt proto)`) -> S2C `0` (`S2CHandshake(VarInt 6)`)
//!   -> C2S `1` (`C2SClientHello(Platform, Vec<FeatherMod>)`) -> active Feather session.
//! - S2C `7` (`S2CModsAction`), `10` (`S2CWorldChange`), `12` (`S2CSetDiscordActivity`),
//!   `13` (`S2CClearDiscordActivity`), `14` (`S2CMissPenaltyState`).

use std::collections::HashMap;
use std::sync::LazyLock;

use beichen_plugin_bindings::Guest;
use beichen_plugin_bindings::bindings;
use beichen_plugin_bindings::bindings::beichenmc::plugin::commands::{CommandSender, SenderKind};
use beichen_plugin_bindings::bindings::beichenmc::plugin::events::{self, Event, EventKind};
use beichen_plugin_bindings::bindings::beichenmc::plugin::types::{ChatTarget, Priority};
use beichen_plugin_bindings::bindings::beichenmc::plugin::{
    clock, egress, log, player, server, storage,
};
use parking_lot::Mutex;
use serde::Deserialize;
use uuid::Uuid;

const CONFIG_FILE: &str = "config.yml";
const CHANNEL: &str = "feather:client";
const CHANNEL_FRAG: &str = "feather:client/frag";
const PROTOCOL_VERSION: i32 = 6;
const MAX_SINGLE_PACKET_SIZE: usize = 32_766;
const FRAGMENT_SIZE: usize = 32_765;
const PREFIX: &str = "<aqua>[FeatherBridge]</aqua> ";

// Message IDs from `Messages` (`SERVER_BOUND` / `CLIENT_BOUND`).
const C2S_HANDSHAKE: i32 = 0;
const C2S_CLIENT_HELLO: i32 = 1;

const S2C_HANDSHAKE: i32 = 0;
const S2C_MODS_ACTION: i32 = 7;
const S2C_WORLD_CHANGE: i32 = 10;
const S2C_SET_DISCORD_ACTIVITY: i32 = 12;
const S2C_CLEAR_DISCORD_ACTIVITY: i32 = 13;
const S2C_MISS_PENALTY_STATE: i32 = 14;

const MOD_ACTION_BLOCK: i32 = 0;
const MOD_ACTION_UNBLOCK: i32 = 1;
const MOD_ACTION_ENABLE: i32 = 2;
const MOD_ACTION_DISABLE: i32 = 3;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct ActivityConfig {
    enabled: Option<bool>,
    image: Option<String>,
    image_text: Option<String>,
    details: Option<String>,
    state: Option<String>,
    show_elapsed_time: bool,
    show_party_size: bool,
    party_max: Option<i32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct Config {
    activity: ActivityConfig,
    blocked_mods: Vec<String>,
    disabled_mods: Vec<String>,
    miss_penalty: Option<bool>,
}

const DEFAULT_CONFIG: &str = r#"# BeichenMC Feather Client Bridge (protocol v6)
activity:
  image: ''
  image-text: 'BeichenMC'
  details: 'Playing on BeichenMC'
  state: 'beichenmc.net'
  show-elapsed-time: true
  show-party-size: false
blocked-mods: []
disabled-mods: []
"#;

// ---------------------------------------------------------------------------
// Feather `SimpleMessageBuffer` wire codec (exact big-endian + VarInt)
// ---------------------------------------------------------------------------

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, ()> {
        let b = *self.data.get(self.pos).ok_or(())?;
        self.pos += 1;
        Ok(b)
    }

    fn read_varint(&mut self) -> Result<i32, ()> {
        let mut res = 0u32;
        let mut shift = 0u32;
        loop {
            if shift >= 32 {
                return Err(());
            }
            let b = self.read_u8()?;
            res |= u32::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(res as i32);
            }
            shift += 7;
        }
    }

    fn read_utf(&mut self, limit_chars: usize) -> Result<String, ()> {
        let len = self.read_varint()?;
        if len < 0 || (len as usize) > limit_chars.saturating_mul(3) {
            return Err(());
        }
        let end = self.pos.checked_add(len as usize).ok_or(())?;
        let slice = self.data.get(self.pos..end).ok_or(())?;
        self.pos = end;
        std::str::from_utf8(slice).map(str::to_string).map_err(|_| ())
    }
}

#[derive(Default)]
struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    fn write_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_uuid(&mut self, u: Uuid) {
        self.buf.extend_from_slice(u.as_bytes());
    }

    fn write_varint(&mut self, v: i32) {
        let mut u = v as u32;
        loop {
            if (u & !0x7F) == 0 {
                self.buf.push(u as u8);
                return;
            }
            self.buf.push(((u as u8) & 0x7F) | 0x80);
            u >>= 7;
        }
    }

    fn write_utf(&mut self, s: &str) {
        let b = s.as_bytes();
        self.write_varint(b.len() as i32);
        self.buf.extend_from_slice(b);
    }

    fn write_opt_utf_limited(&mut self, val: Option<&str>, max_chars: usize) {
        match val.and_then(|s| clamp_feather_str(s, max_chars)) {
            Some(s) => {
                self.write_bool(true);
                self.write_utf(&s);
            }
            None => self.write_bool(false),
        }
    }

    fn write_opt_i64(&mut self, val: Option<i64>) {
        match val {
            Some(v) => {
                self.write_bool(true);
                self.write_i64(v);
            }
            None => self.write_bool(false),
        }
    }
}

/// Discord activity strings must be 2..=127 characters.
fn clamp_feather_str(s: &str, max_chars: usize) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.chars().count() < 2 {
        return None;
    }
    Some(trimmed.chars().take(max_chars).collect())
}

fn encode_s2c_handshake() -> Vec<u8> {
    let mut w = Writer::default();
    w.write_varint(S2C_HANDSHAKE);
    w.write_varint(PROTOCOL_VERSION);
    w.buf
}

fn encode_s2c_mods_action(action: i32, mods: &[String]) -> Vec<u8> {
    let mut w = Writer::default();
    w.write_varint(S2C_MODS_ACTION);
    w.write_varint(action);
    w.write_varint(mods.len() as i32);
    for m in mods {
        w.write_utf(m);
    }
    w.buf
}

fn encode_s2c_world_change(world_key: &str) -> Vec<u8> {
    let world_uuid = Uuid::new_v3(&Uuid::NAMESPACE_OID, world_key.as_bytes());
    let mut w = Writer::default();
    w.write_varint(S2C_WORLD_CHANGE);
    w.write_uuid(world_uuid);
    w.buf
}

fn encode_s2c_discord_activity(
    image: Option<&str>,
    image_text: Option<&str>,
    state: Option<&str>,
    details: Option<&str>,
    party: Option<(i32, i32)>,
    start_ts: Option<i64>,
    end_ts: Option<i64>,
) -> Vec<u8> {
    let mut w = Writer::default();
    w.write_varint(S2C_SET_DISCORD_ACTIVITY);
    w.write_opt_utf_limited(image, 127);
    w.write_opt_utf_limited(image_text, 127);
    w.write_opt_utf_limited(state, 127);
    w.write_opt_utf_limited(details, 127);
    let party_data = party.map(|(size, max)| ((i64::from(size)) << 32) | (i64::from(max) & 0xFFFF_FFFF));
    w.write_opt_i64(party_data);
    w.write_opt_i64(start_ts);
    w.write_opt_i64(end_ts);
    w.buf
}

fn encode_s2c_clear_discord_activity() -> Vec<u8> {
    let mut w = Writer::default();
    w.write_varint(S2C_CLEAR_DISCORD_ACTIVITY);
    w.buf
}

fn encode_s2c_miss_penalty(enabled: bool) -> Vec<u8> {
    let mut w = Writer::default();
    w.write_varint(S2C_MISS_PENALTY_STATE);
    w.write_bool(enabled);
    w.buf
}

/// Compute `(added, removed)` between an old and new mod list (preserving order).
fn diff_mod_lists(old: &[String], new: &[String]) -> (Vec<String>, Vec<String>) {
    let added = new
        .iter()
        .filter(|m| !old.iter().any(|o| o == *m))
        .cloned()
        .collect();
    let removed = old
        .iter()
        .filter(|m| !new.iter().any(|n| n == *m))
        .cloned()
        .collect();
    (added, removed)
}

fn send_feather_packet(player_uuid: &str, encoded: &[u8]) {
    if encoded.len() <= MAX_SINGLE_PACKET_SIZE {
        egress::send_plugin_message(player_uuid, CHANNEL, encoded);
        return;
    }
    let chunks: Vec<&[u8]> = encoded.chunks(FRAGMENT_SIZE).collect();
    if chunks.len() > 255 {
        return;
    }
    let mut hdr = Writer::default();
    hdr.write_u8(chunks.len() as u8);
    hdr.write_varint(encoded.len() as i32);
    egress::send_plugin_message(player_uuid, CHANNEL_FRAG, &hdr.buf);
    for (idx, part) in chunks.into_iter().enumerate() {
        let mut frame = Vec::with_capacity(1 + part.len());
        frame.push(idx as u8);
        frame.extend_from_slice(part);
        egress::send_plugin_message(player_uuid, CHANNEL_FRAG, &frame);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakeState {
    ExpectingHandshake,
    ExpectingHello,
    Active,
    Rejected,
}

#[derive(Debug, Clone)]
struct FeatherSession {
    state: HandshakeState,
    platform: &'static str,
    mods: Vec<String>,
    protocol_version: i32,
}

#[derive(Default)]
struct Runtime {
    config: Config,
    sessions: HashMap<String, FeatherSession>,
}

static RUNTIME: LazyLock<Mutex<Option<Runtime>>> = LazyLock::new(|| Mutex::new(None));

fn load_config() -> Config {
    let text = match storage::read_config(CONFIG_FILE) {
        Some(t) => t,
        None => {
            let _ = storage::write_file(CONFIG_FILE, DEFAULT_CONFIG.as_bytes());
            DEFAULT_CONFIG.to_string()
        }
    };
    serde_yaml::from_str(&text).unwrap_or_default()
}

fn activity_needs_player_count(cfg: &Config) -> bool {
    cfg.activity.show_party_size
        || cfg
            .activity
            .image_text
            .as_deref()
            .is_some_and(|s| s.contains("%player_count%"))
        || cfg
            .activity
            .details
            .as_deref()
            .is_some_and(|s| s.contains("%player_count%"))
        || cfg
            .activity
            .state
            .as_deref()
            .is_some_and(|s| s.contains("%player_count%"))
}

fn expand_placeholders(raw: &str, player_name: &str, world_key: &str, online_count: usize) -> String {
    let mut out = raw
        .replace("%player%", player_name)
        .replace("{PLAYER}", player_name)
        .replace("%world%", world_key);
    if out.contains("%player_count%") {
        out = out.replace("%player_count%", &online_count.to_string());
    }
    out
}

fn push_activity_to_player(
    cfg: &Config,
    uid: &str,
    player_name: &str,
    world_key: &str,
    online_count_override: Option<usize>,
) {
    if cfg.activity.enabled == Some(false) {
        return;
    }
    let online_count = if let Some(n) = online_count_override {
        n
    } else if activity_needs_player_count(cfg) {
        server::online_players().len().max(1)
    } else {
        1
    };
    let image = cfg.activity.image.as_deref();
    let image_text = cfg
        .activity
        .image_text
        .as_deref()
        .map(|s| expand_placeholders(s, player_name, world_key, online_count));
    let details = cfg
        .activity
        .details
        .as_deref()
        .map(|s| expand_placeholders(s, player_name, world_key, online_count));
    let state = cfg
        .activity
        .state
        .as_deref()
        .map(|s| expand_placeholders(s, player_name, world_key, online_count));

    let party = if cfg.activity.show_party_size {
        let size = online_count as i32;
        let max = cfg.activity.party_max.unwrap_or(100).max(size);
        Some((size, max))
    } else {
        None
    };
    let start_ts = cfg.activity.show_elapsed_time.then(clock::now_millis);

    let pkt = encode_s2c_discord_activity(
        image,
        image_text.as_deref(),
        state.as_deref(),
        details.as_deref(),
        party,
        start_ts,
        None,
    );
    send_feather_packet(uid, &pkt);
}

fn send_mm(target: &ChatTarget, mm: &str) {
    let json = beichen_plugin_fmt::minimessage_to_json(mm);
    server::send_chat(target, &json);
}

struct FeatherPlugin;

impl Guest for FeatherPlugin {
    fn on_enable() {
        let config = load_config();
        let _ = events::register_incoming_channel(CHANNEL);
        events::register(EventKind::PlayerJoin, Priority::Monitor, false);
        events::register(EventKind::PlayerQuit, Priority::Monitor, false);
        events::register(EventKind::DimensionChange, Priority::Monitor, false);
        events::set_listening(EventKind::DimensionChange, false);
        events::register(EventKind::PluginMessage, Priority::Normal, false);

        let has_rpc = config.activity.enabled != Some(false)
            && (config.activity.details.is_some() || config.activity.state.is_some());
        *RUNTIME.lock() = Some(Runtime {
            config,
            sessions: HashMap::new(),
        });
        log::log(
            log::Level::Info,
            &format!("[feather-bridge] enabled (protocol v{PROTOCOL_VERSION}, rpc={has_rpc})"),
        );
    }

    fn on_disable() {
        events::unregister_incoming_channel(CHANNEL);
        let _ = RUNTIME.lock().take();
    }

    fn on_event(_handler: u32, event: Event) -> Event {
        match &event {
            Event::PlayerJoin(ev) => {
                // Advertise `feather:client` so Feather Client begins handshake immediately.
                egress::send_plugin_message(&ev.player, "minecraft:register", CHANNEL.as_bytes());
            }
            Event::PlayerQuit(ev) => {
                let mute_dim = if let Some(rt) = RUNTIME.lock().as_mut() {
                    rt.sessions.remove(&ev.player).is_some()
                        && !rt.sessions.values().any(|s| s.state == HandshakeState::Active)
                } else {
                    false
                };
                if mute_dim {
                    events::set_listening(EventKind::DimensionChange, false);
                }
            }
            Event::DimensionChange(ev) => {
                let is_active = RUNTIME.lock().as_ref().is_some_and(|rt| {
                    rt.sessions
                        .get(&ev.player)
                        .is_some_and(|s| s.state == HandshakeState::Active)
                });
                if is_active {
                    let pkt = encode_s2c_world_change(&ev.to);
                    send_feather_packet(&ev.player, &pkt);
                }
            }
            Event::PluginMessage(ev) if ev.channel == CHANNEL => {
                let mut guard = RUNTIME.lock();
                let Some(rt) = guard.as_mut() else {
                    return event;
                };
                let session = rt
                    .sessions
                    .entry(ev.player.clone())
                    .or_insert(FeatherSession {
                        state: HandshakeState::ExpectingHandshake,
                        platform: "unknown",
                        mods: Vec::new(),
                        protocol_version: 0,
                    });
                if session.state == HandshakeState::Rejected {
                    return event;
                }

                let mut r = Reader::new(&ev.data);
                let Ok(msg_id) = r.read_varint() else {
                    session.state = HandshakeState::Rejected;
                    return event;
                };

                match session.state {
                    HandshakeState::ExpectingHandshake => {
                        if msg_id == C2S_HANDSHAKE
                            && let Ok(proto) = r.read_varint()
                        {
                            session.protocol_version = proto;
                            session.state = HandshakeState::ExpectingHello;
                            send_feather_packet(&ev.player, &encode_s2c_handshake());
                        } else {
                            session.state = HandshakeState::Rejected;
                        }
                    }
                    HandshakeState::ExpectingHello => {
                        if msg_id == C2S_CLIENT_HELLO
                            && let Ok(plat_ord) = r.read_varint()
                            && let Ok(mod_count) = r.read_varint()
                            && (0..=512).contains(&mod_count)
                        {
                            let mut mods = Vec::with_capacity(mod_count as usize);
                            for _ in 0..mod_count {
                                let Ok(name) = r.read_utf(64) else {
                                    session.state = HandshakeState::Rejected;
                                    return event;
                                };
                                mods.push(name);
                            }
                            session.platform = match plat_ord {
                                0 => "forge",
                                1 => "fabric",
                                _ => "other",
                            };
                            session.mods = mods;
                            session.state = HandshakeState::Active;

                            let cfg = rt.config.clone();
                            let uid = ev.player.clone();
                            let plat = session.platform;
                            let mc = session.mods.len();
                            drop(guard);

                            events::set_listening(EventKind::DimensionChange, true);

                            if let Some(info) = server::get_player_info(&uid) {
                                push_activity_to_player(&cfg, &uid, &info.name, &info.world, None);
                                send_feather_packet(&uid, &encode_s2c_world_change(&info.world));
                                if !cfg.blocked_mods.is_empty() {
                                    send_feather_packet(
                                        &uid,
                                        &encode_s2c_mods_action(MOD_ACTION_BLOCK, &cfg.blocked_mods),
                                    );
                                }
                                if !cfg.disabled_mods.is_empty() {
                                    send_feather_packet(
                                        &uid,
                                        &encode_s2c_mods_action(
                                            MOD_ACTION_DISABLE,
                                            &cfg.disabled_mods,
                                        ),
                                    );
                                }
                                if let Some(mp) = cfg.miss_penalty {
                                    send_feather_packet(&uid, &encode_s2c_miss_penalty(mp));
                                }
                                log::log(
                                    log::Level::Info,
                                    &format!(
                                        "[feather-bridge] {} connected ({plat}, {mc} mods)",
                                        info.name
                                    ),
                                );
                            }
                        } else {
                            session.state = HandshakeState::Rejected;
                        }
                    }
                    HandshakeState::Active | HandshakeState::Rejected => {}
                }
            }
            _ => {}
        }
        event
    }

    fn on_command(sender: CommandSender, label: String, args: Vec<String>) -> bool {
        if !label.eq_ignore_ascii_case("feather") {
            return false;
        }
        let target = match sender.kind {
            SenderKind::Console => ChatTarget::Console,
            SenderKind::Player => ChatTarget::Player(
                sender
                    .player
                    .clone()
                    .unwrap_or_else(|| sender.name.clone()),
            ),
        };
        if sender.kind == SenderKind::Player {
            let uid = sender.player.as_deref().unwrap_or("");
            if !player::has_permission(uid, "feather.admin")
                && !server::get_player_info(uid).is_some_and(|p| p.op)
            {
                send_mm(&target, &format!("{PREFIX}<red>No permission.</red>"));
                return true;
            }
        }
        let sub = args
            .first()
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| "status".to_string());

        let mut guard = RUNTIME.lock();
        let Some(rt) = guard.as_mut() else {
            return true;
        };

        match sub.as_str() {
            "status" => {
                let active = rt
                    .sessions
                    .values()
                    .filter(|s| s.state == HandshakeState::Active)
                    .count();
                send_mm(
                    &target,
                    &format!(
                        "{PREFIX}<white>FeatherBridge (protocol v{PROTOCOL_VERSION})</white> <gray>| active clients:</gray> <white>{active}</white> <gray>| blocked mods:</gray> <white>{}</white>",
                        rt.config.blocked_mods.len()
                    ),
                );
            }
            "list" => {
                let mut entries: Vec<(String, &'static str, usize)> = rt
                    .sessions
                    .iter()
                    .filter(|(_, s)| s.state == HandshakeState::Active)
                    .map(|(uid, s)| {
                        let name = server::get_player_info(uid)
                            .map(|info| info.name)
                            .unwrap_or_else(|| uid.clone());
                        (name, s.platform, s.mods.len())
                    })
                    .collect();
                drop(guard);
                entries.sort_unstable_by(|a, b| {
                    a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase())
                });
                if entries.is_empty() {
                    send_mm(&target, &format!("{PREFIX}<gray>No active Feather clients.</gray>"));
                } else {
                    let summary = entries
                        .iter()
                        .map(|(name, plat, mods)| format!("{name} ({plat}, {mods} mods)"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    send_mm(
                        &target,
                        &format!(
                            "{PREFIX}<white>Active Feather clients ({}):</white> <gray>{summary}</gray>",
                            entries.len()
                        ),
                    );
                }
            }
            "reload" => {
                let old_cfg = rt.config.clone();
                rt.config = load_config();
                let cfg = rt.config.clone();
                let active_uids: Vec<String> = rt
                    .sessions
                    .iter()
                    .filter(|(_, s)| s.state == HandshakeState::Active)
                    .map(|(u, _)| u.clone())
                    .collect();
                drop(guard);

                let (newly_blocked, newly_unblocked) =
                    diff_mod_lists(&old_cfg.blocked_mods, &cfg.blocked_mods);
                let (newly_disabled, newly_enabled) =
                    diff_mod_lists(&old_cfg.disabled_mods, &cfg.disabled_mods);
                let clear_rpc = cfg.activity.enabled == Some(false);
                let clear_pkt = clear_rpc.then(encode_s2c_clear_discord_activity);
                let unblock_pkt = (!newly_unblocked.is_empty())
                    .then(|| encode_s2c_mods_action(MOD_ACTION_UNBLOCK, &newly_unblocked));
                let block_pkt = (!newly_blocked.is_empty())
                    .then(|| encode_s2c_mods_action(MOD_ACTION_BLOCK, &newly_blocked));
                let enable_pkt = (!newly_enabled.is_empty())
                    .then(|| encode_s2c_mods_action(MOD_ACTION_ENABLE, &newly_enabled));
                let disable_pkt = (!newly_disabled.is_empty())
                    .then(|| encode_s2c_mods_action(MOD_ACTION_DISABLE, &newly_disabled));
                let mp_pkt = (cfg.miss_penalty != old_cfg.miss_penalty)
                    .then_some(cfg.miss_penalty)
                    .flatten()
                    .map(encode_s2c_miss_penalty);

                let online_count = (!clear_rpc
                    && !active_uids.is_empty()
                    && activity_needs_player_count(&cfg))
                .then(|| server::online_players().len().max(1));

                for uid in &active_uids {
                    if let Some(pkt) = &clear_pkt {
                        send_feather_packet(uid, pkt);
                    } else if let Some(info) = server::get_player_info(uid) {
                        push_activity_to_player(&cfg, uid, &info.name, &info.world, online_count);
                    }
                    if let Some(pkt) = &unblock_pkt {
                        send_feather_packet(uid, pkt);
                    }
                    if let Some(pkt) = &block_pkt {
                        send_feather_packet(uid, pkt);
                    }
                    if let Some(pkt) = &enable_pkt {
                        send_feather_packet(uid, pkt);
                    }
                    if let Some(pkt) = &disable_pkt {
                        send_feather_packet(uid, pkt);
                    }
                    if let Some(pkt) = &mp_pkt {
                        send_feather_packet(uid, pkt);
                    }
                }
                send_mm(
                    &target,
                    &format!(
                        "{PREFIX}<green>Reloaded and refreshed {} Feather client(s).</green>",
                        active_uids.len()
                    ),
                );
            }
            "clear" => {
                let active_uids: Vec<String> = rt
                    .sessions
                    .iter()
                    .filter(|(_, s)| s.state == HandshakeState::Active)
                    .map(|(u, _)| u.clone())
                    .collect();
                drop(guard);
                let pkt = encode_s2c_clear_discord_activity();
                for uid in &active_uids {
                    send_feather_packet(uid, &pkt);
                }
                send_mm(
                    &target,
                    &format!(
                        "{PREFIX}<yellow>Cleared Discord activity for {} client(s).</yellow>",
                        active_uids.len()
                    ),
                );
            }
            _ => {
                send_mm(
                    &target,
                    &format!("{PREFIX}<gray>Usage: /feather <status|list|reload|clear></gray>"),
                );
            }
        }
        true
    }

    fn on_tab_complete(_sender: CommandSender, label: String, args: Vec<String>) -> Vec<String> {
        if label.eq_ignore_ascii_case("feather") && args.len() <= 1 {
            let typed = args
                .first()
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            ["status", "list", "reload", "clear"]
                .into_iter()
                .filter(|sub| sub.starts_with(&typed))
                .map(str::to_string)
                .collect()
        } else {
            Vec::new()
        }
    }

    fn on_task(_task_id: u32) {}
}

bindings::export!(FeatherPlugin with_types_in bindings);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_exact_feather_v6_handshake_and_discord_activity() {
        // S2CHandshake: VarInt(0), VarInt(6) -> [0x00, 0x06]
        assert_eq!(encode_s2c_handshake(), vec![0, 6]);

        // S2CSetDiscordActivity: VarInt(12) + 4 optional strings + 3 optional longs
        let pkt = encode_s2c_discord_activity(
            Some("https://example.com/logo.png"),
            Some("BeichenMC"),
            Some("play.example.com"),
            Some("Playing on BeichenMC"),
            Some((12, 100)),
            Some(1_700_000_000_000),
            None,
        );
        let mut r = Reader::new(&pkt);
        assert_eq!(r.read_varint().unwrap(), S2C_SET_DISCORD_ACTIVITY);
        assert_eq!(r.read_u8().unwrap(), 1);
        assert_eq!(
            r.read_utf(127).unwrap(),
            "https://example.com/logo.png"
        );
        assert_eq!(r.read_u8().unwrap(), 1);
        assert_eq!(r.read_utf(127).unwrap(), "BeichenMC");
        assert_eq!(r.read_u8().unwrap(), 1);
        assert_eq!(r.read_utf(127).unwrap(), "play.example.com");
        assert_eq!(r.read_u8().unwrap(), 1);
        assert_eq!(r.read_utf(127).unwrap(), "Playing on BeichenMC");
        assert_eq!(r.read_u8().unwrap(), 1); // partyData present
    }

    #[test]
    fn varint_roundtrip_and_overflow_rejection() {
        for v in [0, 1, 127, 128, 32_767, i32::MAX, -1, i32::MIN] {
            let mut w = Writer::default();
            w.write_varint(v);
            let mut r = Reader::new(&w.buf);
            assert_eq!(r.read_varint().unwrap(), v);
        }
        // 6 continuation bytes must fail
        let bad = [0x80u8; 6];
        let mut r = Reader::new(&bad);
        assert!(r.read_varint().is_err());
    }

    #[test]
    fn clamp_feather_str_enforces_2_to_max_chars() {
        assert_eq!(clamp_feather_str("", 127), None);
        assert_eq!(clamp_feather_str(" a ", 127), None);
        assert_eq!(clamp_feather_str(" ok ", 127), Some("ok".into()));
        let long = "x".repeat(200);
        assert_eq!(clamp_feather_str(&long, 127).unwrap().chars().count(), 127);
    }

    #[test]
    fn encodes_mods_action_world_change_clear_and_miss_penalty() {
        let mods = vec!["freelook".to_string(), "togglesprint".to_string()];
        let pkt = encode_s2c_mods_action(MOD_ACTION_UNBLOCK, &mods);
        let mut r = Reader::new(&pkt);
        assert_eq!(r.read_varint().unwrap(), S2C_MODS_ACTION);
        assert_eq!(r.read_varint().unwrap(), MOD_ACTION_UNBLOCK);
        assert_eq!(r.read_varint().unwrap(), 2);
        assert_eq!(r.read_utf(64).unwrap(), "freelook");
        assert_eq!(r.read_utf(64).unwrap(), "togglesprint");

        let w1 = encode_s2c_world_change("minecraft:overworld");
        let w2 = encode_s2c_world_change("minecraft:overworld");
        assert_eq!(w1, w2);
        assert_eq!(w1.len(), 1 + 16);
        assert_eq!(w1[0], S2C_WORLD_CHANGE as u8);

        assert_eq!(encode_s2c_clear_discord_activity(), vec![S2C_CLEAR_DISCORD_ACTIVITY as u8]);
        assert_eq!(encode_s2c_miss_penalty(true), vec![S2C_MISS_PENALTY_STATE as u8, 1]);
        assert_eq!(encode_s2c_miss_penalty(false), vec![S2C_MISS_PENALTY_STATE as u8, 0]);
    }

    #[test]
    fn diff_mod_lists_detects_added_and_removed() {
        let old = vec!["a".into(), "b".into()];
        let new = vec!["b".into(), "c".into()];
        let (added, removed) = diff_mod_lists(&old, &new);
        assert_eq!(added, vec!["c"]);
        assert_eq!(removed, vec!["a"]);
    }

    #[test]
    fn placeholders_and_config_parsing() {
        let cfg: Config = serde_yaml::from_str(DEFAULT_CONFIG).unwrap();
        assert!(!activity_needs_player_count(&cfg));
        assert_eq!(
            expand_placeholders("%player% in %world% (%player_count%)", "Steve", "overworld", 42),
            "Steve in overworld (42)"
        );

        let with_count: Config =
            serde_yaml::from_str("activity:\n  state: '%player_count% online'\nmiss-penalty: false\n").unwrap();
        assert!(activity_needs_player_count(&with_count));
        assert_eq!(with_count.miss_penalty, Some(false));
    }
}
