'use strict';

var os = require('os');

var MODES = {
    DPI: 'dpi',
    VPN: 'vpn',
    HYBRID: 'hybrid',
    CASCADE_AWG: 'cascade-awg'
};

var MODE_DPI = MODES.DPI;
var MODE_VPN = MODES.VPN;
var MODE_HYBRID = MODES.HYBRID;

var SOCKS_PING_PORT = 1080;
var SOCKS_PROBE_PORT = 1081;
var RU_DNS = '77.88.8.8';

var DEFAULT_DPI_DOMAINS = [
    'youtube.com', 'googlevideo.com', 'ytimg.com',
    'ggpht.com', 'youtu.be', 'youtube-nocookie.com',
    'ytstatic.l.google.com',
    'googleapis.com', 'gstatic.com', 'googleusercontent.com'
];

// Пресеты, требующие SO_NETNS_COOKIE (Linux kernel >= 5.6)
var AUTOTTL_PRESETS = ['flowseal-youtube'];

// Ядро >= 5.6: 5 встроенных + 3 кастомные программы = 8 попыток (потолок adaptive_max_attempts)
var DEFAULT_DPI_CANDIDATES = [
    'flowseal-youtube',
    'flowseal-fake-tls-auto',
    'hostfake-md5',
    'seven-disorder',
    'disoob'
];

// Ядро < 5.6 (webOS 3.x–6.x): только проверенные пресеты без SO_NETNS_COOKIE (5 + 3 = 8)
var LEGACY_DPI_CANDIDATES = [
    'flowseal-fake-tls-auto',
    'seven-disorder',
    'disoob',
    'hostfake-md5',
    'fake-badsum'
];

var PURE_DPI_PROGRAMS = [
    {
        name: 'pure-tlsrec-multidisorder',
        profiles: [
            {
                network: 'tcp',
                payload: ['tls_client_hello'],
                stages: [
                    { kind: 'tlsrec', pos: 'midsld' },
                    { kind: 'multidisorder', pos: '1,2,midsld' }
                ]
            }
        ]
    },
    {
        name: 'pure-tlsrec-multisplit',
        profiles: [
            {
                network: 'tcp',
                payload: ['tls_client_hello'],
                stages: [
                    { kind: 'tlsrec', pos: 'midsld' },
                    { kind: 'multisplit', pos: '1,2,midsld' }
                ]
            }
        ]
    }
];

var CUSTOM_AUTOTTL_PROGRAM = {
    name: 'custom-fakeddisorder-autottl',
    socket: { observe_ttl: true },
    profiles: [
        {
            network: 'tcp',
            payload: ['tls_client_hello'],
            stages: [
                { kind: 'tlsrec', pos: 'midsld' },
                {
                    kind: 'fakeddisorder',
                    blob: 'tls_google',
                    pos: '1,midsld',
                    ip_ttl: 3,
                    ip_autottl: '-1,2-10',
                    repeats: 6
                }
            ]
        }
    ]
};

var CUSTOM_SNI_PAWS_PROGRAM = {
    name: 'custom-sni-pool-paws',
    profiles: [
        {
            network: 'tcp',
            payload: ['tls_client_hello'],
            stages: [
                {
                    kind: 'fake',
                    blob: 'fake_default_tls',
                    tls_mod: 'rnd,dupsid',
                    sni_pool: ['www.google.com', 'ya.ru', 'vk.com'],
                    repeats: 6,
                    tcp_ts: -600000
                },
                { kind: 'multidisorder', pos: '1,midsld' }
            ]
        }
    ]
};

var DEFAULT_DPI_PROGRAMS = [
    CUSTOM_AUTOTTL_PROGRAM,
    CUSTOM_SNI_PAWS_PROGRAM,
    PURE_DPI_PROGRAMS[0]
];

var LEGACY_DPI_PROGRAMS = [
    PURE_DPI_PROGRAMS[0],
    PURE_DPI_PROGRAMS[1],
    CUSTOM_SNI_PAWS_PROGRAM
];

function supportsAutoTtl() {
    try {
        var rel = String(os.release() || '');
        var m = rel.match(/^(\d+)\.(\d+)/);
        if (!m) return false;
        var major = parseInt(m[1], 10);
        var minor = parseInt(m[2], 10);
        if (isNaN(major) || isNaN(minor)) return false;
        return major > 5 || (major === 5 && minor >= 6);
    } catch (e) {
        return false;
    }
}

function clone(o) { return JSON.parse(JSON.stringify(o)); }

// ---------- outbound из parsers.js (VLESS/VMess/Trojan/SS/Socks/Hysteria2/TUIC) ----------

function buildTlsFromParsed(tls, disableUtls) {
    if (!tls || !tls.enabled) return null;
    var out = { enabled: true };
    if (tls.server_name) out.server_name = tls.server_name;
    if (tls.insecure) out.insecure = true;
    if (tls.alpn && tls.alpn.length) out.alpn = clone(tls.alpn);

    if (!disableUtls) {
        if (tls.reality && tls.reality.enabled) {
            out.reality = { enabled: true, public_key: tls.reality.public_key || '' };
            if (tls.reality.short_id) out.reality.short_id = tls.reality.short_id;
            out.utls = { enabled: true, fingerprint: (tls.utls && tls.utls.fingerprint) || 'chrome' };
        } else if (tls.utls && tls.utls.fingerprint) {
            out.utls = { enabled: true, fingerprint: tls.utls.fingerprint };
        }
    }
    return out;
}

function buildTransportFromParsed(t) {
    if (!t || !t.type) return null;
    var type = String(t.type).toLowerCase();
    if (type === 'tcp' || type === 'raw') return null;
    if (type === 'splithttp') type = 'xhttp';

    var out = { type: type };
    if (type === 'ws') {
        out.path = t.path || '/';
        var h = t.host || (t.headers && t.headers.Host);
        if (Array.isArray(h)) h = h[0];
        if (h) out.headers = { Host: h };
    } else if (type === 'grpc') {
        out.service_name = t.service_name || '';
    } else if (type === 'xhttp' || type === 'httpupgrade') {
        out.path = t.path || '/';
        var h2 = t.host ? (Array.isArray(t.host) ? t.host[0] : t.host) : '';
        if (h2) out.host = h2;
        if (t.mode) out.mode = t.mode;
        if (t.extra && typeof t.extra === 'object') out.extra = clone(t.extra);
    }
    return out;
}

function buildVpnOutboundFromParsed(ob) {
    if (!ob) return null;

    if (ob.type === 'hysteria2') {
        var hy = { type: 'hysteria2', server: ob.server };
        if (Array.isArray(ob.server_ports) && ob.server_ports.length) {
            hy.server_ports = clone(ob.server_ports);
            if (ob.hop_interval) hy.hop_interval = ob.hop_interval;
        } else {
            hy.server_port = ob.server_port || 443;
        }
        if (ob.password) hy.password = ob.password;
        if (ob.obfs && ob.obfs.type && ob.obfs.password) {
            hy.obfs = { type: ob.obfs.type, password: ob.obfs.password };
        }
        if (ob.up_mbps) hy.up_mbps = ob.up_mbps;
        if (ob.down_mbps) hy.down_mbps = ob.down_mbps;
        hy.tls = buildTlsFromParsed(ob.tls, true) || { enabled: true, server_name: ob.server };
        return hy;
    }

    if (ob.type === 'tuic') {
        var tu = {
            type: 'tuic',
            server: ob.server,
            server_port: ob.server_port || 443,
            uuid: ob.uuid || ''
        };
        if (ob.password) tu.password = ob.password;
        if (ob.congestion_control) tu.congestion_control = ob.congestion_control;
        if (ob.udp_relay_mode) tu.udp_relay_mode = ob.udp_relay_mode;
        if (ob.udp_over_stream) tu.udp_over_stream = true;
        if (ob.zero_rtt_handshake) tu.zero_rtt_handshake = true;
        if (ob.heartbeat) tu.heartbeat = ob.heartbeat;
        tu.tls = buildTlsFromParsed(ob.tls, true) || { enabled: true, server_name: ob.server };
        return tu;
    }

    var out = { server: ob.server, server_port: ob.server_port || 443 };

    if (ob.type === 'vless') {
        out.type = 'vless'; out.uuid = ob.uuid || '';
        if (ob.flow) out.flow = ob.flow;
        out.packet_encoding = ob.packet_encoding || 'xudp';
    } else if (ob.type === 'vmess') {
        out.type = 'vmess'; out.uuid = ob.uuid || '';
        out.security = ob.security || 'auto'; out.alter_id = ob.alter_id || 0;
    } else if (ob.type === 'trojan') {
        out.type = 'trojan'; out.password = ob.password || '';
    } else if (ob.type === 'shadowsocks') {
        out.type = 'shadowsocks'; out.method = ob.method || 'aes-256-gcm'; out.password = ob.password || '';
    } else if (ob.type === 'socks') {
        out.type = 'socks'; out.version = '5';
        if (ob.username) out.username = ob.username;
        if (ob.password) out.password = ob.password;
    } else {
        return null;
    }

    var tls = buildTlsFromParsed(ob.tls, false);
    if (tls) out.tls = tls;
    var tr = buildTransportFromParsed(ob.transport);
    if (tr) out.transport = tr;
    out.multiplex = { enabled: false };
    return out;
}

// ---------- outbound из Xray-JSON (Hiddify/Happ) ----------

function buildVpnOutboundFromXrayJson(xrayOut) {
    if (!xrayOut) return null;
    var proto = xrayOut.protocol;
    var s = xrayOut.settings || {};
    var out = {};

    if (proto === 'vless') {
        var vn = s.vnext && s.vnext[0]; if (!vn) return null;
        out.type = 'vless'; out.server = vn.address; out.server_port = vn.port;
        var u = vn.users && vn.users[0]; out.uuid = (u && u.id) || '';
        if (u && u.flow) out.flow = u.flow;
        out.packet_encoding = 'xudp';
    } else if (proto === 'vmess') {
        var vnv = s.vnext && s.vnext[0]; if (!vnv) return null;
        out.type = 'vmess'; out.server = vnv.address; out.server_port = vnv.port;
        var uv = vnv.users && vnv.users[0]; out.uuid = (uv && uv.id) || '';
        out.security = (uv && uv.security) || 'auto'; out.alter_id = (uv && uv.alterId) || 0;
    } else if (proto === 'trojan') {
        var sr = s.servers && s.servers[0]; if (!sr) return null;
        out.type = 'trojan'; out.server = sr.address; out.server_port = sr.port;
        out.password = sr.password || '';
    } else if (proto === 'shadowsocks') {
        var ss = s.servers && s.servers[0]; if (!ss) return null;
        out.type = 'shadowsocks'; out.server = ss.address; out.server_port = ss.port;
        out.method = ss.method || 'aes-256-gcm'; out.password = ss.password || '';
    } else {
        return null;
    }

    var st = xrayOut.streamSettings || {};
    if (st.security === 'reality' && st.realitySettings) {
        out.tls = { enabled: true, server_name: st.realitySettings.serverName || '',
            reality: { enabled: true, public_key: st.realitySettings.publicKey || '' } };
        if (st.realitySettings.shortId) out.tls.reality.short_id = st.realitySettings.shortId;
        out.tls.utls = { enabled: true, fingerprint: st.realitySettings.fingerprint || 'chrome' };
    } else if (st.security === 'tls' && st.tlsSettings) {
        out.tls = { enabled: true, server_name: st.tlsSettings.serverName || '' };
        if (st.tlsSettings.fingerprint) out.tls.utls = { enabled: true, fingerprint: st.tlsSettings.fingerprint };
        if (st.tlsSettings.allowInsecure) out.tls.insecure = true;
        if (st.tlsSettings.alpn && st.tlsSettings.alpn.length) out.tls.alpn = clone(st.tlsSettings.alpn);
    }

    var netType = st.network || 'tcp';
    if (netType === 'raw') netType = 'tcp';
    if (netType !== 'tcp') {
        out.transport = { type: (netType === 'splithttp' ? 'xhttp' : netType) };
        if (netType === 'ws' && st.wsSettings) {
            out.transport.path = st.wsSettings.path || '/';
            var wh = st.wsSettings.host || (st.wsSettings.headers && st.wsSettings.headers.Host);
            if (wh) out.transport.headers = { Host: wh };
        } else if (netType === 'grpc' && st.grpcSettings) {
            out.transport.service_name = st.grpcSettings.serviceName || '';
        } else if (netType === 'xhttp' || netType === 'httpupgrade') {
            var xh = st.xhttpSettings || st.httpupgradeSettings || {};
            out.transport.path = xh.path || '/';
            if (xh.host) out.transport.host = Array.isArray(xh.host) ? xh.host[0] : xh.host;
            if (xh.mode) out.transport.mode = xh.mode;
            if (xh.extra && typeof xh.extra === 'object') out.transport.extra = clone(xh.extra);
        }
    }

    out.multiplex = { enabled: false };
    return out;
}

// ---------- AmneziaWG INI -> endpoint ----------

function parseIni(text) {
    var lines = String(text || '').split(/\r?\n/);
    var cur = null, out = {};
    for (var i = 0; i < lines.length; i++) {
        var ln = lines[i].trim();
        if (!ln || ln.charAt(0) === '#' || ln.charAt(0) === ';') continue;
        var sec = ln.match(/^\[(.+)\]$/);
        if (sec) { cur = sec[1]; out[cur] = {}; continue; }
        var kv = ln.match(/^([^=]+)=(.*)$/);
        if (kv && cur) out[cur][kv[1].trim()] = kv[2].trim();
    }
    return out;
}

function iniGet(section, names) {
    if (!section) return undefined;
    for (var i = 0; i < names.length; i++) {
        if (typeof section[names[i]] !== 'undefined') return section[names[i]];
    }
    for (var k in section) {
        if (Object.prototype.hasOwnProperty.call(section, k)) {
            for (var j = 0; j < names.length; j++) {
                if (k.toLowerCase() === names[j].toLowerCase()) return section[k];
            }
        }
    }
    return undefined;
}

function awgIniToEndpoint(iniText, resolvedIp) {
    var ini = parseIni(iniText);
    var iface = ini['Interface'] || {};
    var peer = ini['Peer'] || {};

    function num(name) { var v = iniGet(iface, [name]); if (v === undefined) return undefined; var n = parseInt(String(v), 10); return isNaN(n) ? undefined : n; }
    function str(name) { var v = iniGet(iface, [name]); return (v === undefined) ? undefined : String(v); }

    var rawAddr = iniGet(iface, ['Address']) || '172.16.0.2/32';
    var addrList = String(rawAddr).split(',').map(function(x) {
        var a = x.trim();
        if (!a || a.indexOf(':') !== -1) return '';
        return a.indexOf('/') === -1 ? (a + '/32') : a;
    }).filter(function(x) { return !!x; });
    if (!addrList.length) addrList = ['172.16.0.2/32'];

    var mtuVal = num('MTU');
    if (!mtuVal || mtuVal < 576 || mtuVal > 1500) mtuVal = 1280;

    var ep = {
        type: 'awg',
        tag: 'awg-out',
        useIntegratedTun: false,
        private_key: iniGet(iface, ['PrivateKey']) || '',
        address: addrList,
        mtu: mtuVal
    };

    var numFields = ['Jc', 'Jmin', 'Jmax', 'S1', 'S2', 'S3', 'S4'];
    for (var i = 0; i < numFields.length; i++) {
        var nv = num(numFields[i]);
        if (nv !== undefined) ep[numFields[i].toLowerCase()] = nv;
    }
    var strFields = ['H1', 'H2', 'H3', 'H4', 'I1', 'I2', 'I3', 'I4', 'I5'];
    for (var j = 0; j < strFields.length; j++) {
        var sv = str(strFields[j]);
        if (sv !== undefined) ep[strFields[j].toLowerCase()] = sv;
    }

    var cpa = iniGet(iface, ['ContentPaddingAddition', 'content_padding_addition']);
    if (cpa !== undefined) ep.content_padding_addition = String(cpa);
    var rat = iniGet(iface, ['RekeyAfterTime', 'rekey_after_time']);
    if (rat !== undefined) ep.rekey_after_time = String(rat);
    var rto = iniGet(iface, ['RekeyTimeout', 'rekey_timeout']);
    if (rto !== undefined) ep.rekey_timeout = String(rto);
    var rjt = iniGet(iface, ['RejectAfterTime', 'reject_after_time']);
    if (rjt !== undefined) ep.reject_after_time = String(rjt);
    var kt = iniGet(iface, ['KeepaliveTimeout', 'keepalive_timeout']);
    if (kt !== undefined) ep.keepalive_timeout = String(kt);
    var mha = iniGet(iface, ['MaxHandshakeAttempts', 'max_handshake_attempts']);
    if (mha !== undefined) ep.max_handshake_attempts = String(mha);

    var endpointStr = iniGet(peer, ['Endpoint']) || '';
    var host = '', port = 0;
    var m = String(endpointStr).match(/^([a-zA-Z0-9\.\-\[\]:]+):(\d+)$/);
    if (m) { host = m[1]; port = parseInt(m[2], 10) || 0; }

    var allowed = iniGet(peer, ['AllowedIPs']);
    var allowedArr = allowed ? String(allowed).split(',').map(function(x) { return x.trim(); }) : ['0.0.0.0/0'];

    var peerObj = {};
    if (resolvedIp) peerObj.address = resolvedIp;
    else if (host) peerObj.address = host;
    if (port) peerObj.port = port;
    peerObj.public_key = iniGet(peer, ['PublicKey']) || '';
    var psk = iniGet(peer, ['PresharedKey', 'pre_shared_key']);
    if (psk) peerObj.pre_shared_key = psk;
    peerObj.allowed_ips = allowedArr;
    var pk = iniGet(peer, ['PersistentKeepalive', 'persistent_keepalive_interval']);
    peerObj.persistent_keepalive_interval = (pk !== undefined) ? String(pk) : '25';

    ep.peers = [peerObj];
    return ep;
}

// ---------- Сборка config.json ----------

function buildTun(settings) {
    var t = settings.tun || {};
    return {
        type: 'tun',
        tag: 'tun-in',
        interface_name: t.interface_name || 'tuntest0',
        address: t.address || ['172.19.0.1/30'],
        mtu: t.mtu || 1280,
        auto_route: false
    };
}

function buildSocksPingInbound(settings) {
    var t = settings.tun || {};
    return {
        type: 'socks',
        tag: 'socks-ping',
        listen: '127.0.0.1',
        listen_port: t.socks_ping_port || SOCKS_PING_PORT
    };
}

function buildDesync2(settings) {
    var d = settings.dpi || {};
    var canAutoTtl = supportsAutoTtl();
    var preset = d.preset || (canAutoTtl ? 'flowseal-youtube' : 'flowseal-fake-tls-auto');
    if (!canAutoTtl && AUTOTTL_PRESETS.indexOf(preset) !== -1) {
        preset = 'flowseal-fake-tls-auto';
    }
    var autoTune = (d.auto_tune !== false) && (preset !== 'none');
    var out = {
        type: 'desync2',
        tag: 'dpi',
        preset: preset,
        auto_tune: autoTune,
        domain_resolver: 'dns-direct'
    };

    if (canAutoTtl) {
        out.socket = { observe_ttl: true };
    }

    if (autoTune) {
        var baseCandidates = (Array.isArray(d.candidates) && d.candidates.length)
            ? d.candidates
            : (canAutoTtl ? DEFAULT_DPI_CANDIDATES : LEGACY_DPI_CANDIDATES);
        var candidates = [];
        if (preset && preset !== 'auto' && preset !== 'none') {
            candidates.push(preset);
        }
        for (var i = 0; i < baseCandidates.length; i++) {
            var cand = baseCandidates[i];
            if (!canAutoTtl && AUTOTTL_PRESETS.indexOf(cand) !== -1) continue;
            if (candidates.indexOf(cand) === -1) {
                candidates.push(cand);
            }
        }

        var programs = (Array.isArray(d.programs) && d.programs.length)
            ? clone(d.programs)
            : clone(canAutoTtl ? DEFAULT_DPI_PROGRAMS : LEGACY_DPI_PROGRAMS);

        var maxAttempts = d.max_attempts || (candidates.length + programs.length);
        if (maxAttempts > 8) maxAttempts = 8;
        if (maxAttempts < 1) maxAttempts = 1;

        out.adaptive = {
            max_attempts: maxAttempts,
            max_concurrent: 2,
            timeout: d.timeout || '5s',
            ttl: d.ttl || '24h',
            verify_bytes: d.verify_bytes || 32768,
            relearn: true,
            candidates: candidates,
            programs: programs
        };
    }

    return out;
}

// Конвертирует Xray-формат split_rules.js ("domain:", "full:", "keyword:") в sing-box
function normalizeSplitDomains(list) {
    var suffixes = [], exact = [], keywords = [];
    if (!Array.isArray(list)) return { suffixes: suffixes, exact: exact, keywords: keywords };
    for (var i = 0; i < list.length; i++) {
        var d = String(list[i] || '');
        if (d.indexOf('domain:') === 0) suffixes.push(d.substring(7));
        else if (d.indexOf('full:') === 0) exact.push(d.substring(5));
        else if (d.indexOf('keyword:') === 0) keywords.push(d.substring(8));
        else suffixes.push(d);
    }
    return { suffixes: suffixes, exact: exact, keywords: keywords };
}

// Временный конфиг для проверки СКВОЗЬ AWG (без tun, без маршрутов).
// target = { kind: 'server', outbound: <sing-box outbound> }   — пинг сервера
// target = { kind: 'fetch' }                                    — прямой выход через AWG (загрузка подписки)
function buildProbeConfig(settings, target) {
    var awg = clone(settings.awg);
    awg.tag = 'awg-out';

    var endpoints = [awg];
    var outbounds = [];
    var finalOut = 'direct';

    var dnsServers = [];

    if (target && target.kind === 'server' && target.outbound) {
        var o = clone(target.outbound);
        o.tag = 'probe-out';
        o.detour = 'awg-out';
        o.domain_resolver = 'dns-awg';
        outbounds.push(o);
        finalOut = 'probe-out';
        dnsServers.push({ type: 'udp', tag: 'dns-awg', server: (settings.dns && settings.dns.server) || '1.1.1.1', detour: 'awg-out' });
    } else {
        outbounds.push({ type: 'direct', tag: 'probe-direct', detour: 'awg-out' });
        finalOut = 'probe-direct';
    }

    dnsServers.push({ type: 'udp', tag: 'dns-remote', server: (settings.dns && settings.dns.server) || '1.1.1.1', detour: finalOut });
    outbounds.push({ type: 'direct', tag: 'direct' });

    return {
        log: { level: 'warn' },
        dns: {
            servers: dnsServers,
            final: 'dns-remote'
        },
        inbounds: [
            {
                type: 'socks',
                tag: 'socks-probe',
                listen: '127.0.0.1',
                listen_port: (settings.tun && settings.tun.probe_port) || SOCKS_PROBE_PORT
            }
        ],
        outbounds: outbounds,
        route: {
            default_domain_resolver: 'dns-remote',
            rules: [
                { action: 'sniff' },
                { protocol: 'dns', action: 'hijack-dns' }
            ],
            final: finalOut
        },
        endpoints: endpoints
    };
}

function buildConfig(settings) {
    var mode = settings.mode || MODES.DPI;
    var dpi = settings.dpi || {};
    var domains = (dpi.domains && dpi.domains.length) ? dpi.domains : DEFAULT_DPI_DOMAINS;
    var split = (Array.isArray(settings.splitDomains) && settings.splitDomains.length) ? settings.splitDomains : [];
    var splitParsed = normalizeSplitDomains(split);
    var directDns = dpi.direct_dns || '1.1.1.1';
    var directDnsType = (dpi.direct_dns_type === 'tls' || dpi.direct_dns_type === 'https') ? dpi.direct_dns_type : 'udp';
    var ruDns = dpi.ru_dns || RU_DNS;
    var mainDns = (settings.dns && settings.dns.server) || '1.1.1.1';

    var hasAwg = !!settings.awg;
    var hasSub = !!settings.vpn;
    var useDpi = (mode === MODES.DPI || mode === MODES.HYBRID);
    var youtubeSplit = (mode === MODES.DPI || mode === MODES.HYBRID);
    var hasTunnel = (mode !== MODES.DPI);

    var finalOut = 'direct';
    if (hasSub) finalOut = 'vpn-out';
    else if (hasAwg) finalOut = 'awg-out';

    var endpoints = [];
    var outbounds = [];

    if (hasAwg) {
        var ep = clone(settings.awg);
        ep.tag = 'awg-out';
        endpoints.push(ep);
    }

    if (hasSub) {
        var o = clone(settings.vpn);
        o.tag = 'vpn-out';
        if (mode === MODES.CASCADE_AWG) {
            o.detour = 'awg-out';
            if (hasAwg) o.domain_resolver = 'dns-awg';
        }
        outbounds.push(o);
    }

    outbounds.push({ type: 'direct', tag: 'direct' });
    if (useDpi) outbounds.push(buildDesync2(settings));

    var inbounds = [buildTun(settings)];
    if (mode === MODES.CASCADE_AWG) {
        inbounds.push(buildSocksPingInbound(settings));
    }

    // ---- DNS ----
    var dnsServers = [];
    if (useDpi) {
        dnsServers.push({ type: directDnsType, tag: 'dns-direct', server: directDns });
    }
    if (hasTunnel && split.length) {
        dnsServers.push({ type: 'udp', tag: 'dns-ru', server: ruDns });
    }
    if (mode === MODES.CASCADE_AWG && hasAwg && hasSub) {
        dnsServers.push({ type: 'udp', tag: 'dns-awg', server: mainDns, detour: 'awg-out' });
    }
    var remoteServer = { type: 'udp', tag: 'dns-remote', server: mainDns };
    if (hasTunnel) remoteServer.detour = finalOut;
    dnsServers.push(remoteServer);

    var dnsRules = [];
    if (youtubeSplit) {
        dnsRules.push({ domain_suffix: domains, server: 'dns-direct' });
    }
    if (hasTunnel && split.length) {
        var ruDnsRule = { server: 'dns-ru' };
        if (splitParsed.suffixes.length) ruDnsRule.domain_suffix = splitParsed.suffixes;
        if (splitParsed.exact.length) ruDnsRule.domain = splitParsed.exact;
        if (splitParsed.keywords.length) ruDnsRule.domain_keyword = splitParsed.keywords;
        dnsRules.push(ruDnsRule);
    }

    // ---- Route ----
    var rules = [];
    rules.push({ action: 'sniff' });
    rules.push({ protocol: 'dns', action: 'hijack-dns' });
    rules.push({ ip_is_private: true, outbound: 'direct' });

    if (youtubeSplit) {
        if (dpi.reject_quic !== false) {
            rules.push({ domain_suffix: domains, network: 'udp', port: 443, action: 'reject' });
        }
        rules.push({ domain_suffix: domains, outbound: 'dpi' });
    }

    if (hasTunnel && split.length) {
        var splitRule = { outbound: 'direct' };
        if (splitParsed.suffixes.length) splitRule.domain_suffix = splitParsed.suffixes;
        if (splitParsed.exact.length) splitRule.domain = splitParsed.exact;
        if (splitParsed.keywords.length) splitRule.domain_keyword = splitParsed.keywords;
        rules.push(splitRule);
    }

    var cachePath = dpi.cache_path
        || (settings.storage && settings.storage.cache_path)
        || '/tmp/splitroute_data/cache.db';

    var cfg = {
        log: { level: (settings.log && settings.log.level) || 'warn' },
        dns: {
            servers: dnsServers,
            final: 'dns-remote',
            rules: dnsRules
        },
        inbounds: inbounds,
        outbounds: outbounds,
        route: {
            default_interface: (settings.tun && settings.tun.default_interface) || '__SPLITROUTE_UPLINK__',
            default_domain_resolver: 'dns-remote',
            rules: rules,
            final: finalOut
        }
    };

    if (endpoints.length) cfg.endpoints = endpoints;
    if (useDpi) {
        cfg.experimental = { cache_file: { enabled: true, path: cachePath } };
    }

    return cfg;
}

module.exports = {
    MODES: MODES,
    MODE_DPI: MODE_DPI,
    MODE_VPN: MODE_VPN,
    MODE_HYBRID: MODE_HYBRID,
    SOCKS_PING_PORT: SOCKS_PING_PORT,
    SOCKS_PROBE_PORT: SOCKS_PROBE_PORT,
    RU_DNS: RU_DNS,
    supportsAutoTtl: supportsAutoTtl,
    buildConfig: buildConfig,
    buildProbeConfig: buildProbeConfig,
    buildVpnOutboundFromParsed: buildVpnOutboundFromParsed,
    buildVpnOutboundFromXrayJson: buildVpnOutboundFromXrayJson,
    awgIniToEndpoint: awgIniToEndpoint
};
