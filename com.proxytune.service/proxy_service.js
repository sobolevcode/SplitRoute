'use strict';

var fs = require('fs');
var http = require('http');
var https = require('https');
var cp = require('child_process');
var exec = cp.exec;
var execFile = cp.execFile;
var urlModule = require('url');
var os = require('os');
var net = require('net');
var dns = require('dns');
var zlib = require('zlib');
var crypto = require('crypto');

var parsers = require('./lib/parsers');
var awgmConfig = require('./lib/awgm_config');
var createVpnScripts = require('./lib/vpn_scripts').createVpnScripts;
var createSplitRules = require('./lib/split_rules').createSplitRules;

try {
    var v8 = require('v8');
    v8.setFlagsFromString('--max-old-space-size=32');
} catch (e) {}

var APP_ID = 'com.splitroute';
var SERVICE_ID = 'com.splitroute.service';
var PORT = 8889;
var MAX_HISTORY = 20;
var MAX_SUBSCRIPTIONS = 6;

var MODES = ['dpi', 'vpn', 'hybrid', 'cascade-awg'];

var SUB_USER_AGENT = 'Happ/4.7.1';
var SUB_DEVICE_OS = 'webOS';
var SUB_VER_OS = 'SmartTV';
var SUB_DEVICE_MODEL = 'LG TV (SplitRoute)';

var BASE_PATH = __dirname;
var IS_ROOT_PROCESS = (typeof process.getuid === 'function') && (process.getuid() === 0);

var awgmExec = 'awgm-box-armv7-slim';
var BIN_AWGM = BASE_PATH + '/bin/' + awgmExec;
var MODERN_CURL = BASE_PATH + '/bin/curl-modern';
var BIN_CACERT = BASE_PATH + '/bin/cacert.pem';

var RUNTIME_PATH = '/tmp/splitroute_data';
var SAVE_PATH = BASE_PATH + '/save_data';

var CONFIG_PATH = RUNTIME_PATH + '/config.json';
var RUNTIME_CONFIG_PATH = RUNTIME_PATH + '/config.runtime.json';
var CACHE_DB = SAVE_PATH + '/cache.db';
var SETTINGS_FILE = SAVE_PATH + '/settings.json';
var LINK_FILE = SAVE_PATH + '/current_link.txt';
var AWG_LINK_FILE = SAVE_PATH + '/current_awg_link.txt';
var HISTORY_FILE = SAVE_PATH + '/history.json';
var SUBS_FILE = SAVE_PATH + '/subscriptions.json';
var HWID_FILE = SAVE_PATH + '/hwid.txt';
var PARSE_ERROR_LOG = RUNTIME_PATH + '/parse_error.log';

var RUN_FLAG = RUNTIME_PATH + '/running';
var START_SCRIPT = RUNTIME_PATH + '/start_vpn.sh';
var STOP_SCRIPT = RUNTIME_PATH + '/stop_vpn.sh';
var WATCHDOG_SCRIPT = RUNTIME_PATH + '/watchdog.sh';
var WATCHDOG_PID_FILE = RUNTIME_PATH + '/watchdog.pid';
var PID_FILE = RUNTIME_PATH + '/core.pid';
var START_LOG = RUNTIME_PATH + '/startup.log';
var CORE_LOG = RUNTIME_PATH + '/core.log';
var DIE_FLAG = RUNTIME_PATH + '/die';
var IPV6_BACKUP_FILE = RUNTIME_PATH + '/ipv6-before';
var RPFILTER_BACKUP_FILE = RUNTIME_PATH + '/rpfilter-before';
var ENDPOINT_ROUTE_FILE = RUNTIME_PATH + '/endpoint-route';

var INIT_D_SCRIPT = '/var/lib/webosbrew/init.d/99-splitroute';
var AUTOSTART_FLAG = SAVE_PATH + '/autostart_enabled.txt';

var splitRules = createSplitRules({ SAVE_PATH: SAVE_PATH });

var hasLink = false;
var currentLink = '';
var currentAwgLink = '';
var linkHistory = [];
var savedSubs = [];
var pendingAction = '';
var isBusy = false;
var isRefreshingSubs = false;
var isProbing = false;
var deviceHwid = '';
var appSettings = null;
var currentMode = 'dpi';
var cachedTvIp = '';
var cachedTvIpAt = 0;
var cachedCacheDb = false;
var cachedCacheDbAt = 0;

function getTvIpCached(req) {
    if (req && req.socket && req.socket.localAddress) {
        var localAddr = String(req.socket.localAddress).replace(/^::ffff:/, '');
        if (/^\d+\.\d+\.\d+\.\d+$/.test(localAddr) && localAddr !== '127.0.0.1' && localAddr.indexOf('198.18.') !== 0 && localAddr.indexOf('172.19.0.') !== 0) {
            cachedTvIp = localAddr;
            return cachedTvIp;
        }
    }
    if (cachedTvIp) return cachedTvIp;
    var now = Date.now();
    if (now - cachedTvIpAt < 5000) return '';
    cachedTvIpAt = now;
    try {
        var tunName = (appSettings && appSettings.tun && appSettings.tun.interface_name) ? appSettings.tun.interface_name : 'tuntest0';
        var interfaces = os.networkInterfaces();
        for (var devName in interfaces) {
            if (devName === 'lo' || devName === 'tuntest0' || devName === 'tun0' || devName === 'awg0' || devName === tunName) continue;
            var iface = interfaces[devName];
            for (var ii = 0; ii < iface.length; ii++) {
                var alias = iface[ii];
                if ((alias.family === 'IPv4' || alias.family === 4) && alias.address !== '127.0.0.1' && !alias.internal) {
                    cachedTvIp = alias.address;
                    return cachedTvIp;
                }
            }
        }
    } catch (e) {}
    return '';
}

function getCacheDbExistsCached(forceRefresh) {
    var now = Date.now();
    if (!forceRefresh && cachedCacheDbAt > 0 && (now - cachedCacheDbAt) < 15000) {
        return cachedCacheDb;
    }
    cachedCacheDbAt = now;
    try {
        cachedCacheDb = fs.existsSync(CACHE_DB);
    } catch (e) {
        cachedCacheDb = false;
    }
    return cachedCacheDb;
}

var vpnScripts = createVpnScripts({
    awgmExec: awgmExec,
    BIN_AWGM: BIN_AWGM,
    BIN_CACERT: BIN_CACERT,
    RUNTIME_PATH: RUNTIME_PATH,
    CONFIG_PATH: CONFIG_PATH,
    RUNTIME_CONFIG_PATH: RUNTIME_CONFIG_PATH,
    RUN_FLAG: RUN_FLAG,
    START_SCRIPT: START_SCRIPT,
    STOP_SCRIPT: STOP_SCRIPT,
    WATCHDOG_SCRIPT: WATCHDOG_SCRIPT,
    WATCHDOG_PID_FILE: WATCHDOG_PID_FILE,
    PID_FILE: PID_FILE,
    START_LOG: START_LOG,
    CORE_LOG: CORE_LOG,
    DIE_FLAG: DIE_FLAG,
    IPV6_BACKUP_FILE: IPV6_BACKUP_FILE,
    RPFILTER_BACKUP_FILE: RPFILTER_BACKUP_FILE,
    ENDPOINT_ROUTE_FILE: ENDPOINT_ROUTE_FILE,
    getSplitDomains: splitRules.getEffectiveDomains,
    getMode: function() { return currentMode; },
    getSettings: function() { return appSettings; },
    getAwgLink: function() { return currentAwgLink; }
});

function shellQuote(s) {
    return "'" + String(s).replace(/'/g, "'\\''") + "'";
}

function sendJson(res, statusCode, obj) {
    res.writeHead(statusCode, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(obj));
}

function loadSettings() {
    var s = {
        mode: 'dpi',
        dns: { server: '1.1.1.1' },
        tun: { interface_name: 'tuntest0', address: ['172.19.0.1/30'], mtu: 1280, default_interface: '__SPLITROUTE_UPLINK__' },
        dpi: {
            preset: 'flowseal-youtube',
            auto_tune: true,
            direct_dns: '1.1.1.1',
            ru_dns: '77.88.8.8',
            reject_quic: true,
            domains: null,
            cache_path: ''
        },
        memory: { gomemlimit: '64MiB', gogc: 100 },
        net: { masquerade: false }
    };

    if (fs.existsSync(SETTINGS_FILE)) {
        try {
            var saved = JSON.parse(fs.readFileSync(SETTINGS_FILE, 'utf8'));
            if (saved && typeof saved === 'object') {
                if (saved.mode) s.mode = saved.mode;
                if (saved.dns) for (var a in saved.dns) s.dns[a] = saved.dns[a];
                if (saved.tun) for (var b in saved.tun) s.tun[b] = saved.tun[b];
                if (saved.dpi) for (var c in saved.dpi) s.dpi[c] = saved.dpi[c];
                if (saved.memory) for (var d in saved.memory) s.memory[d] = saved.memory[d];
                if (saved.net) for (var e in saved.net) s.net[e] = saved.net[e];
            }
        } catch (e) {}
    }

    if (MODES.indexOf(s.mode) === -1) s.mode = 'dpi';
    s.dpi.cache_path = CACHE_DB;
    s.storage = { cache_path: CACHE_DB };
    return s;
}

function saveSettings() {
    var safe = {
        mode: appSettings.mode,
        dns: appSettings.dns,
        tun: appSettings.tun,
        dpi: appSettings.dpi,
        memory: appSettings.memory,
        net: appSettings.net
    };
    try { fs.writeFileSync(SETTINGS_FILE, JSON.stringify(safe, null, 2)); } catch (e) {}
}

function saveSubsToDisk() {
    try { fs.writeFileSync(SUBS_FILE, JSON.stringify(savedSubs)); } catch (e) {}
}

function findSubIndexById(id) {
    if (!id) return -1;
    for (var i = 0; i < savedSubs.length; i++) if (savedSubs[i].id === id) return i;
    return -1;
}

function findSubIndexByUrl(u) {
    if (!u) return -1;
    for (var i = 0; i < savedSubs.length; i++) if (savedSubs[i].url === u) return i;
    return -1;
}

function getSlotSubIds() {
    var ids = [];
    for (var i = 0; i < linkHistory.length; i++) {
        var en = linkHistory[i];
        if (en && en.subId && findSubIndexById(en.subId) !== -1 && ids.indexOf(en.subId) === -1) ids.push(en.subId);
    }
    return ids;
}

function deriveSubName(subUrl, list) {
    var base = 'Подписка';
    try {
        var parsed = urlModule.parse(subUrl);
        var host = (parsed.hostname || '').replace(/^www\./i, '');
        if (host) {
            base = host;
            if (/^\d+\.\d+\.\d+\.\d+$/.test(host) && parsed.pathname && parsed.pathname !== '/') {
                var segs = parsed.pathname.split('/');
                var clean = [];
                for (var s = 0; s < segs.length; s++) if (segs[s]) clean.push(segs[s]);
                if (clean.length > 0) {
                    var tail = clean[clean.length - 1];
                    if (tail.length <= 16) base = host + '/' + tail;
                }
            }
        }
    } catch (e) {}
    if (base.length > 26) base = base.substring(0, 26);
    var existing = list || savedSubs;
    var candidate = base, num = 2, taken = true;
    while (taken) {
        taken = false;
        for (var i = 0; i < existing.length; i++) {
            if (existing[i].name === candidate) { taken = true; candidate = base + ' (' + num + ')'; num++; break; }
        }
    }
    return candidate;
}

function extractLinkName(linkStr, fallbackIndex) {
    if (!linkStr) return 'Сервер ' + (fallbackIndex || 1);
    var trimmed = String(linkStr).trim();
    if (trimmed.indexOf('{') === 0) return parsers.extractJsonName(trimmed);
    if (trimmed.toLowerCase().indexOf('vmess://') === 0) return parsers.extractVmessName(trimmed);
    if (/^(socks5h?|socks):\/\//i.test(trimmed)) return parsers.extractSocksName(trimmed);
    var hashIdx = trimmed.lastIndexOf('#');
    if (hashIdx !== -1) {
        try { return decodeURIComponent(trimmed.substring(hashIdx + 1)); }
        catch (e) { return trimmed.substring(hashIdx + 1); }
    }
    return 'Сервер ' + (fallbackIndex || 1);
}

function extractLinksFromSubText(textResponse) {
    try {
        var text = String(textResponse || '').trim();
        var validLinks = [];
        if (!text) return { links: [], error: 'Пустой ответ' };
        if (/^happ:\/\/crypt/i.test(text)) return { links: [], error: 'Зашифрованная подписка Happ не поддерживается' };
        if (text.indexOf('<') === 0 || text.toLowerCase().indexOf('<!doctype') === 0) {
            return { links: [], error: 'Блокировка HTML: ' + text.substring(0, 100).replace(/</g, '[').replace(/>/g, ']').replace(/\n/g, ' ') + '...' };
        }
        var isJsonProcessed = false;
        if (text.indexOf('{') === 0 || text.indexOf('[') === 0) {
            try {
                var parsedJson = JSON.parse(text);
                if (parsedJson.links && Array.isArray(parsedJson.links)) {
                    for (var m = 0; m < parsedJson.links.length; m++) {
                        var lStr = parsedJson.links[m];
                        if (typeof lStr === 'string' && /(vless|vmess|trojan|ss|socks5h?|socks|hy2|hysteria2|tuic):\/\//i.test(lStr)) {
                            var nL = extractLinkName(lStr, validLinks.length + 1);
                            var existsL = false;
                            for (var jl = 0; jl < validLinks.length; jl++) if (validLinks[jl].link === lStr) { existsL = true; break; }
                            if (!existsL) validLinks.push({ name: nL, link: lStr });
                            if (validLinks.length >= 1000) break;
                        }
                    }
                    if (validLinks.length > 0) isJsonProcessed = true;
                } else {
                    var jsonArray = parsers.expandJsonProfiles(parsedJson);
                    for (var k = 0; k < jsonArray.length; k++) {
                        var sp = parsers.serializeJsonProfile(jsonArray[k]);
                        if (sp) {
                            var nameJson = jsonArray[k].remarks || parsers.extractJsonName(sp);
                            var existsJ = false;
                            for (var jj = 0; jj < validLinks.length; jj++) if (validLinks[jj].link === sp) { existsJ = true; break; }
                            if (!existsJ) validLinks.push({ name: nameJson, link: sp });
                            if (validLinks.length >= 1000) break;
                        }
                    }
                    if (validLinks.length > 0) isJsonProcessed = true;
                }
            } catch (jsonErr) {}
        }
        if (!isJsonProcessed && validLinks.length === 0) {
            var decoded = text;
            if (text.indexOf('://') === -1 && text.indexOf('{') === -1 && text.indexOf('[Interface]') === -1) {
                var tempDecoded = parsers.decodeBase64(text);
                if (tempDecoded) decoded = tempDecoded;
            }
            var regex = /(vless|vmess|trojan|ss|socks5h?|socks|hy2|hysteria2|tuic):\/\/[^\r\n"'<>]+/gi;
            var matches = decoded.match(regex);
            if (!matches) matches = text.match(regex);
            if (matches) {
                for (var mi = 0; mi < matches.length; mi++) {
                    var line = matches[mi].trim();
                    var name = extractLinkName(line, validLinks.length + 1);
                    var exists = false;
                    for (var mj = 0; mj < validLinks.length; mj++) if (validLinks[mj].link === line) { exists = true; break; }
                    if (!exists) validLinks.push({ name: name, link: line });
                    if (validLinks.length >= 1000) break;
                }
            } else if (text.indexOf('[Interface]') !== -1 && text.indexOf('[Peer]') !== -1) {
                validLinks.push({ name: 'AmneziaWG Сервер', link: text });
            }
        }
        if (validLinks.length > 0) return { links: validLinks, error: null };
        return { links: [], error: 'Серверы не найдены. Сниппет: ' + text.substring(0, 80) };
    } catch (e) {
        return { links: [], error: 'Ошибка обработки: ' + e.message };
    }
}

function fetchSubUrlLinks(subUrl, doneCb) {
    var fetchCurl = function(targetUrl, cb) {
        execFile(MODERN_CURL,
            ['-s', '-L', '-k', '--connect-timeout', '5', '--max-time', '15', '-A', SUB_USER_AGENT,
             '-H', 'X-HWID: ' + deviceHwid, '-H', 'X-Device-OS: ' + SUB_DEVICE_OS,
             '-H', 'X-Ver-OS: ' + SUB_VER_OS, '-H', 'X-Device-Model: ' + SUB_DEVICE_MODEL, targetUrl],
            { timeout: 20000, maxBuffer: 5242880 },
            function(error, stdout, stderr) {
                if (error) return cb((stderr || error.message).trim());
                if (!stdout) return cb('Пустой ответ');
                cb(null, stdout);
            });
    };
    var fetchNative = function(currentUrl, redirectCount, cb, cookies) {
        if (redirectCount > 8) return cb('Цикл перенаправлений.');
        var finished = false;
        var safeCb = function(err, result) { if (finished) return; finished = true; cb(err, result); };
        var parsedUrl = urlModule.parse(currentUrl);
        var client = parsedUrl.protocol === 'https:' ? https : http;
        var reqHeaders = {
            'User-Agent': SUB_USER_AGENT, 'Accept': 'application/json, text/plain, */*',
            'Accept-Language': 'ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7', 'Accept-Encoding': 'gzip, deflate',
            'X-HWID': deviceHwid, 'X-Device-OS': SUB_DEVICE_OS, 'X-Ver-OS': SUB_VER_OS,
            'X-Device-Model': SUB_DEVICE_MODEL, 'Host': parsedUrl.host
        };
        if (cookies) reqHeaders['Cookie'] = cookies;
        var options = {
            hostname: parsedUrl.hostname, port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
            path: parsedUrl.path, method: 'GET', headers: reqHeaders,
            rejectUnauthorized: false, servername: parsedUrl.hostname
        };
        var subReq = client.request(options, function(subRes) {
            var newCookies = cookies || '';
            if (subRes.headers['set-cookie']) {
                var cList = subRes.headers['set-cookie'];
                newCookies = Array.isArray(cList) ? cList.map(function(c) { return c.split(';')[0]; }).join('; ') : cList.split(';')[0];
            }
            if (subRes.statusCode >= 300 && subRes.statusCode < 400 && subRes.headers.location) {
                var redirectUrl = parsers.unwrapDeeplink(subRes.headers.location);
                if (/^happ:\/\/crypt/i.test(redirectUrl)) { subRes.resume(); return safeCb('Зашифрованная подписка Happ не поддерживается'); }
                if (redirectUrl.indexOf('http://') !== 0 && redirectUrl.indexOf('https://') !== 0) redirectUrl = urlModule.resolve(currentUrl, redirectUrl);
                subRes.resume();
                return fetchNative(redirectUrl, redirectCount + 1, safeCb, newCookies);
            }
            var stream = subRes;
            if (subRes.headers['content-encoding'] === 'gzip') stream = subRes.pipe(zlib.createGunzip());
            else if (subRes.headers['content-encoding'] === 'deflate') stream = subRes.pipe(zlib.createInflate());
            if (stream !== subRes) subRes.on('error', function(e) { safeCb('Ошибка потока HTTP: ' + e.message); });
            var subData = ''; var tooLarge = false;
            stream.on('data', function(chunk) {
                if (tooLarge) return;
                subData += chunk;
                if (subData.length > 1000000) { tooLarge = true; subReq.abort(); safeCb('Ответ слишком большой (>1MB)'); }
            });
            stream.on('error', function(e) { subReq.abort(); safeCb('Ошибка чтения ответа: ' + e.message); });
            stream.on('end', function() {
                if (tooLarge) return;
                if (subRes.statusCode !== 200) return safeCb('Ошибка HTTP ' + subRes.statusCode);
                safeCb(null, subData);
            });
        });
        subReq.on('error', function(err) { safeCb('Сбой сети HTTP: ' + err.message); });
        subReq.setTimeout(10000, function() { subReq.abort(); safeCb('Таймаут соединения'); });
        subReq.end();
    };
    var fetchSubOnce = function(targetUrl, cb) {
        fetchCurl(targetUrl, function(errCurl, textCurl) {
            var isHtml = false;
            if (textCurl) { var cText = textCurl.trim().toLowerCase(); if (cText.indexOf('<') === 0 || cText.indexOf('<!doctype') === 0) isHtml = true; }
            if (errCurl || isHtml || !textCurl) {
                fetchNative(targetUrl, 0, function(errNat, textNat) {
                    if (errNat) return cb('Обе попытки провалились!\nCURL: ' + (errCurl || 'Блок HTML') + '\nNATIVE: ' + errNat, null);
                    cb(null, textNat);
                });
                return;
            }
            cb(null, textCurl);
        });
    };
    fetchSubOnce(subUrl, function(err1, text1) {
        var firstErr = err1;
        if (!err1 && text1) {
            var res1 = extractLinksFromSubText(text1);
            if (res1.links.length > 0) return doneCb(null, res1.links);
            firstErr = res1.error;
        }
        if (firstErr && firstErr.indexOf('happ://crypt') !== -1) return doneCb(firstErr, null);
        if (subUrl.indexOf('hwid=') === -1) {
            var hwidUrl = subUrl + (subUrl.indexOf('?') !== -1 ? '&' : '?') + 'hwid=' + encodeURIComponent(deviceHwid);
            fetchSubOnce(hwidUrl, function(err2, text2) {
                if (!err2 && text2) {
                    var res2 = extractLinksFromSubText(text2);
                    if (res2.links.length > 0) return doneCb(null, res2.links);
                }
                doneCb(firstErr || err2 || 'Серверы не найдены', null);
            });
            return;
        }
        doneCb(firstErr || 'Серверы не найдены', null);
    });
}

function updateHistoryForSub(activeSubId, validLinks, strictSubId) {
    var updatedCount = 0;
    for (var ui = 0; ui < linkHistory.length; ui++) {
        if (strictSubId) { if (!activeSubId || linkHistory[ui].subId !== activeSubId) continue; }
        else { if (activeSubId && linkHistory[ui].subId && linkHistory[ui].subId !== activeSubId) continue; }
        var oldUrl = linkHistory[ui].link;
        var oldName = '';
        if (oldUrl && oldUrl.trim().indexOf('{') === 0) oldName = parsers.extractJsonName(oldUrl);
        else if (oldUrl && oldUrl.toLowerCase().indexOf('vmess://') === 0) oldName = parsers.extractVmessName(oldUrl);
        else if (oldUrl && /^(socks5h?|socks):\/\//i.test(oldUrl.trim())) oldName = parsers.extractSocksName(oldUrl);
        else if (oldUrl) {
            var lastHash = oldUrl.lastIndexOf('#');
            if (lastHash !== -1) { try { oldName = decodeURIComponent(oldUrl.substring(lastHash + 1)); } catch (e) { oldName = oldUrl.substring(lastHash + 1); } }
        }
        if (!oldName) continue;
        for (var vi = 0; vi < validLinks.length; vi++) {
            if (validLinks[vi].name === oldName && oldUrl !== validLinks[vi].link) {
                linkHistory[ui].link = validLinks[vi].link;
                updatedCount++;
                if (currentLink === oldUrl) { currentLink = validLinks[vi].link; try { fs.writeFileSync(LINK_FILE, currentLink); } catch (e) {} }
                break;
            }
        }
    }
    if (updatedCount > 0) try { fs.writeFileSync(HISTORY_FILE, JSON.stringify(linkHistory)); } catch (e) {}
    return updatedCount;
}

function execRoot(command, callback, customTimeout) {
    var timeoutMs = customTimeout || 45000;
    if (IS_ROOT_PROCESS) {
        exec(command, { timeout: timeoutMs, maxBuffer: 1048576 }, function(err, stdout, stderr) {
            if (err) return callback(new Error((stderr || err.message || 'Ошибка выполнения команды').trim()));
            callback(null, stdout || '');
        });
        return;
    }
    var payload = JSON.stringify({ command: command });
    execFile('/usr/bin/luna-send-pub', ['-n', '1', 'luna://org.webosbrew.hbchannel.service/exec', payload],
        { timeout: timeoutMs, maxBuffer: 1048576 }, function(err, stdout, stderr) {
            var raw = (stdout || '').trim();
            var reply = null;
            try {
                var firstBrace = raw.indexOf('{');
                var lastBrace = raw.lastIndexOf('}');
                if (firstBrace !== -1 && lastBrace > firstBrace) reply = JSON.parse(raw.substring(firstBrace, lastBrace + 1));
            } catch (_) {}
            if (!reply) {
                var detail = (stderr || raw || (err && err.message) || 'timeout').trim();
                if (detail.length > 120) detail = detail.substring(0, 120) + '...';
                return callback(new Error('Root-служба HBC не отвечает (' + detail + ')'));
            }
            if (err || reply.returnValue !== true) return callback(new Error(reply.errorText || (err && err.message) || 'Root-служба отклонила команду'));
            callback(null, reply.stdoutString || '');
        });
}

function ensureStorageAndStart(onReady) {
    if (IS_ROOT_PROCESS) {
        if (!fs.existsSync(RUNTIME_PATH)) try { fs.mkdirSync(RUNTIME_PATH, 448); } catch (e) {}
        if (!fs.existsSync(SAVE_PATH)) try { fs.mkdirSync(SAVE_PATH, 448); } catch (e) {}
        try { fs.chmodSync(MODERN_CURL, 493); } catch (e) {}
        try { fs.chmodSync(BIN_AWGM, 493); } catch (e) {}
        if (fs.existsSync(BIN_CACERT)) try { fs.chmodSync(BIN_CACERT, 420); } catch (e) {}
        return onReady();
    }
    var uid = (typeof process.getuid === 'function') ? process.getuid() : 0;
    var gid = (typeof process.getgid === 'function') ? process.getgid() : 0;
    var paths = shellQuote(SAVE_PATH) + ' ' + shellQuote(RUNTIME_PATH);
    var cmds = ['mkdir -p ' + paths + ' && chown ' + uid + ':' + gid + ' ' + paths + ' && chmod 700 ' + paths];
    var saveFiles = ['current_link.txt', 'current_awg_link.txt', 'history.json', 'subscriptions.json', 'hwid.txt', 'autostart_enabled.txt', 'split_config.json', 'settings.json', 'cache.db'];
    for (var i = 0; i < saveFiles.length; i++) {
        var sf = shellQuote(SAVE_PATH + '/' + saveFiles[i]);
        cmds.push('if [ -f ' + sf + ' ] && [ ! -L ' + sf + ' ]; then chown ' + uid + ':' + gid + ' ' + sf + ' && chmod 600 ' + sf + '; fi');
    }
    cmds.push('chmod 755 ' + shellQuote(MODERN_CURL) + ' 2>/dev/null || true');
    cmds.push('chmod 755 ' + shellQuote(BIN_AWGM) + ' 2>/dev/null || true');
    cmds.push('if [ -f ' + shellQuote(BIN_CACERT) + ' ]; then chmod 644 ' + shellQuote(BIN_CACERT) + ' 2>/dev/null || true; fi');
    execRoot(cmds.join('; '), function() {
        if (!fs.existsSync(RUNTIME_PATH)) try { fs.mkdirSync(RUNTIME_PATH, 448); } catch (e) {}
        if (!fs.existsSync(SAVE_PATH)) try { fs.mkdirSync(SAVE_PATH, 448); } catch (e) {}
        try { fs.chmodSync(MODERN_CURL, 493); } catch (e) {}
        try { fs.chmodSync(BIN_AWGM, 493); } catch (e) {}
        if (fs.existsSync(BIN_CACERT)) try { fs.chmodSync(BIN_CACERT, 420); } catch (e) {}
        onReady();
    }, 5000);
}

function findLinkIndex(linkStr) {
    for (var i = 0; i < linkHistory.length; i++) if (linkHistory[i].link === linkStr) return i;
    return -1;
}

function pingThroughCore(res) {
    if (!fs.existsSync(RUN_FLAG)) {
        return sendJson(res, 200, { success: false, error: 'Каскад не запущен — запустите, чтобы проверить цепочку' });
    }
    var proxy = 'socks5h://127.0.0.1:' + awgmConfig.SOCKS_PING_PORT;
    var started = Date.now();
    execFile(MODERN_CURL, [
        '-s', '-o', '/dev/null', '-w', '%{http_code}',
        '--connect-timeout', '4', '--max-time', '8',
        '-x', proxy,
        'https://cp.cloudflare.com/generate_204'
    ], { timeout: 10000, maxBuffer: 1048576 }, function(err, stdout) {
        var duration = Date.now() - started;
        var code = (stdout || '').trim();
        if (!err && code === '204') {
            sendJson(res, 200, { success: true, ping: duration, mode: 'cascade-awg' });
        } else {
            sendJson(res, 200, { success: false, error: 'Цепочка AWG не отвечает', mode: 'cascade-awg' });
        }
    });
}

function waitSocksPort(port, done) {
    var attempts = 0;
    function tryOnce() {
        attempts++;
        var s = new net.Socket();
        s.setTimeout(300);
        s.once('connect', function() { s.destroy(); done(null); });
        s.once('timeout', function() { s.destroy(); retry(); });
        s.once('error', function() { s.destroy(); retry(); });
        s.connect(port, '127.0.0.1');
    }
    function retry() {
        if (attempts >= 40) return done(new Error('Probe не поднялся'));
        setTimeout(tryOnce, 250);
    }
    tryOnce();
}

function runAwgProbe(probeConfig, curlArgs, done) {
    if (isProbing) return done(new Error('Проверка уже выполняется, подождите'), null);
    isProbing = true;

    var probePath = RUNTIME_PATH + '/probe.json';
    try { fs.writeFileSync(probePath, JSON.stringify(probeConfig, null, 2)); }
    catch (e) { isProbing = false; return done(e, null); }

    var env = {};
    for (var k in process.env) env[k] = process.env[k];
    env.GOMEMLIMIT = '64MiB';
    env.GOGC = '100';
    if (fs.existsSync(BIN_CACERT)) env.SSL_CERT_FILE = BIN_CACERT;

    var child = null;
    try {
        child = cp.spawn(BIN_AWGM, ['run', '-c', probePath], { env: env, stdio: ['ignore', 'ignore', 'ignore'] });
    } catch (spawnErr) {
        isProbing = false;
        try { fs.unlinkSync(probePath); } catch (e) {}
        return done(spawnErr, null);
    }

    var finished = false;
    var released = false;
    var killTimer = null;

    function releaseLock() {
        if (released) return;
        released = true;
        if (killTimer) { clearTimeout(killTimer); killTimer = null; }
        isProbing = false;
    }

    child.once('exit', releaseLock);
    child.once('error', function(err) {
        releaseLock();
        finish(err, null);
    });

    function cleanup() {
        if (!released) {
            try { child.kill('SIGTERM'); } catch (e) {}
            killTimer = setTimeout(function() {
                try { child.kill('SIGKILL'); } catch (e) {}
                releaseLock();
            }, 1000);
        }
        try { fs.unlinkSync(probePath); } catch (e) {}
    }

    function finish(err, out) {
        if (finished) return;
        finished = true;
        cleanup();
        done(err, out);
    }

    waitSocksPort(awgmConfig.SOCKS_PROBE_PORT, function(portErr) {
        if (finished) return;
        if (portErr) return finish(portErr, null);
        execFile(MODERN_CURL, curlArgs, { timeout: 20000, maxBuffer: 5242880 }, function(curlErr, stdout, stderr) {
            if (curlErr) return finish(curlErr, (stdout || stderr || ''));
            finish(null, stdout || '');
        });
    });
}

function initAndListen() {
    if (fs.existsSync(HWID_FILE)) { try { deviceHwid = fs.readFileSync(HWID_FILE, 'utf8').trim(); } catch (e) {} }
    if (!deviceHwid || deviceHwid.length < 10) {
        var mac = '00:00:00:00:00:00';
        try {
            var ifaces = os.networkInterfaces();
            for (var dev in ifaces) {
                for (var i = 0; i < ifaces[dev].length; i++) {
                    if (!ifaces[dev][i].internal && ifaces[dev][i].mac && ifaces[dev][i].mac !== '00:00:00:00:00:00') { mac = ifaces[dev][i].mac; break; }
                }
                if (mac !== '00:00:00:00:00:00') break;
            }
        } catch (e) {}
        var rawHash = crypto.createHash('md5').update(mac + 'SplitRouteHWID').digest('hex');
        deviceHwid = rawHash.substring(0, 8) + '-' + rawHash.substring(8, 12) + '-' + rawHash.substring(12, 16) + '-' + rawHash.substring(16, 20) + '-' + rawHash.substring(20, 32);
        try { fs.writeFileSync(HWID_FILE, deviceHwid); } catch (e) {}
    }

    vpnScripts.writeWatchdog();

    // Убираем автозапуск, если остался от старых версий/ProxyTune
    execRoot('rm -f /var/lib/webosbrew/init.d/99-splitroute ' + shellQuote(RUNTIME_PATH + '/99-splitroute.sh') + ' ' + shellQuote(AUTOSTART_FLAG), function(){}, 5000);

    if (fs.existsSync(LINK_FILE)) { try { currentLink = fs.readFileSync(LINK_FILE, 'utf8').trim(); if (currentLink) hasLink = true; } catch (e) {} }
    if (fs.existsSync(AWG_LINK_FILE)) { try { currentAwgLink = fs.readFileSync(AWG_LINK_FILE, 'utf8').trim(); } catch (e) {} }

    if (fs.existsSync(HISTORY_FILE)) {
        try {
            var parsed = JSON.parse(fs.readFileSync(HISTORY_FILE, 'utf8'));
            if (!Array.isArray(parsed)) parsed = [];
            linkHistory = [];
            for (var hi = 0; hi < parsed.length; hi++) {
                if (typeof parsed[hi] === 'string') linkHistory.push({ link: parsed[hi], fav: false });
                else if (parsed[hi] && parsed[hi].link) linkHistory.push(parsed[hi]);
            }
            if (linkHistory.length > MAX_HISTORY) linkHistory = linkHistory.slice(0, MAX_HISTORY);
        } catch (e) { linkHistory = []; }
    }

    if (fs.existsSync(SUBS_FILE)) {
        try {
            var parsedSubs = JSON.parse(fs.readFileSync(SUBS_FILE, 'utf8'));
            if (Array.isArray(parsedSubs)) {
                savedSubs = [];
                for (var si = 0; si < parsedSubs.length; si++) {
                    var subItem = parsedSubs[si];
                    if (subItem && subItem.id && subItem.url && Array.isArray(subItem.links)) {
                        savedSubs.push({ id: String(subItem.id), name: String(subItem.name || deriveSubName(subItem.url, savedSubs)), url: String(subItem.url), links: subItem.links.slice(0, 1000), updatedAt: Number(subItem.updatedAt) || 0 });
                    }
                    if (savedSubs.length >= MAX_SUBSCRIPTIONS) break;
                }
            }
        } catch (e) { savedSubs = []; }
    }

    appSettings = loadSettings();
    currentMode = appSettings.mode;

    try {
        var Service = require('webos-service');
        var service = new Service(SERVICE_ID);
        if (service.activityManager) service.activityManager.idleTimeout = 31536000000;
        process.exit = function() {};
        service.register('ping', function(message) { message.respond({ returnValue: true, msg: 'Pong!' }); });
    } catch (e) {}

    var server = http.createServer(function(req, res) {
        var origin = req.headers && req.headers.origin;
        if (origin && origin !== 'null' && !/^file:/.test(origin) && !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin) && origin !== 'http://' + req.headers.host) {
            res.writeHead(403); res.end('Forbidden origin'); return;
        }
        res.setHeader('Access-Control-Allow-Origin', origin || '*');
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept');
        if (req.method === 'OPTIONS') { res.writeHead(200); res.end(); return; }

        if (req.method === 'GET' && req.url === '/split-status') { sendJson(res, 200, splitRules.getStatus()); return; }

        if (req.method === 'POST' && req.url === '/toggle-split') {
            var bodySplit = ''; req.on('data', function(c) { bodySplit += c; });
            req.on('end', function() {
                try {
                    if (fs.existsSync(RUN_FLAG)) return sendJson(res, 400, { success: false, error: 'Остановите SplitRoute перед изменением настроек' });
                    var data = JSON.parse(bodySplit || '{}');
                    var st = splitRules.setEnabled(!!data.enable);
                    sendJson(res, 200, { success: true, enabled: st.enabled, version: st.version, domainCount: st.domainCount });
                } catch (e) { sendJson(res, 400, { success: false, error: e.message }); }
            });
            return;
        }

        if (req.method === 'POST' && req.url === '/split-custom') {
            var bodyCustom = ''; req.on('data', function(c) { bodyCustom += c; });
            req.on('end', function() {
                try {
                    var data = JSON.parse(bodyCustom || '{}');
                    var st = splitRules.setCustomDomains(Array.isArray(data.domains) ? data.domains : []);
                    sendJson(res, 200, { success: true, status: st, needRestart: fs.existsSync(RUN_FLAG) });
                } catch (e) { sendJson(res, 400, { success: false, error: e.message }); }
            });
            return;
        }

        if (req.method === 'POST' && req.url === '/split-disabled') {
            var bodyDisabled = ''; req.on('data', function(c) { bodyDisabled += c; });
            req.on('end', function() {
                try {
                    var data = JSON.parse(bodyDisabled || '{}');
                    var st = splitRules.setDisabledDomains(Array.isArray(data.domains) ? data.domains : []);
                    sendJson(res, 200, { success: true, status: st, needRestart: fs.existsSync(RUN_FLAG) });
                } catch (e) { sendJson(res, 400, { success: false, error: e.message }); }
            });
            return;
        }

        if (req.method === 'GET' && req.url === '/modes') {
            sendJson(res, 200, { modes: MODES, current: currentMode });
            return;
        }

        if (req.method === 'POST' && req.url === '/mode/set') {
            var bodyMode = ''; req.on('data', function(c) { bodyMode += c; });
            req.on('end', function() {
                try {
                    if (fs.existsSync(RUN_FLAG)) return sendJson(res, 400, { success: false, error: 'Остановите SplitRoute перед сменой режима' });
                    var data = JSON.parse(bodyMode || '{}');
                    if (MODES.indexOf(data.mode) === -1) return sendJson(res, 400, { success: false, error: 'Неизвестный режим' });
                    appSettings.mode = data.mode;
                    currentMode = data.mode;
                    saveSettings();
                    sendJson(res, 200, { success: true, mode: currentMode });
                } catch (e) { sendJson(res, 400, { success: false, error: e.message }); }
            });
            return;
        }

        if (req.method === 'GET' && req.url === '/settings') {
            sendJson(res, 200, { success: true, settings: appSettings, cacheDb: getCacheDbExistsCached(true) });
            return;
        }

        if (req.method === 'POST' && req.url === '/settings/set') {
            var bodySet2 = ''; req.on('data', function(c) { bodySet2 += c; });
            req.on('end', function() {
                try {
                    if (fs.existsSync(RUN_FLAG)) return sendJson(res, 400, { success: false, error: 'Остановите SplitRoute перед изменением настроек' });
                    var data = JSON.parse(bodySet2 || '{}');
                    ['dns', 'tun', 'dpi', 'memory', 'net'].forEach(function(sec) {
                        if (data[sec] && typeof data[sec] === 'object') {
                            for (var k in data[sec]) appSettings[sec][k] = data[sec][k];
                        }
                    });
                    appSettings.dpi.cache_path = CACHE_DB;
                    appSettings.storage = { cache_path: CACHE_DB };
                    saveSettings();
                    sendJson(res, 200, { success: true, settings: appSettings });
                } catch (e) { sendJson(res, 400, { success: false, error: e.message }); }
            });
            return;
        }

        if (req.method === 'GET' && req.url === '/dpi/presets') {
            sendJson(res, 200, { success: true, presets: ['auto', 'flowseal-youtube'] });
            return;
        }

        if (req.method === 'POST' && req.url === '/dpi/preset') {
            var bodyPreset = ''; req.on('data', function(c) { bodyPreset += c; });
            req.on('end', function() {
                try {
                    if (fs.existsSync(RUN_FLAG)) return sendJson(res, 400, { success: false, error: 'Остановите SplitRoute перед сменой пресета' });
                    var data = JSON.parse(bodyPreset || '{}');
                    if (typeof data.preset === 'string' && data.preset) appSettings.dpi.preset = data.preset;
                    saveSettings();
                    sendJson(res, 200, { success: true, dpi: appSettings.dpi });
                } catch (e) { sendJson(res, 400, { success: false, error: e.message }); }
            });
            return;
        }

        if (req.method === 'POST' && req.url === '/dpi/cache/reset') {
            req.on('data', function() {});
            req.on('end', function() {
                try {
                    if (fs.existsSync(RUN_FLAG)) return sendJson(res, 400, { success: false, error: 'Остановите SplitRoute перед сбросом кэша' });
                    if (fs.existsSync(CACHE_DB)) fs.unlinkSync(CACHE_DB);
                    cachedCacheDb = false;
                    cachedCacheDbAt = Date.now();
                    sendJson(res, 200, { success: true, cacheDb: false });
                } catch (e) { sendJson(res, 400, { success: false, error: e.message }); }
            });
            return;
        }

        if (req.method === 'POST' && req.url === '/send-awg-link') {
            var bodyAwg = ''; req.on('data', function(c) { bodyAwg += c; });
            req.on('end', function() {
                try {
                    var data = JSON.parse(bodyAwg);
                    if (!data.link) return sendJson(res, 400, { success: false, error: 'No link' });
                    var link = data.link.trim();
                    if (link.indexOf('[Interface]') === -1 || link.indexOf('[Peer]') === -1) {
                        return sendJson(res, 400, { success: false, error: 'Нужен полный AmneziaWG-конфиг ([Interface] и [Peer])' });
                    }
                    currentAwgLink = link;
                    try { fs.writeFileSync(AWG_LINK_FILE, currentAwgLink); } catch (e) {}
                    sendJson(res, 200, { success: true, awgLink: currentAwgLink });
                } catch (e) { sendJson(res, 400, { success: false, error: e.message }); }
            });
            return;
        }

        if (req.method === 'POST' && req.url === '/clear-awg-link') {
            req.on('data', function() {});
            req.on('end', function() {
                currentAwgLink = '';
                try { if (fs.existsSync(AWG_LINK_FILE)) fs.unlinkSync(AWG_LINK_FILE); } catch (e) {}
                sendJson(res, 200, { success: true, awgLink: '' });
            });
            return;
        }

        if (req.method === 'GET' && req.url === '/subs') { sendJson(res, 200, { success: true, max: MAX_SUBSCRIPTIONS, subs: savedSubs }); return; }

        if (req.method === 'POST' && req.url === '/subs/rename') {
            var bodyRen = ''; req.on('data', function(c) { bodyRen += c; });
            req.on('end', function() {
                try {
                    var data = JSON.parse(bodyRen || '{}');
                    var idx = findSubIndexById(data.id);
                    if (idx === -1) return sendJson(res, 400, { success: false, error: 'Подписка не найдена' });
                    var nextName = String(data.name || '').trim();
                    if (!nextName) return sendJson(res, 400, { success: false, error: 'Название не может быть пустым' });
                    if (nextName.length > 32) nextName = nextName.substring(0, 32);
                    savedSubs[idx].name = nextName;
                    saveSubsToDisk();
                    sendJson(res, 200, { success: true, sub: savedSubs[idx], subs: savedSubs });
                } catch (e) { sendJson(res, 400, { success: false, error: e.message }); }
            });
            return;
        }

        if (req.method === 'POST' && req.url === '/subs/delete') {
            var bodyDelSub = ''; req.on('data', function(c) { bodyDelSub += c; });
            req.on('end', function() {
                try {
                    var data = JSON.parse(bodyDelSub || '{}');
                    var idx = findSubIndexById(data.id);
                    if (idx !== -1) { savedSubs.splice(idx, 1); saveSubsToDisk(); }
                    sendJson(res, 200, { success: true, subs: savedSubs });
                } catch (e) { sendJson(res, 400, { success: false, error: e.message }); }
            });
            return;
        }

        if (req.method === 'POST' && req.url === '/subs/refresh-slots') {
            if (fs.existsSync(RUN_FLAG)) return sendJson(res, 400, { success: false, error: 'Остановите SplitRoute перед обновлением подписок' });
            if (isBusy || isRefreshingSubs) return sendJson(res, 400, { success: false, error: 'Операция уже выполняется' });
            var targetIds = getSlotSubIds();
            if (targetIds.length === 0) return sendJson(res, 200, { success: true, totalSubs: 0, refreshedSubs: 0, failedSubs: 0, updatedSlots: 0, message: 'В слотах нет серверов из подписок' });
            isRefreshingSubs = true;
            var cursor = 0, refreshedSubs = 0, failedSubs = 0, totalUpdatedSlots = 0, lastErrorText = '';
            var finishRefresh = function() {
                isRefreshingSubs = false;
                if (refreshedSubs === 0 && failedSubs > 0) return sendJson(res, 400, { success: false, totalSubs: targetIds.length, refreshedSubs: 0, failedSubs: failedSubs, updatedSlots: 0, error: lastErrorText || 'Не удалось обновить подписки' });
                sendJson(res, 200, { success: true, totalSubs: targetIds.length, refreshedSubs: refreshedSubs, failedSubs: failedSubs, updatedSlots: totalUpdatedSlots });
            };
            var refreshNext = function() {
                if (cursor >= targetIds.length) return finishRefresh();
                var subId = targetIds[cursor]; cursor++;
                var subIdx = findSubIndexById(subId);
                if (subIdx === -1) return refreshNext();
                var targetSub = savedSubs[subIdx];
                var targetUrl = parsers.unwrapDeeplink(targetSub.url);
                if (!targetUrl || (targetUrl.indexOf('http://') !== 0 && targetUrl.indexOf('https://') !== 0)) { failedSubs++; lastErrorText = 'Неверный формат ссылки подписки'; return refreshNext(); }
                fetchSubUrlLinks(targetUrl, function(errText, validLinks) {
                    if (errText || !validLinks || validLinks.length === 0) {
                        failedSubs++; lastErrorText = errText || 'Серверы не найдены';
                        try { fs.writeFileSync(PARSE_ERROR_LOG, 'TIME: ' + new Date().toISOString() + '\nSUB: ' + (targetSub.name || subId) + '\nERROR: ' + lastErrorText + '\n'); } catch (e) {}
                        return refreshNext();
                    }
                    var freshIdx = findSubIndexById(subId);
                    if (freshIdx !== -1) { savedSubs[freshIdx].links = validLinks; savedSubs[freshIdx].updatedAt = Date.now(); saveSubsToDisk(); }
                    totalUpdatedSlots += updateHistoryForSub(subId, validLinks, true);
                    refreshedSubs++;
                    refreshNext();
                });
            };
            refreshNext();
            return;
        }

        if (req.method === 'GET' && req.url === '/') {
            try { var html = fs.readFileSync(BASE_PATH + '/phone.html', 'utf8'); res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(html); }
            catch (e) { res.writeHead(404); res.end('Not found'); }
            return;
        }
        if (req.method === 'GET' && req.url === '/css/phone.css') {
            try { var css = fs.readFileSync(BASE_PATH + '/css/phone.css', 'utf8'); res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(css); }
            catch (e) { res.writeHead(404); res.end(''); }
            return;
        }
        if (req.method === 'GET' && req.url === '/js/phone.js') {
            try { var js = fs.readFileSync(BASE_PATH + '/js/phone.js', 'utf8'); res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(js); }
            catch (e) { res.writeHead(404); res.end(''); }
            return;
        }
        if (req.method === 'GET' && req.url === '/help.png') {
            try { var img = fs.readFileSync(BASE_PATH + '/help.png'); res.writeHead(200, { 'Content-Type': 'image/png' }); res.end(img); }
            catch (e) { res.writeHead(404); res.end(''); }
            return;
        }

        if (req.method === 'GET' && req.url === '/status') {
            var isRunning = fs.existsSync(RUN_FLAG);
            var tvIp = getTvIpCached(req);
            var splitStat = splitRules.getStatus();
            sendJson(res, 200, {
                hasRoot: true,
                running: isRunning,
                hasLink: hasLink,
                link: currentLink,
                awgLink: currentAwgLink,
                hasAwgLink: !!currentAwgLink,
                mode: currentMode,
                ip: tvIp,
                history: linkHistory,
                subsCount: savedSubs.length,
                slotSubsCount: getSlotSubIds().length,
                pendingAction: pendingAction,
                autostart: false,
                splitRu: splitStat.enabled,
                splitVersion: splitStat.version,
                splitCount: splitStat.domainCount,
                settings: appSettings,
                cacheDb: getCacheDbExistsCached(false)
            });
            return;
        }

        if (req.method === 'POST' && req.url === '/parse-sub') {
            var bodySub = ''; req.on('data', function(c) { bodySub += c; });
            req.on('end', function() {
                var resolvedSubUrl = '';
                var requestedSubId = '';
                function sendParseError(resObj, errorText) { try { fs.writeFileSync(PARSE_ERROR_LOG, 'TIME: ' + new Date().toISOString() + '\nERROR: ' + errorText + '\n'); } catch (e) {} sendJson(resObj, 400, { success: false, error: errorText }); }
                function finishWithLinks(validLinks) {
                    var activeSubId = '', savedSub = null, limitReached = false, changed = true;
                    if (resolvedSubUrl) {
                        var subIdx = requestedSubId ? findSubIndexById(requestedSubId) : -1;
                        if (subIdx === -1) subIdx = findSubIndexByUrl(resolvedSubUrl);
                        if (subIdx !== -1) {
                            var prevStr = JSON.stringify(savedSubs[subIdx].links || []);
                            var nextStr = JSON.stringify(validLinks);
                            changed = (prevStr !== nextStr);
                            savedSubs[subIdx].links = validLinks;
                            savedSubs[subIdx].updatedAt = Date.now();
                            savedSub = savedSubs[subIdx];
                            activeSubId = savedSub.id;
                            saveSubsToDisk();
                        } else if (savedSubs.length < MAX_SUBSCRIPTIONS) {
                            var newSub = { id: 'sub_' + Date.now() + '_' + Math.floor(Math.random() * 10000), name: deriveSubName(resolvedSubUrl, savedSubs), url: resolvedSubUrl, links: validLinks, updatedAt: Date.now() };
                            savedSubs.push(newSub);
                            savedSub = newSub;
                            activeSubId = newSub.id;
                            changed = true;
                            saveSubsToDisk();
                        } else { limitReached = true; }
                    }
                    var updatedCount = updateHistoryForSub(activeSubId, validLinks, false);
                    sendJson(res, 200, { success: true, links: validLinks, subId: activeSubId || null, sub: savedSub, subs: savedSubs, maxSubs: MAX_SUBSCRIPTIONS, limitReached: limitReached, changed: changed, updatedHistoryCount: updatedCount });
                }
                try {
                    var data = JSON.parse(bodySub);
                    var rawInputUrl = data.url ? String(data.url).trim() : '';
                    var rawInputText = data.text ? String(data.text).trim() : '';
                    requestedSubId = data.subId ? String(data.subId).trim() : '';
                    if (!rawInputUrl && rawInputText) {
                        var maybeUnwrapped = parsers.unwrapDeeplink(rawInputText);
                        if (/^https?:\/\//i.test(maybeUnwrapped) || /^happ:\/\/crypt/i.test(maybeUnwrapped)) rawInputUrl = maybeUnwrapped;
                    }
                    if (rawInputUrl) {
                        var subUrl = parsers.unwrapDeeplink(rawInputUrl);
                        if (/^happ:\/\/crypt/i.test(subUrl)) { sendParseError(res, 'Зашифрованная подписка Happ не поддерживается'); return; }
                        if (!subUrl || (subUrl.indexOf('http://') !== 0 && subUrl.indexOf('https://') !== 0)) { sendParseError(res, 'Неверный формат ссылки URL'); return; }
                        resolvedSubUrl = subUrl;
                        fetchSubUrlLinks(subUrl, function(errText, validLinks) {
                            if (errText || !validLinks || validLinks.length === 0) return sendParseError(res, errText || 'Серверы не найдены');
                            finishWithLinks(validLinks);
                        });
                    } else if (rawInputText) {
                        var textResult = extractLinksFromSubText(rawInputText);
                        if (textResult.links.length > 0) finishWithLinks(textResult.links);
                        else sendParseError(res, textResult.error || 'Серверы не найдены');
                    } else { sendParseError(res, 'Нет данных для парсинга'); }
                } catch (e) { sendParseError(res, 'Системная ошибка JSON: ' + e.message); }
            });
            return;
        }

        if (req.method === 'POST' && req.url === '/send-link') {
            var bodySend = ''; req.on('data', function(c) { bodySend += c; });
            req.on('end', function() {
                try {
                    var data = JSON.parse(bodySend);
                    if (!data.link) throw new Error('No link');
                    var inputStr = data.link.trim();
                    var incomingSubId = (data.subId && typeof data.subId === 'string') ? data.subId.trim() : '';
                    if (inputStr.indexOf('{') === 0) {
                        try {
                            var parsedJson = JSON.parse(inputStr);
                            var serialized = parsers.serializeJsonProfile(parsedJson);
                            if (serialized) data.link = serialized;
                            else return sendJson(res, 400, { success: false, error: 'invalid_json_config' });
                        } catch (err) { return sendJson(res, 400, { success: false, error: 'invalid_json_format' }); }
                    } else { data.link = inputStr; }
                    var existingIdx = findLinkIndex(data.link);
                    if (existingIdx === -1) {
                        if (linkHistory.length >= MAX_HISTORY) {
                            var removed = false;
                            for (var ri = linkHistory.length - 1; ri >= 0; ri--) if (!linkHistory[ri].fav) { linkHistory.splice(ri, 1); removed = true; break; }
                            if (!removed) return sendJson(res, 400, { success: false, error: 'limit_fav' });
                        }
                        var newEntry = { link: data.link, fav: false };
                        if (incomingSubId) newEntry.subId = incomingSubId;
                        var insertIdx = 0; while (insertIdx < linkHistory.length && linkHistory[insertIdx].fav) insertIdx++;
                        linkHistory.splice(insertIdx, 0, newEntry);
                    } else {
                        var item = linkHistory.splice(existingIdx, 1)[0];
                        if (incomingSubId) item.subId = incomingSubId;
                        if (item.fav) linkHistory.unshift(item);
                        else { var insertIdx2 = 0; while (insertIdx2 < linkHistory.length && linkHistory[insertIdx2].fav) insertIdx2++; linkHistory.splice(insertIdx2, 0, item); }
                    }
                    if (!data.keepCurrent) {
                        hasLink = true;
                        currentLink = data.link;
                        fs.writeFileSync(LINK_FILE, currentLink);
                    }
                    fs.writeFileSync(HISTORY_FILE, JSON.stringify(linkHistory));
                    sendJson(res, 200, { success: true });
                } catch (e) { sendJson(res, 400, { success: false }); }
            });
            return;
        }

        if (req.method === 'POST' && req.url === '/set-link') {
            var bodySet = ''; req.on('data', function(c) { bodySet += c; });
            req.on('end', function() {
                try {
                    var data = JSON.parse(bodySet);
                    if (data.link && findLinkIndex(data.link) !== -1) { currentLink = data.link; hasLink = true; fs.writeFileSync(LINK_FILE, currentLink); }
                    sendJson(res, 200, { success: true });
                } catch (e) { sendJson(res, 400, { success: false }); }
            });
            return;
        }

        if (req.method === 'POST' && req.url === '/delete-link') {
            var bodyDel = ''; req.on('data', function(c) { bodyDel += c; });
            req.on('end', function() {
                try {
                    var data = JSON.parse(bodyDel);
                    var idx = findLinkIndex(data.link);
                    if (idx !== -1) {
                        linkHistory.splice(idx, 1);
                        fs.writeFileSync(HISTORY_FILE, JSON.stringify(linkHistory));
                        if (currentLink === data.link) {
                            currentLink = linkHistory.length > 0 ? linkHistory[0].link : '';
                            if (!currentLink) hasLink = false;
                            if (currentLink) fs.writeFileSync(LINK_FILE, currentLink);
                            else try { fs.unlinkSync(LINK_FILE); } catch (e) {}
                        }
                    }
                    sendJson(res, 200, { success: true });
                } catch (e) { sendJson(res, 400, { success: false }); }
            });
            return;
        }

        if (req.method === 'POST' && req.url === '/clear-history') {
            var keepFavs = [];
            for (var ci = 0; ci < linkHistory.length; ci++) if (linkHistory[ci].fav) keepFavs.push(linkHistory[ci]);
            linkHistory = keepFavs;
            var foundCurrent = false;
            for (var cj = 0; cj < linkHistory.length; cj++) if (linkHistory[cj].link === currentLink) { foundCurrent = true; break; }
            if (!foundCurrent) {
                currentLink = linkHistory.length > 0 ? linkHistory[0].link : '';
                if (!currentLink) { hasLink = false; try { fs.unlinkSync(LINK_FILE); } catch (e) {} }
                else fs.writeFileSync(LINK_FILE, currentLink);
            }
            fs.writeFileSync(HISTORY_FILE, JSON.stringify(linkHistory));
            sendJson(res, 200, { success: true });
            return;
        }

        if (req.method === 'POST' && req.url === '/toggle-fav') {
            var bodyFav = ''; req.on('data', function(c) { bodyFav += c; });
            req.on('end', function() {
                try {
                    var data = JSON.parse(bodyFav);
                    var idx = findLinkIndex(data.link);
                    if (idx !== -1) {
                        var isNowFav = !linkHistory[idx].fav;
                        var item = linkHistory.splice(idx, 1)[0];
                        item.fav = isNowFav;
                        if (isNowFav) linkHistory.unshift(item);
                        else { var insertIdx = 0; while (insertIdx < linkHistory.length && linkHistory[insertIdx].fav) insertIdx++; linkHistory.splice(insertIdx, 0, item); }
                        fs.writeFileSync(HISTORY_FILE, JSON.stringify(linkHistory));
                        sendJson(res, 200, { success: true, fav: item.fav });
                    } else sendJson(res, 400, { success: false, error: 'not_found' });
                } catch (e) { sendJson(res, 400, { success: false }); }
            });
            return;
        }

        if (req.method === 'POST' && req.url === '/get-start-cmds') {
            var body2 = ''; req.on('data', function(c) { body2 += c; });
            req.on('end', function() {
                try {
                    var data = JSON.parse(body2 || '{}');
                    vpnScripts.prepareStartScript(data.link || currentLink, function(err, command) {
                        if (err) return sendJson(res, 400, { success: false, error: err.message });
                        sendJson(res, 200, { success: true, command: command });
                    });
                } catch (e) { sendJson(res, 400, { success: false, error: e.message }); }
            });
            return;
        }

        if (req.method === 'POST' && req.url === '/start-vpn') {
            if (isBusy || isRefreshingSubs || isProbing) return sendJson(res, 400, { success: false, error: 'Операция уже выполняется' });
            isBusy = true;
            vpnScripts.prepareStartScript(currentLink, function(err, cmd) {
                if (err) { isBusy = false; return sendJson(res, 400, { success: false, error: err.message }); }
                execRoot(cmd, function(execErr) {
                    isBusy = false;
                    if (!execErr && !fs.existsSync(RUN_FLAG)) execErr = new Error('Ядро не запустилось. Откройте диагностику.');
                    cachedCacheDbAt = 0;
                    if (execErr) return sendJson(res, 400, { success: false, error: execErr.message });
                    sendJson(res, 200, { success: true });
                });
            });
            return;
        }

        if (req.method === 'POST' && (req.url === '/stop-vpn' || req.url === '/kill-vpn')) {
            if (isBusy) return sendJson(res, 400, { success: false, error: 'Операция уже выполняется' });
            isBusy = true;
            var runFallbackStop = function() {
                var stopCmd = vpnScripts.buildStopCommand(true);
                try { fs.writeFileSync(STOP_SCRIPT, '#!/bin/sh\n' + stopCmd + '\n'); try { fs.chmodSync(STOP_SCRIPT, 493); } catch (ce) {} stopCmd = 'sh ' + STOP_SCRIPT; } catch (e) {}
                execRoot(stopCmd, function(execErr) {
                    isBusy = false;
                    if (execErr) return sendJson(res, 400, { success: false, error: execErr.message });
                    sendJson(res, 200, { success: true });
                }, 15000);
            };
            var dieWritten = false;
            if (fs.existsSync(RUN_FLAG)) { try { fs.writeFileSync(DIE_FLAG, '1'); dieWritten = true; } catch (e) {} }
            if (!dieWritten) return runFallbackStop();
            var waitTicks = 0;
            var waitTimer = setInterval(function() {
                waitTicks++;
                if (!fs.existsSync(RUN_FLAG)) { clearInterval(waitTimer); isBusy = false; return sendJson(res, 200, { success: true }); }
                if (waitTicks >= 16) { clearInterval(waitTimer); runFallbackStop(); }
            }, 250);
            return;
        }

        if (req.method === 'POST' && req.url === '/clear-action') { pendingAction = ''; sendJson(res, 200, { success: true }); return; }

        if (req.method === 'POST' && req.url === '/ping-server') {
            var bodyPing = ''; req.on('data', function(c) { bodyPing += c; });
            req.on('end', function() {
                try {
                    var data = JSON.parse(bodyPing);
                    var link = data.link;
                    if (!link) return sendJson(res, 400, { success: false, error: 'No link' });

                    if (currentMode === 'cascade-awg') {
                        return pingThroughCore(res);
                    }

                    var outbound = parsers.UniversalParser(link);
                    if (!outbound || !outbound.server) return sendJson(res, 400, { success: false, error: 'Parse error' });
                    var host = outbound.server; var port = outbound.server_port || 443;
                    var startTime = Date.now(); var socket = new net.Socket(); var finished = false;
                    socket.setTimeout(2500);
                    socket.on('connect', function() { if (finished) return; finished = true; var duration = Date.now() - startTime; socket.destroy(); sendJson(res, 200, { success: true, ping: duration }); });
                    socket.on('timeout', function() { if (finished) return; finished = true; socket.destroy(); sendJson(res, 200, { success: false, error: 'Timeout' }); });
                    socket.on('error', function() { if (finished) return; finished = true; socket.destroy(); sendJson(res, 200, { success: false, error: 'Error' }); });
                    socket.connect(port, host);
                } catch (e) { sendJson(res, 400, { success: false, error: 'Catch error' }); }
            });
            return;
        }

        if (req.method === 'POST' && req.url === '/ping-awg') {
            var bodyPingAwg = ''; req.on('data', function(c) { bodyPingAwg += c; });
            req.on('end', function() {
                try {
                    if (currentMode !== 'cascade-awg') return sendJson(res, 400, { success: false, error: 'Доступно только в режиме «VPN поверх AWG»' });
                    if (fs.existsSync(RUN_FLAG)) return sendJson(res, 400, { success: false, error: 'Остановите SplitRoute перед проверкой' });
                    if (!currentAwgLink) return sendJson(res, 400, { success: false, error: 'Сначала сохраните AmneziaWG-ключ' });

                    var data = JSON.parse(bodyPingAwg);
                    var link = data.link;
                    if (!link) return sendJson(res, 400, { success: false, error: 'No link' });

                    var outbound = parsers.UniversalParser(link);
                    if (!outbound || outbound.type === 'amneziawg') return sendJson(res, 400, { success: false, error: 'Нужна ссылка подписки (VLESS/VMess/Trojan/SS/SOCKS/Hysteria2/TUIC)' });

                    var subOut = null;
                    if (outbound.type === 'xray_json') subOut = awgmConfig.buildVpnOutboundFromXrayJson(outbound.outbounds[outbound.target_outbound_index || 0]);
                    else subOut = awgmConfig.buildVpnOutboundFromParsed(outbound);
                    if (!subOut) return sendJson(res, 400, { success: false, error: 'Не удалось собрать outbound' });
                    if (outbound.server) subOut.server = outbound.server;

                    var awgOut = parsers.UniversalParser(currentAwgLink);
                    if (!awgOut || awgOut.type !== 'amneziawg') return sendJson(res, 400, { success: false, error: 'AWG-ключ не распознан' });

                    dns.lookup(awgOut.server, 4, function(err2, awgIp) {
                        if (err2 || !awgIp) return sendJson(res, 400, { success: false, error: 'Ошибка DNS для AWG-сервера' });
                        var awgEp = awgmConfig.awgIniToEndpoint(awgOut.raw_config, awgIp);

                        var probeConfig = awgmConfig.buildProbeConfig({
                            awg: awgEp,
                            dns: appSettings.dns,
                            tun: appSettings.tun
                        }, { kind: 'server', outbound: subOut });

                        var started = Date.now();
                        runAwgProbe(probeConfig, [
                            '-s', '-o', '/dev/null', '-w', '%{http_code} %{time_total}',
                            '--connect-timeout', '4', '--max-time', '10',
                            '-x', 'socks5h://127.0.0.1:' + awgmConfig.SOCKS_PROBE_PORT,
                            'https://cp.cloudflare.com/generate_204'
                        ], function(probeErr, stdout) {
                            var duration = Date.now() - started;
                            var out = (stdout || '').trim();
                            var code = out.split(' ')[0];
                            if (!probeErr && code === '204') {
                                sendJson(res, 200, { success: true, ping: duration, mode: 'cascade-awg' });
                            } else {
                                var pingErrText = (probeErr && probeErr.message && probeErr.message.indexOf('Command failed') === -1)
                                    ? probeErr.message
                                    : ('Цепочка не ответила' + (code && code !== '000' ? ' (HTTP ' + code + ')' : ''));
                                sendJson(res, 200, { success: false, error: pingErrText, mode: 'cascade-awg' });
                            }
                        });
                    });
                } catch (e) { sendJson(res, 400, { success: false, error: e.message }); }
            });
            return;
        }

        if (req.method === 'POST' && req.url === '/sub/fetch-awg') {
            var bodyFetchAwg = ''; req.on('data', function(c) { bodyFetchAwg += c; });
            req.on('end', function() {
                try {
                    if (currentMode !== 'cascade-awg') return sendJson(res, 400, { success: false, error: 'Доступно только в режиме «VPN поверх AWG»' });
                    if (fs.existsSync(RUN_FLAG)) return sendJson(res, 400, { success: false, error: 'Остановите SplitRoute перед загрузкой' });
                    if (!currentAwgLink) return sendJson(res, 400, { success: false, error: 'Сначала сохраните AmneziaWG-ключ' });

                    var data = JSON.parse(bodyFetchAwg);
                    var subUrl = parsers.unwrapDeeplink(data.url || '');
                    var requestedSubId = data.subId ? String(data.subId).trim() : '';
                    if (!subUrl || (subUrl.indexOf('http://') !== 0 && subUrl.indexOf('https://') !== 0)) {
                        return sendJson(res, 400, { success: false, error: 'Неверная ссылка подписки' });
                    }

                    var awgOut = parsers.UniversalParser(currentAwgLink);
                    if (!awgOut || awgOut.type !== 'amneziawg') return sendJson(res, 400, { success: false, error: 'AWG-ключ не распознан' });

                    dns.lookup(awgOut.server, 4, function(err, awgIp) {
                        if (err || !awgIp) return sendJson(res, 400, { success: false, error: 'Ошибка DNS для AWG-сервера' });
                        var awgEp = awgmConfig.awgIniToEndpoint(awgOut.raw_config, awgIp);

                        var probeConfig = awgmConfig.buildProbeConfig({
                            awg: awgEp,
                            dns: appSettings.dns,
                            tun: appSettings.tun
                        }, { kind: 'fetch' });

                        runAwgProbe(probeConfig, [
                            '-s', '-L', '-k',
                            '--connect-timeout', '5', '--max-time', '20',
                            '-A', SUB_USER_AGENT,
                            '-H', 'X-HWID: ' + deviceHwid,
                            '-H', 'X-Device-OS: ' + SUB_DEVICE_OS,
                            '-H', 'X-Ver-OS: ' + SUB_VER_OS,
                            '-H', 'X-Device-Model: ' + SUB_DEVICE_MODEL,
                            '-x', 'socks5h://127.0.0.1:' + awgmConfig.SOCKS_PROBE_PORT,
                            subUrl
                        ], function(fetchErr, body) {
                            if (fetchErr) {
                                var errText = (fetchErr.message && fetchErr.message.indexOf('Command failed') === -1)
                                    ? fetchErr.message
                                    : 'Не удалось загрузить подписку через AWG';
                                return sendJson(res, 200, { success: false, error: errText });
                            }

                            var parsed = extractLinksFromSubText(body);
                            if (parsed.links.length === 0) {
                                return sendJson(res, 200, { success: false, error: parsed.error || 'Серверы не найдены' });
                            }

                            var subId = '';
                            var limitReached = false;
                            var changed = true;
                            var subIdx = requestedSubId ? findSubIndexById(requestedSubId) : -1;
                            if (subIdx === -1) subIdx = findSubIndexByUrl(subUrl);

                            if (subIdx !== -1) {
                                changed = (JSON.stringify(savedSubs[subIdx].links || []) !== JSON.stringify(parsed.links));
                                savedSubs[subIdx].links = parsed.links;
                                savedSubs[subIdx].updatedAt = Date.now();
                                subId = savedSubs[subIdx].id;
                                saveSubsToDisk();
                            } else if (savedSubs.length < MAX_SUBSCRIPTIONS) {
                                var newSub = {
                                    id: 'sub_' + Date.now() + '_' + Math.floor(Math.random() * 10000),
                                    name: deriveSubName(subUrl, savedSubs),
                                    url: subUrl,
                                    links: parsed.links,
                                    updatedAt: Date.now()
                                };
                                savedSubs.push(newSub);
                                subId = newSub.id;
                                saveSubsToDisk();
                            } else {
                                limitReached = true;
                            }

                            var updatedCount = updateHistoryForSub(subId, parsed.links, false);
                            sendJson(res, 200, {
                                success: true,
                                links: parsed.links,
                                subId: subId || null,
                                subs: savedSubs,
                                maxSubs: MAX_SUBSCRIPTIONS,
                                limitReached: limitReached,
                                changed: changed,
                                updatedHistoryCount: updatedCount
                            });
                        });
                    });
                } catch (e) { sendJson(res, 400, { success: false, error: e.message }); }
            });
            return;
        }

        if (req.method === 'GET' && req.url === '/run-diagnostics') {
            var diagCmds = [
                'echo \'--- SYSTEM & TUN ---\'',
                'echo "OS: $(cat /etc/starfish-release 2>/dev/null || uname -o)"',
                'echo "Kernel: $(uname -rm)"',
                'echo "Date: $(date)"',
                'echo "DPI AutoTTL: ' + (awgmConfig.supportsAutoTtl() ? 'yes (kernel >= 5.6)' : 'no (legacy kernel < 5.6)') + '"',
                'echo "CA bundle: ' + (fs.existsSync(BIN_CACERT) ? 'present' : 'missing') + '"',
                'echo "User: $(id -un) (uid=$(id -u))"',
                'echo "TUN dev: $(ls -l /dev/net/tun 2>/dev/null || echo \'missing\')"',
                'echo "Default route: $(ip route 2>/dev/null | grep ^default | head -n 1 || echo \'none\')"',
                'echo \'\'',
                'echo \'--- STARTUP LOG ---\'',
                'tail -n 25 ' + START_LOG + ' 2>/dev/null || echo \'No log\'',
                'echo \'\'',
                'echo \'--- CORE LOG ---\'',
                'tail -n 40 ' + CORE_LOG + ' 2>/dev/null || echo \'No log\'',
                'echo \'\'',
                'echo \'--- SUB PARSE ERROR ---\'',
                'tail -n 10 ' + PARSE_ERROR_LOG + ' 2>/dev/null || echo \'No errors\''
            ].join(' ; ');
            exec(diagCmds, function(error, stdout, stderr) {
                var output = (stdout || '').trim();
                if (stderr) output += '\nERRORS:\n' + stderr.trim();
                if (!output) output = 'Нет данных для отображения';
                var pingDone = false;
                function finishDiag(pingStatus) { if (pingDone) return; pingDone = true; output += '\n\n--- GOOGLE PING ---\n' + pingStatus; sendJson(res, 200, { success: true, log: output }); }
                var pingStart = Date.now();
                var checkReq = https.request({ hostname: 'www.google.com', port: 443, path: '/generate_204', method: 'GET', rejectUnauthorized: false }, function(checkRes) {
                    checkRes.resume();
                    var ms = Date.now() - pingStart;
                    finishDiag('Connect OK (HTTP ' + checkRes.statusCode + ', ' + ms + ' ms)');
                });
                checkReq.setTimeout(8000, function() { checkReq.abort(); finishDiag('Connection timeout (8s)'); });
                checkReq.on('error', function(reqErr) { finishDiag('Connection error: ' + reqErr.message); });
                checkReq.end();
            });
            return;
        }

        res.writeHead(404); res.end('Not found');
    });

    server.listen(PORT, '0.0.0.0', function() {});
}

ensureStorageAndStart(initAndListen);
