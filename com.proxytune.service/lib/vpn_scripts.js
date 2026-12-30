'use strict';

var fs = require('fs');
var dns = require('dns');
var parsers = require('./parsers');
var awgmConfig = require('./awgm_config');

function createVpnScripts(ctx) {

    function getTunIface() {
        var s = ctx.getSettings();
        return (s && s.tun && s.tun.interface_name) || 'tuntest0';
    }

    function buildStopCommand(withLog) {
        var tunIface = getTunIface();
        var cmds = [];
        if (withLog) cmds.push('echo "[STOP] Резервная остановка..." >> ' + ctx.START_LOG + ' 2>/dev/null');
        cmds.push('touch ' + ctx.DIE_FLAG);
        cmds.push('WP=$(cat ' + ctx.WATCHDOG_PID_FILE + ' 2>/dev/null); if [ -n "$WP" ]; then kill -9 $WP 2>/dev/null; fi');
        cmds.push('CP=$(cat ' + ctx.PID_FILE + ' 2>/dev/null); if [ -n "$CP" ]; then kill $CP 2>/dev/null; sleep 1; kill -9 $CP 2>/dev/null; fi');
        cmds.push('killall -9 ' + ctx.awgmExec + ' 2>/dev/null');
        cmds.push('ip link delete ' + tunIface + ' 2>/dev/null');
        cmds.push('iptables -t nat -D POSTROUTING -o ' + tunIface + ' -j MASQUERADE 2>/dev/null');
        cmds.push('if [ -f ' + ctx.IPV6_BACKUP_FILE + ' ]; then while read k v; do [ -n "$k" ] && [ -n "$v" ] && sysctl -w "$k=$v" >/dev/null 2>&1; done < ' + ctx.IPV6_BACKUP_FILE + '; rm -f ' + ctx.IPV6_BACKUP_FILE + '; fi');
        cmds.push('if [ -f ' + ctx.RPFILTER_BACKUP_FILE + ' ]; then while read k v; do [ -n "$k" ] && [ -n "$v" ] && sysctl -w "$k=$v" >/dev/null 2>&1; done < ' + ctx.RPFILTER_BACKUP_FILE + '; rm -f ' + ctx.RPFILTER_BACKUP_FILE + '; fi');
        cmds.push('ER=$(cat ' + ctx.ENDPOINT_ROUTE_FILE + ' 2>/dev/null); if [ -n "$ER" ]; then ip route del $ER 2>/dev/null; fi');
        cmds.push('rm -f ' + ctx.RUN_FLAG + ' ' + ctx.PID_FILE + ' ' + ctx.WATCHDOG_PID_FILE + ' ' + ctx.ENDPOINT_ROUTE_FILE + ' ' + ctx.DIE_FLAG);
        if (withLog) cmds.push('echo "[STOP] Остановлено" >> ' + ctx.START_LOG + ' 2>/dev/null');
        cmds.push('true');
        return cmds.join('; ');
    }

    function writeWatchdog() {
        var tunIface = getTunIface();
        var wd = [
            '#!/bin/sh',
            'TICK=0',
            'cleanup_all() {',
            '  CP=$(cat ' + ctx.PID_FILE + ' 2>/dev/null)',
            '  if [ -n "$CP" ]; then kill $CP 2>/dev/null; sleep 1; kill -9 $CP 2>/dev/null; fi',
            '  killall -9 ' + ctx.awgmExec + ' 2>/dev/null',
            '  ip link delete ' + tunIface + ' 2>/dev/null',
            '  iptables -t nat -D POSTROUTING -o ' + tunIface + ' -j MASQUERADE 2>/dev/null',
            '  if [ -f ' + ctx.IPV6_BACKUP_FILE + ' ]; then while read k v; do [ -n "$k" ] && [ -n "$v" ] && sysctl -w "$k=$v" >/dev/null 2>&1; done < ' + ctx.IPV6_BACKUP_FILE + '; rm -f ' + ctx.IPV6_BACKUP_FILE + '; fi',
            '  if [ -f ' + ctx.RPFILTER_BACKUP_FILE + ' ]; then while read k v; do [ -n "$k" ] && [ -n "$v" ] && sysctl -w "$k=$v" >/dev/null 2>&1; done < ' + ctx.RPFILTER_BACKUP_FILE + '; rm -f ' + ctx.RPFILTER_BACKUP_FILE + '; fi',
            '  ER=$(cat ' + ctx.ENDPOINT_ROUTE_FILE + ' 2>/dev/null); if [ -n "$ER" ]; then ip route del $ER 2>/dev/null; fi',
            '  rm -f ' + ctx.RUN_FLAG + ' ' + ctx.PID_FILE + ' ' + ctx.WATCHDOG_PID_FILE + ' ' + ctx.ENDPOINT_ROUTE_FILE + ' ' + ctx.DIE_FLAG,
            '}',
            'while true; do',
            '  if [ -f ' + ctx.DIE_FLAG + ' ]; then',
            '    cleanup_all',
            '    echo "[STOP] Остановлено (watchdog)" >> ' + ctx.START_LOG,
            '    exit 0',
            '  fi',
            '  TICK=$((TICK+1))',
            '  if [ $TICK -ge 5 ]; then',
            '    TICK=0',
            '    CP=$(cat ' + ctx.PID_FILE + ' 2>/dev/null)',
            '    if [ -z "$CP" ] || ! kill -0 $CP 2>/dev/null; then',
            '      echo "[WATCHDOG] Процесс ядра мёртв, очистка..." >> ' + ctx.START_LOG,
            '      cleanup_all',
            '      exit 1',
            '    fi',
            '  fi',
            '  sleep 1',
            'done'
        ].join('\n');
        try {
            fs.writeFileSync(ctx.WATCHDOG_SCRIPT, wd);
            try { fs.chmodSync(ctx.WATCHDOG_SCRIPT, 493); } catch (e) {}
            return true;
        } catch (e) {
            return false;
        }
    }

    function writeStartScript(endpointRouteIp) {
        var settings = ctx.getSettings();
        var tun = settings.tun || {};
        var tunIface = tun.interface_name || 'tuntest0';
        var tunAddr = (tun.address && tun.address[0]) ? tun.address[0] : '172.19.0.1/30';
        var tunMtu = tun.mtu || 1280;
        var mem = settings.memory || {};
        var gomem = mem.gomemlimit || '64MiB';
        var gogc = (mem.gogc !== undefined) ? mem.gogc : 100;

        var cmds = [];
        cmds.push('#!/bin/sh');
        cmds.push('echo "========================================" > ' + ctx.START_LOG);
        cmds.push('chmod 644 ' + ctx.START_LOG + ' 2>/dev/null || true');
        cmds.push('echo "SplitRoute START - " $(date) >> ' + ctx.START_LOG);
        cmds.push('if ip route | grep -E "^(0.0.0.0/1|128.0.0.0/1)" | grep -v -E "dev ' + tunIface + ' " >/dev/null; then echo "[ERROR] Остановите другой VPN" >> ' + ctx.START_LOG + '; exit 1; fi');
        cmds.push('START_OK=0');
        cmds.push('cleanup_failed_start() { if [ "$START_OK" != "1" ]; then ' + buildStopCommand(false) + '; fi; }');
        cmds.push('trap cleanup_failed_start EXIT');

        // очистка прошлого запуска
        cmds.push('WP=$(cat ' + ctx.WATCHDOG_PID_FILE + ' 2>/dev/null); if [ -n "$WP" ]; then kill -9 $WP 2>/dev/null || true; fi');
        cmds.push('OP=$(cat ' + ctx.PID_FILE + ' 2>/dev/null); if [ -n "$OP" ]; then kill -9 $OP 2>/dev/null || true; fi');
        cmds.push('killall -9 ' + ctx.awgmExec + ' 2>/dev/null || true');
        cmds.push('ip link delete ' + tunIface + ' 2>/dev/null || true');
        cmds.push('iptables -t nat -D POSTROUTING -o ' + tunIface + ' -j MASQUERADE 2>/dev/null || true');
        cmds.push('rm -f ' + ctx.DIE_FLAG + ' ' + ctx.RUN_FLAG + ' ' + ctx.PID_FILE + ' ' + ctx.WATCHDOG_PID_FILE + ' ' + ctx.CORE_LOG);

        // TUN-устройство
        cmds.push('modprobe tun 2>/dev/null || true');
        cmds.push('mkdir -p /dev/net 2>/dev/null || true');
        cmds.push('[ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200 2>/dev/null || true');
        cmds.push('chmod 666 /dev/net/tun 2>/dev/null || true');

        // IPv6 off
        cmds.push('if [ ! -f ' + ctx.IPV6_BACKUP_FILE + ' ]; then for k in net.ipv6.conf.all.disable_ipv6 net.ipv6.conf.default.disable_ipv6; do v=$(sysctl -n $k 2>/dev/null); [ -n "$v" ] && echo "$k $v"; done > ' + ctx.IPV6_BACKUP_FILE + '; fi');
        cmds.push('sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null 2>&1 || true');
        cmds.push('sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null 2>&1 || true');

        // детект интерфейса и шлюза
        cmds.push("IFACE=$(ip route | awk '/^default/ {for(i=1;i<=NF;i++) if($i==\"dev\"){print $(i+1); exit}}')");
        cmds.push("GW=$(ip route | awk '/^default/ {for(i=1;i<=NF;i++) if($i==\"via\"){print $(i+1); exit}}')");
        cmds.push('case "$IFACE" in ""|*[!a-zA-Z0-9_.:-]*) echo "[ERROR] Не удалось определить IFACE" >> ' + ctx.START_LOG + '; exit 1;; esac');

        // rp_filter
        cmds.push('if [ ! -f ' + ctx.RPFILTER_BACKUP_FILE + ' ]; then for k in net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter net.ipv4.conf.$IFACE.rp_filter; do v=$(sysctl -n $k 2>/dev/null); [ -n "$v" ] && echo "$k $v"; done > ' + ctx.RPFILTER_BACKUP_FILE + '; fi');
        cmds.push('sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true');
        cmds.push('sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true');
        cmds.push('sysctl -w net.ipv4.conf.$IFACE.rp_filter=0 >/dev/null 2>&1 || true');

        // endpoint-route (только когда VPN-сервер соединяется напрямую)
        if (endpointRouteIp) {
            cmds.push('ROUTE_INFO=$(ip route get ' + endpointRouteIp + ' 2>/dev/null | head -n 1)');
            cmds.push('IS_ONLINK=0');
            cmds.push('case "$ROUTE_INFO" in *" via "*) IS_ONLINK=0;; *" dev "*) IS_ONLINK=1;; esac');
            cmds.push('if [ "$IS_ONLINK" = "1" ]; then :; elif [ -n "$GW" ]; then (ip route replace ' + endpointRouteIp + ' via $GW dev $IFACE 2>/dev/null || ip route add ' + endpointRouteIp + ' via $GW dev $IFACE 2>/dev/null) && echo ' + endpointRouteIp + ' > ' + ctx.ENDPOINT_ROUTE_FILE + '; else (ip route replace ' + endpointRouteIp + ' dev $IFACE 2>/dev/null || ip route add ' + endpointRouteIp + ' dev $IFACE 2>/dev/null) && echo ' + endpointRouteIp + ' > ' + ctx.ENDPOINT_ROUTE_FILE + '; fi');
        }

        // подстановка uplink + проверка + запуск
        cmds.push('sed "s/__SPLITROUTE_UPLINK__/$IFACE/g" ' + ctx.CONFIG_PATH + ' > ' + ctx.RUNTIME_CONFIG_PATH);
        cmds.push('chmod 600 ' + ctx.RUNTIME_CONFIG_PATH + ' 2>/dev/null || true');
        cmds.push('chmod 755 ' + ctx.BIN_AWGM);
        if (ctx.BIN_CACERT) {
            cmds.push('if [ -f "' + ctx.BIN_CACERT + '" ]; then export SSL_CERT_FILE="' + ctx.BIN_CACERT + '"; fi');
        }
        cmds.push('echo "[INFO] Проверка конфигурации awgm-box..." >> ' + ctx.START_LOG);
        cmds.push(ctx.BIN_AWGM + ' check -c ' + ctx.RUNTIME_CONFIG_PATH + ' >> ' + ctx.START_LOG + ' 2>&1 || exit 1');
        cmds.push('> ' + ctx.CORE_LOG);
        cmds.push('chmod 644 ' + ctx.CORE_LOG + ' 2>/dev/null || true');
        cmds.push('echo "[START] awgm-box (GOMEMLIMIT=' + gomem + ' GOGC=' + gogc + ')" >> ' + ctx.START_LOG);
        cmds.push('GOMEMLIMIT=' + gomem + ' GOGC=' + gogc + ' nohup ' + ctx.BIN_AWGM + ' run -c ' + ctx.RUNTIME_CONFIG_PATH + ' </dev/null > ' + ctx.CORE_LOG + ' 2>&1 &');
        cmds.push('CPID=$!');
        cmds.push('echo $CPID > ' + ctx.PID_FILE);

        cmds.push('W=0; while [ $W -lt 15 ]; do');
        cmds.push('  if ! kill -0 $CPID 2>/dev/null; then echo "[ERROR] awgm-box упал сразу после запуска" >> ' + ctx.START_LOG + '; exit 1; fi');
        cmds.push('  if ip link show ' + tunIface + ' >/dev/null 2>&1; then break; fi');
        cmds.push('  sleep 1; W=$((W+1))');
        cmds.push('done');

        cmds.push('ip link set ' + tunIface + ' mtu ' + tunMtu + ' up 2>/dev/null || true');
        cmds.push('ip addr add ' + tunAddr + ' dev ' + tunIface + ' 2>/dev/null || true');
        cmds.push('ip route add 0.0.0.0/1 dev ' + tunIface + ' >> ' + ctx.START_LOG + ' 2>&1 || exit 1');
        cmds.push('ip route add 128.0.0.0/1 dev ' + tunIface + ' >> ' + ctx.START_LOG + ' 2>&1 || exit 1');

        if (settings.net && settings.net.masquerade) {
            cmds.push('iptables -t nat -A POSTROUTING -o ' + tunIface + ' -j MASQUERADE 2>/dev/null || true');
        }

        cmds.push('START_OK=1');
        cmds.push('touch ' + ctx.RUN_FLAG);
        cmds.push('chmod 644 ' + ctx.RUN_FLAG + ' 2>/dev/null || true');
        cmds.push('nohup sh ' + ctx.WATCHDOG_SCRIPT + ' </dev/null >> ' + ctx.START_LOG + ' 2>&1 &');
        cmds.push('echo $! > ' + ctx.WATCHDOG_PID_FILE);
        cmds.push('echo "[OK] SplitRoute ЗАПУЩЕН" >> ' + ctx.START_LOG);

        fs.writeFileSync(ctx.START_SCRIPT, cmds.join('\n'));
        try { fs.chmodSync(ctx.START_SCRIPT, 493); } catch (e) {}
    }

    function prepareStartScript(link, callback) {
        var mode = ctx.getMode();
        var settings = ctx.getSettings();

        if (!writeWatchdog()) return callback(new Error('Не удалось создать watchdog.sh'));

        // Режим «Режим DPI» — без VPN-ссылки
        if (mode === 'dpi') {
            var dpiSettings = {
                mode: mode,
                dpi: settings.dpi,
                dns: settings.dns,
                tun: settings.tun,
                storage: { cache_path: settings.storage.cache_path }
            };
            try {
                fs.writeFileSync(ctx.CONFIG_PATH, JSON.stringify(awgmConfig.buildConfig(dpiSettings), null, 2));
            } catch (e) { return callback(e); }
            writeStartScript(null);
            return callback(null, 'sh ' + ctx.START_SCRIPT);
        }

        if (!link) return callback(new Error('Для этого режима нужна ссылка или JSON VPN-провайдера'));

        var outbound = parsers.UniversalParser(link);
        if (!outbound) return callback(new Error('Добавьте ссылку или JSON вашего VPN-провайдера'));
        if (outbound.unsupported_transport) return callback(new Error('Транспорт "' + outbound.unsupported_transport + '" не поддерживается'));

        var serverHostname = outbound.server || '';
        if (!/^[a-zA-Z0-9._:\-\[\]]+$/.test(serverHostname)) return callback(new Error('Недопустимое имя VPN-сервера'));

        // Каскад: подписку не резолвим локально (домен резолвится через dns-awg внутри туннеля)
        if (mode === 'cascade-awg') {
            if (outbound.type === 'amneziawg') {
                return callback(new Error('В каскаде основной ссылкой должна быть подписка; AmneziaWG-ключ задаётся отдельно'));
            }
            var cascadeSubOut = null;
            if (outbound.type === 'xray_json') {
                cascadeSubOut = awgmConfig.buildVpnOutboundFromXrayJson(outbound.outbounds[outbound.target_outbound_index || 0]);
            } else {
                cascadeSubOut = awgmConfig.buildVpnOutboundFromParsed(outbound);
            }
            if (!cascadeSubOut) return callback(new Error('Не удалось собрать VPN-outbound'));
            cascadeSubOut.server = serverHostname;

            var awgLink = ctx.getAwgLink();
            if (!awgLink) return callback(new Error('Для «Подписка поверх AWG» нужен AmneziaWG-ключ (вкладка AWG)'));
            var awgOut = parsers.UniversalParser(awgLink);
            if (!awgOut || awgOut.type !== 'amneziawg') return callback(new Error('AWG-ключ не распознан'));

            return dns.lookup(awgOut.server, 4, function(errAwg, awgIp) {
                if (errAwg || !awgIp) return callback(new Error('Ошибка DNS для AWG-сервера'));
                var awgEp = awgmConfig.awgIniToEndpoint(awgOut.raw_config, awgIp);
                finish(cascadeSubOut, awgEp, awgIp);
            });
        }

        dns.lookup(serverHostname, 4, function(err, address) {
            if (err || !address) return callback(new Error('Ошибка DNS: ' + serverHostname));

            var subResolvedIp = address;
            var subOut = null;
            var awgEndpoint = null;
            var awgResolvedIp = null;
            var endpointRouteIp = null;

            if (outbound.type === 'amneziawg') {
                awgEndpoint = awgmConfig.awgIniToEndpoint(outbound.raw_config, subResolvedIp);
                awgResolvedIp = subResolvedIp;
            } else if (outbound.type === 'xray_json') {
                subOut = awgmConfig.buildVpnOutboundFromXrayJson(outbound.outbounds[outbound.target_outbound_index || 0]);
                if (subOut) subOut.server = subResolvedIp;
            } else {
                subOut = awgmConfig.buildVpnOutboundFromParsed(outbound);
                if (subOut) subOut.server = subResolvedIp;
            }

            if (!subOut && !awgEndpoint) return callback(new Error('Не удалось собрать VPN-outbound'));

            // endpoint-route для прямого VPN
            if (mode === 'vpn' || mode === 'hybrid') {
                endpointRouteIp = awgEndpoint ? awgResolvedIp : subResolvedIp;
            }

            finish(subOut, awgEndpoint, endpointRouteIp);
        });

        function finish(subOut, awgEp, epRouteIp) {
            var cfgSettings = {
                mode: mode,
                dpi: settings.dpi,
                dns: settings.dns,
                tun: settings.tun,
                storage: { cache_path: settings.storage.cache_path },
                splitDomains: (mode === 'dpi') ? [] : ctx.getSplitDomains(),
                awg: awgEp,
                vpn: subOut
            };
            try {
                fs.writeFileSync(ctx.CONFIG_PATH, JSON.stringify(awgmConfig.buildConfig(cfgSettings), null, 2));
            } catch (e) { return callback(e); }
            writeStartScript(epRouteIp);
            callback(null, 'sh ' + ctx.START_SCRIPT);
        }
    }

    return {
        buildStopCommand: buildStopCommand,
        writeWatchdog: writeWatchdog,
        prepareStartScript: prepareStartScript
    };
}

module.exports = { createVpnScripts: createVpnScripts };
